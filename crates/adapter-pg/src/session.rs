//! `SessionStore` の PostgreSQL 実装（TASK-598 2/4。AUDB-21）。試験専用で、本番の DB 実装ではない。
//!
//! セッション ID は鍵なしの SHA-256 だけで保存する（SESS-2・SECR-23）。参照実装の合格は組込み先の合格に数えず、
//! AUDB-21 の確定の範囲を広げない（ACPT-7）。
//! 提示された値から 1 文で（セッション ID, 本人）を引く操作は TASK-625 2/6（AUDB-59。導出は参照実装の仮置き）。失効と延長の競合は #756、変異と間引きは #757。

use std::fmt;

use fandhe_auth_core::db_contract::{
    AuthenticatedSession, ChangeKind, PresentedSession, PrincipalId, PrincipalSessionSummary,
    Recorded, Rejection, SessionAuthentication, SessionHandle, SessionId, SessionOriginRevocation,
    SessionReauthentication, SessionRecord, SessionRenewal, SessionRevocation, SessionScope,
    SessionScopeAssignment, SessionStore, SessionTouchInterval, SessionTouchOutcome,
    SessionValueHash, StoreError,
};
use sqlx::postgres::PgArguments;
use sqlx::query::Query;
use sqlx::{PgPool, Postgres, Row, Transaction};

use crate::recovery_code;
use crate::revocation::revoke_presented_in;

/// 試験専用の失敗の注入点（仮称）。`fault-injection` feature（既定で無効）の build だけに現れる。
/// 検証を外さず、止めた誤りは必ず rollback して `Unknown` で返す（DPOL-30〜32）。
#[cfg(feature = "fault-injection")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionRotationFault {
    /// 旧い行の失効の後、通知の記録の前。
    AfterRevoke,
    /// 通知の記録の後。
    AfterNotice,
    /// 新しい行の保存の後、commit の前。
    AfterSave,
}

/// 入れ替えの注入の指定。既定の build では常に何も止めない。
#[cfg(feature = "fault-injection")]
pub(crate) type RotationStop = Option<SessionRotationFault>;
#[cfg(not(feature = "fault-injection"))]
#[derive(Default, Clone, Copy)]
pub(crate) struct RotationStop;

const UNIQUE_KEY: &str = "auth_sessions_session_id_key";
const LINEAGE_UNIQUE_KEY: &str = "auth_sessions_session_lineage_id_key";
const HANDLE_UNIQUE_KEY: &str = "auth_sessions_session_handle_key";
const EXPIRY_AFTER_CREATION_CHECK: &str = "auth_sessions_expiry_after_creation_check";
const LIFETIME_LIMIT_CHECK: &str = "auth_sessions_lifetime_limit_check";
/// 表の上限の制約と同じ値（24 時間）。試験で制約の式と照らす。
pub(crate) const LIFETIME_LIMIT_MS: i64 = 86_400_000;

/// 無操作の期限の長さの上限（ミリ秒。`SESS-19`）。core の既定値が上限でもあるので、そこから取る。
/// 表の `CHECK` は定数の SQL で書くため同じ値を持ち、食い違いは試験で止める。
pub(crate) fn idle_timeout_limit_ms() -> i64 {
    let limit = fandhe_auth_core::auth_config::AuthConfig::new().session_idle_timeout();
    // 表せなければ 0 にして、`CHECK` の違反で書き込みを失敗させる。
    i64::try_from(limit.as_millis()).unwrap_or(0)
}

/// 時刻は UTC ミリ秒の整数だけ（AUDB-16）。セッション値と `SessionId` はハッシュだけを持ち、平文の列は無い（SESS-2・HOST-10）。
/// `session_handle` は個別失効の識別子で、認証に使う値ではなく秘密値でもない。利用者の決定でハッシュにせずそのまま持つ
/// （緩める向きで、DB を読むと識別子も見える。SESS-29・`D-2026-12-26-4` の (3)(d)）。形の制約は生成の形（正準な base64url の 22 文字）だけを通す。NULL の行は個別失効の対象外。
/// 一意制約は参照実装の案で、決定ではない。
/// 表の定義は初期化の SQL だけで、列の無い既存の表には足さない（試験専用。移行は組込み先）。
/// `auth_time_ms` の NULL は能動的な認証なし（IDLK-24）。再認証の `GREATEST` は NULL を無視して渡した時刻を書く。
/// 期限の 2 つの制約は、行を作る関数を通らない書き込みも止める（SESS-18・HOST-17）。復旧セッションの行にも掛かる。
/// 差は `numeric` で取る（`bigint` の桁あふれで制約違反以外の誤りにしない）。上限の 86400000 は 24 時間。
pub(crate) const SCHEMA_SESSIONS: &str = "CREATE TABLE IF NOT EXISTS auth_sessions (\
    row_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, \
    session_id_sha256 bytea NOT NULL CHECK (octet_length(session_id_sha256) = 32), \
    created_at_ms bigint NOT NULL, \
    auth_time_ms bigint NULL, \
    expires_at_ms bigint NOT NULL, \
    last_active_at_ms bigint NOT NULL, \
    revoked_at_ms bigint NULL, \
    idle_timeout_ms bigint NOT NULL CHECK (idle_timeout_ms > 0 AND idle_timeout_ms <= 3600000), \
    scope text NULL CHECK (scope IN ('standard','recovery_passkey_registration')), \
    session_lineage_id bytea NULL CHECK (session_lineage_id IS NULL OR octet_length(session_lineage_id) > 0), \
    session_handle text COLLATE \"C\" NULL \
    CONSTRAINT auth_sessions_session_handle_shape_check \
    CHECK (session_handle ~ '^[A-Za-z0-9_-]{21}[AQgw]$'), \
    CONSTRAINT auth_sessions_session_id_key UNIQUE (session_id_sha256), \
    CONSTRAINT auth_sessions_session_handle_key UNIQUE (session_handle), \
    CONSTRAINT auth_sessions_session_lineage_id_key UNIQUE (session_lineage_id), \
    CONSTRAINT auth_sessions_expiry_after_creation_check CHECK (expires_at_ms > created_at_ms), \
    CONSTRAINT auth_sessions_lifetime_limit_check \
    CHECK (CAST(expires_at_ms AS numeric) - CAST(created_at_ms AS numeric) <= 86400000))";

/// 失効の記録（HOST-11）。自由な文字列・JSON・秘密値の欄を持たない（HOST-10）。
pub(crate) const SCHEMA_RECORDS: &str = "CREATE TABLE IF NOT EXISTS session_change_records (\
    session_row_id bigint NOT NULL REFERENCES auth_sessions (row_id), \
    kind text NOT NULL CHECK (kind IN ('issuance','revocation','link','unlink',\
'principal_creation','first_passkey_grant_issuance','first_passkey_grant_consumption',\
'reauthentication')), \
    at_ms bigint NOT NULL)";

/// セッションの持ち主の本人（試験の準備で入れる。SESS-2 により平文の `SessionId` は持たず `row_id` で引く）。
pub(crate) const SCHEMA_SESSION_PRINCIPALS: &str = "CREATE TABLE IF NOT EXISTS session_principals (\
    session_row_id bigint PRIMARY KEY REFERENCES auth_sessions (row_id), \
    principal_id bytea NOT NULL CHECK (octet_length(principal_id) > 0))";

/// 本人の有効なセッション（無操作の期限が切れた行は出さない。`SESS-19`）。`is_current` は DB の条件の中で照合する（`$3` が NULL なら常に false）。
const LIST_PRINCIPAL: &str = "SELECT s.created_at_ms, s.auth_time_ms, s.last_active_at_ms, s.expires_at_ms, \
    COALESCE(s.session_id_sha256 = $3::bytea, false) AS is_current, s.session_handle \
    FROM auth_sessions s JOIN session_principals p ON p.session_row_id = s.row_id \
    WHERE p.principal_id = $1 AND s.revoked_at_ms IS NULL AND $2 < s.expires_at_ms \
    AND CASE WHEN s.last_active_at_ms <= 9223372036854775807 - s.idle_timeout_ms \
    THEN $2 < s.last_active_at_ms + s.idle_timeout_ms ELSE false END";

// 無操作の期限の長さは、絶対期限までで丸めず上限にする。丸めると絶対期限の確かめが無操作の期限で通る。
const SEED: &str = "INSERT INTO auth_sessions \
    (session_id_sha256, created_at_ms, auth_time_ms, expires_at_ms, last_active_at_ms, idle_timeout_ms, scope) \
    VALUES ($1, $2, $3, $4, $2, $5, $6)";

/// 行・本人の結び付き・発行の記録を 1 文で書く。途中で失敗すれば全体が戻る（HOST-11・HOST-12）。先に読まない（AUDB-2）。
/// `session_lineage_id` は論理名 `lineage_id`（SessionRecordColumn）の列。refresh の系譜の列と JOIN で混ざらない名前にした。
const INSERT_SESSION: &str = "WITH s AS (\
    INSERT INTO auth_sessions (session_id_sha256, session_lineage_id, created_at_ms, auth_time_ms, \
    expires_at_ms, last_active_at_ms, revoked_at_ms, session_handle, idle_timeout_ms) \
    VALUES ($1, $2, $3, $4, $5, $6, $7, $10, $11) RETURNING row_id), \
    p AS (INSERT INTO session_principals (session_row_id, principal_id) \
    SELECT row_id, $8 FROM s RETURNING session_row_id) \
    INSERT INTO session_change_records (session_row_id, kind, at_ms) \
    SELECT p.session_row_id, k, $3 FROM p CROSS JOIN unnest($9::text[]) AS k";

/// 有効と間引きの判定を含む 1 文。`last_active_at_ms` だけを書く（`SESS-19`・`SESS-20`・`AUDB-21`・`SESS-18`）。
/// 返すのは（書いた, 有効）の組。間隔の内なら行をロックも書き換えもしない（`thin`）。
/// `cur` が先にロックするのは、更新 0 行の後に読み直す形だと、失効の commit を待った後に成功を返すため。
/// 期限の和か間隔との和を `bigint` で表せない行は、誤りにせず不成立にする（和を取る前に見る。成功にしない。`SESS-20`）。
const TOUCH: &str = "WITH thin AS MATERIALIZED (\
    SELECT 1 FROM auth_sessions \
    WHERE session_id_sha256 = $1 AND revoked_at_ms IS NULL AND $2 < expires_at_ms \
    AND CASE WHEN last_active_at_ms <= 9223372036854775807 - idle_timeout_ms \
    THEN $2 < last_active_at_ms + idle_timeout_ms ELSE false END AND CASE WHEN last_active_at_ms <= 9223372036854775807 - $3 \
    THEN $2 < last_active_at_ms + $3 ELSE false END), \
    cur AS MATERIALIZED (\
    SELECT row_id, last_active_at_ms FROM auth_sessions \
    WHERE session_id_sha256 = $1 AND revoked_at_ms IS NULL AND $2 < expires_at_ms \
    AND CASE WHEN last_active_at_ms <= 9223372036854775807 - idle_timeout_ms \
    THEN $2 < last_active_at_ms + idle_timeout_ms ELSE false END \
    AND last_active_at_ms <= 9223372036854775807 - $3 \
    AND NOT EXISTS (SELECT 1 FROM thin) FOR NO KEY UPDATE), \
    upd AS (\
    UPDATE auth_sessions s SET last_active_at_ms = $2 FROM cur \
    WHERE s.row_id = cur.row_id AND $2 >= cur.last_active_at_ms + $3 RETURNING 1) \
    SELECT EXISTS (SELECT 1 FROM upd), \
    EXISTS (SELECT 1 FROM thin) OR EXISTS (SELECT 1 FROM cur)";

/// 1 文で状態と記録を書く。記録の挿入が失敗すれば更新も戻る（HOST-11・HOST-12）。
const REVOKE: &str = "WITH rev AS (\
    UPDATE auth_sessions SET revoked_at_ms = $2 \
    WHERE session_id_sha256 = $1 AND revoked_at_ms IS NULL RETURNING row_id) \
    INSERT INTO session_change_records (session_row_id, kind, at_ms) \
    SELECT rev.row_id, k, $2 FROM rev CROSS JOIN unnest($3::text[]) AS k";

/// 再認証の時刻の更新と記録を 1 文で書く。値は小さくせず、期限と `last_active_at_ms`・`scope` は変えない（SESS-13・SESS-18）。
/// 復旧と未保存（NULL）のスコープは 0 行になる（LIFE-29）。
const REAUTH: &str = "WITH upd AS (\
    UPDATE auth_sessions SET auth_time_ms = GREATEST(auth_time_ms, $2) \
    WHERE session_id_sha256 = $1 AND revoked_at_ms IS NULL AND $2 < expires_at_ms \
    AND CASE WHEN last_active_at_ms <= 9223372036854775807 - idle_timeout_ms \
    THEN $2 < last_active_at_ms + idle_timeout_ms ELSE false END \
    AND scope = 'standard' RETURNING row_id) \
    INSERT INTO session_change_records (session_row_id, kind, at_ms) \
    SELECT upd.row_id, k, $2 FROM upd CROSS JOIN unnest($3::text[]) AS k";

/// 引き継ぐ再認証の値の入れ替えと記録を 1 文で書く。替えるのはハッシュと `auth_time`（小さくしない）だけ（SESS-12・SESS-18）。
/// 提示値の鍵が条件なので、旧い値の 2 回目は 0 行。新旧が同じ鍵も 0 行（旧い値が残る成功を作らない）。
/// 復旧と未保存（NULL）のスコープも 0 行（LIFE-29）。
const RENEW: &str = "WITH upd AS (\
    UPDATE auth_sessions SET session_id_sha256 = $2, auth_time_ms = GREATEST(auth_time_ms, $3) \
    WHERE session_id_sha256 = $1 AND $2::bytea <> $1::bytea \
    AND revoked_at_ms IS NULL AND $3 < expires_at_ms \
    AND CASE WHEN last_active_at_ms <= 9223372036854775807 - idle_timeout_ms \
    THEN $3 < last_active_at_ms + idle_timeout_ms ELSE false END \
    AND scope = 'standard' RETURNING row_id) \
    INSERT INTO session_change_records (session_row_id, kind, at_ms) \
    SELECT upd.row_id, k, $3 FROM upd CROSS JOIN unnest($4::text[]) AS k";

/// 読み取り専用。未失効かつ絶対期限・無操作の期限の内の行だけ（`AUDB-16`・`SESS-19`）。
const READ_AUTH: &str = "SELECT auth_time_ms, scope FROM auth_sessions \
    WHERE session_id_sha256 = $1 AND revoked_at_ms IS NULL AND $2 < expires_at_ms \
    AND CASE WHEN last_active_at_ms <= 9223372036854775807 - idle_timeout_ms \
    THEN $2 < last_active_at_ms + idle_timeout_ms ELSE false END";

/// 提示された値の 1 文の引き当て（読み取り専用。延長しない。時刻は引数だけ。AUDB-16・AUDB-59）。
/// `$1` は [`presented_session_id`] の `SessionId` の SHA-256。
/// 無操作の期限は行の値で判定する（`SESS-19`・`SESS-24`）。和を `bigint` で表せない行は認証しない。
const AUTHENTICATE: &str = "SELECT p.principal_id FROM auth_sessions s \
    JOIN session_principals p ON p.session_row_id = s.row_id \
    WHERE s.session_id_sha256 = $1 AND s.revoked_at_ms IS NULL AND $2 < s.expires_at_ms \
    AND CASE WHEN s.last_active_at_ms <= 9223372036854775807 - s.idle_timeout_ms \
    THEN $2 < s.last_active_at_ms + s.idle_timeout_ms ELSE false END";

/// スコープは 1 度だけ書く（`scope IS NULL` の条件付き更新）。上書きしない（LIFE-29）。
const ASSIGN_SCOPE: &str = "WITH upd AS (\
    UPDATE auth_sessions SET scope = $2 \
    WHERE session_id_sha256 = $1 AND scope IS NULL AND revoked_at_ms IS NULL AND $3 < expires_at_ms \
    AND CASE WHEN last_active_at_ms <= 9223372036854775807 - idle_timeout_ms \
    THEN $3 < last_active_at_ms + idle_timeout_ms ELSE false END \
    RETURNING row_id) \
    INSERT INTO session_change_records (session_row_id, kind, at_ms) \
    SELECT upd.row_id, k, $3 FROM upd CROSS JOIN unnest($4::text[]) AS k";

/// スコープの保存が 0 行だったときの分類専用の読み取り（何も書かない）。
const CLASSIFY_SCOPE: &str = "SELECT (revoked_at_ms IS NULL AND $2 < expires_at_ms \
    AND CASE WHEN last_active_at_ms <= 9223372036854775807 - idle_timeout_ms \
    THEN $2 < last_active_at_ms + idle_timeout_ms ELSE false END), \
    (scope IS NOT NULL) FROM auth_sessions WHERE session_id_sha256 = $1";

/// 操作中の行を共有ロックして読む。並行する失効・値の入れ替えの UPDATE を待ち、待った後の行で条件を見直す。
const LOCK_ACTING: &str = "SELECT s.row_id FROM auth_sessions s \
    JOIN session_principals p ON p.session_row_id = s.row_id \
    WHERE s.session_id_sha256 = $1 AND p.principal_id = $2 \
    AND s.revoked_at_ms IS NULL AND $3 < s.expires_at_ms AND s.scope = 'standard' \
    AND CASE WHEN s.last_active_at_ms <= 9223372036854775807 - s.idle_timeout_ms \
    THEN $3 < s.last_active_at_ms + s.idle_timeout_ms ELSE false END \
    FOR SHARE OF s";

/// 書き込みの条件（`ActingSessionCondition` の doc）を確かめる。
///
/// - 前提: 書き込みと同じトランザクションで呼ぶ（AUDB-2）。
/// - 引数: `session_hash` は [`session_id_sha256`] の値。
/// - エラー: 不成立は理由を区別しない拒否（THRT-25）。
pub(crate) async fn require_acting_session(
    tx: &mut Transaction<'_, Postgres>,
    session_hash: &[u8],
    principal: &[u8],
    at_ms: i64,
) -> Result<(), StoreError> {
    let rows = sqlx::query(LOCK_ACTING)
        .bind(session_hash)
        .bind(principal)
        .bind(at_ms)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| recovery_code::classify_sqlx(&e))?;
    acting_from_rows(rows.len())
}

fn acting_from_rows(rows: usize) -> Result<(), StoreError> {
    match rows {
        1 => Ok(()),
        0 => Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
        _ => Err(StoreError::Unknown),
    }
}

/// 表を作る。試験の準備専用で migration ではない（本番の migration は組込み先）。
pub async fn install_session_schema(pool: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query(SCHEMA_SESSIONS).execute(pool).await?;
    sqlx::query(SCHEMA_RECORDS).execute(pool).await?;
    sqlx::query(SCHEMA_SESSION_PRINCIPALS)
        .execute(pool)
        .await
        .map(|_| ())
}

/// 一覧の行に、保存した識別子を付ける。
///
/// 形に合わない保存値は、黙って `None` の行にも別の値にもせず `Unknown` にする（SESS-29。契約の案で、人の確認待ち）。
fn with_stored_handle(
    summary: PrincipalSessionSummary,
    stored: Option<String>,
) -> Result<PrincipalSessionSummary, StoreError> {
    match stored {
        None => Ok(summary),
        Some(value) => SessionHandle::new(value)
            .map(|handle| summary.with_handle(handle))
            .ok_or(StoreError::Unknown),
    }
}

/// セッション ID の SHA-256（鍵なし）。平文は DB へ送らない（SECR-23）。
pub(crate) fn session_id_sha256(id: &SessionId) -> Vec<u8> {
    // SECR-16: expose はハッシュ化の直前だけ。
    ring::digest::digest(&ring::digest::SHA256, id.expose().as_bytes())
        .as_ref()
        .to_vec()
}

/// 提示された値から `SessionId` を導く（参照実装の仮置き。人の確認待ち。ACPT-7）。
///
/// 値と `SessionId` の関係とハッシュの種類は未決（TASK-213・TASK-504・SECR-34）。ここでは値の SHA-256 の
/// 小文字 16 進を `SessionId` とし、値そのものを `SessionId` に入れない（SESS-2・SECR-23）。組込み先への要求ではない。
pub(crate) fn presented_session_id(presented: &PresentedSession) -> SessionId {
    // SECR-16: expose はハッシュ化の直前だけ。
    let digest = ring::digest::digest(
        &ring::digest::SHA256,
        presented.secret().expose().as_bytes(),
    );
    let hex: String = digest.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    SessionId::new(hex).expect("hex digest is never empty")
}

/// 値のハッシュから行の鍵を導く（参照実装の仮置き。人の確認待ち。ACPT-7）。
///
/// `presented_session_id` と同じ値になる（`SHA-256(hex(値の SHA-256))`）ので、作った行は提示値から既存の経路で引ける。
/// 値と `SessionId` の関係（未決。TASK-213）を決めるものではない。平文も平文の 16 進も保存しない（SESS-2・SECR-23）。
fn row_key_from_value_hash(hash: &SessionValueHash) -> Vec<u8> {
    // SECR-16: expose はハッシュ化の直前だけ。
    let hex: String = hash.expose().iter().map(|b| format!("{b:02x}")).collect();
    ring::digest::digest(&ring::digest::SHA256, hex.as_bytes())
        .as_ref()
        .to_vec()
}

/// [`INSERT_SESSION`] の束縛。`names` は記録の種別名。
fn insert_query(row: &SessionRecord, names: Vec<String>) -> Query<'static, Postgres, PgArguments> {
    sqlx::query(INSERT_SESSION)
        .bind(row_key_from_value_hash(row.value_hash()))
        .bind(row.lineage().as_bytes().to_vec())
        .bind(row.created_at_ms())
        .bind(row.auth_time_ms())
        .bind(row.expires_at_ms())
        .bind(row.last_active_at_ms())
        .bind(row.revoked_at_ms())
        .bind(row.principal().as_bytes().to_vec())
        .bind(names)
        .bind(row.handle().map(|h| h.as_str().to_owned()))
        .bind(row.idle_timeout_ms())
}

/// 入れ替えで新しい行に書く記録の種別名（渡された順）。`Revocation` は旧い行の失効と一緒に書くので含めない。
///
/// `Issuance` か `Revocation` の欠け・未知の種別は `None`（HOST-11・HOST-12）。
/// `Revocation` の重複も `None`（契約に定めが無いので参照実装の仮置き）。ほかの追加の記録は落とさない（HOST-11・AUDB-2）。
fn rotation_new_row_kind_names(kinds: &[ChangeKind]) -> Option<Vec<String>> {
    let revocations = kinds
        .iter()
        .filter(|k| **k == ChangeKind::Revocation)
        .count();
    if revocations != 1 || !kinds.contains(&ChangeKind::Issuance) {
        return None;
    }
    kinds
        .iter()
        .filter(|k| **k != ChangeKind::Revocation)
        .map(|k| kind_name(*k).map(str::to_owned))
        .collect()
}

/// 入れ替えの文の並び。旧い行の失効・記録・通知の後に新しい行を書く。commit は呼び出し側。
async fn rotate_statements(
    tx: &mut Transaction<'static, Postgres>,
    presented_hash: &[u8],
    row: &SessionRecord,
    names: Vec<String>,
    stop: RotationStop,
) -> Result<(), StoreError> {
    revoke_presented_in(tx, presented_hash, row.created_at_ms(), stop).await?;
    // 失効の記録は上で書く。残りの記録は、旧い行の一致の有無によらず新しい行に書く。
    let n = names.len();
    let r = insert_query(row, names)
        .execute(&mut **tx)
        .await
        .map_err(|e| classify_sqlx(&e))?;
    inserted_from_rows(r.rows_affected(), n)?;
    #[cfg(feature = "fault-injection")]
    if stop == Some(SessionRotationFault::AfterSave) {
        return Err(StoreError::Unknown);
    }
    Ok(())
}

/// 作成の挿入行数（記録の件数ぶん）から契約の結果へ。種別 0 件・件数の不一致は成功にしない（HOST-11・AUDB-28）。
fn inserted_from_rows(rows: u64, kinds_len: usize) -> Result<(), StoreError> {
    if kinds_len != 0 && rows == kinds_len as u64 {
        Ok(())
    } else {
        Err(StoreError::Unknown)
    }
}

/// 未知の種別は `None`（`ChangeKind` は `non_exhaustive`）。
pub(crate) fn kind_name(kind: ChangeKind) -> Option<&'static str> {
    Some(match kind {
        ChangeKind::Issuance => "issuance",
        ChangeKind::Revocation => "revocation",
        ChangeKind::Link => "link",
        ChangeKind::Unlink => "unlink",
        ChangeKind::PrincipalCreation => "principal_creation",
        ChangeKind::FirstPasskeyGrantIssuance => "first_passkey_grant_issuance",
        ChangeKind::FirstPasskeyGrantConsumption => "first_passkey_grant_consumption",
        ChangeKind::Reauthentication => "reauthentication",
        _ => return None,
    })
}

/// `required` の種別を含む記録の種別名（渡された順）。未知の種別か `required` の欠けがあれば `None`（HOST-11・HOST-12）。
///
/// 追加の記録は落とさない（AUDB-2）。スコープの保存に `Issuance` を求めるのは契約に定めが無いので参照実装の仮置き。
fn kind_names_with(kinds: &[ChangeKind], required: ChangeKind) -> Option<Vec<String>> {
    if !kinds.contains(&required) {
        return None;
    }
    kinds
        .iter()
        .map(|k| kind_name(*k).map(str::to_owned))
        .collect()
}

/// 値の入れ替えで書く記録の種別名（渡された順）。
///
/// `Reauthentication` がちょうど 1 件でないか、`Revocation` を含むか、未知の種別があれば `None`（HOST-11・HOST-12）。
/// ほかの追加の記録は落とさない（AUDB-2）。
fn renewal_kind_names(kinds: &[ChangeKind]) -> Option<Vec<String>> {
    let reauthentications = kinds
        .iter()
        .filter(|k| **k == ChangeKind::Reauthentication)
        .count();
    if reauthentications != 1 || kinds.contains(&ChangeKind::Revocation) {
        return None;
    }
    kinds
        .iter()
        .map(|k| kind_name(*k).map(str::to_owned))
        .collect()
}

/// 延長の 1 文の結果から契約の結果へ。失効済み・期限切れ・未知は区別しない（THRT-25・SESS-21）。
fn touched_from_flags(written: bool, live: bool) -> Result<SessionTouchOutcome, StoreError> {
    match (written, live) {
        (true, _) => Ok(SessionTouchOutcome::Recorded),
        (false, true) => Ok(SessionTouchOutcome::Thinned),
        (false, false) => Err(StoreError::Rejected(Rejection::Expired)),
    }
}

/// 失効の挿入行数（記録の件数ぶん）から契約の結果へ。未知と失効済みは区別しない（THRT-25）。
fn revoked_from_rows(rows: u64, kinds_len: usize) -> Result<(), StoreError> {
    // 記録 0 件は更新だけが走って記録が残らない形なので、行数によらず成功にしない（HOST-11）。
    if kinds_len == 0 {
        Err(StoreError::Unknown)
    } else if rows == 0 {
        Err(StoreError::Rejected(Rejection::AlreadyConsumed))
    } else if rows == kinds_len as u64 {
        Ok(())
    } else {
        Err(StoreError::Unknown)
    }
}

/// スコープの文字列名。未知の値は `None`（`SessionScope` は `non_exhaustive`。HOST-12）。
fn scope_name(scope: SessionScope) -> Option<&'static str> {
    match scope {
        SessionScope::Standard => Some("standard"),
        SessionScope::RecoveryPasskeyRegistration => Some("recovery_passkey_registration"),
        _ => None,
    }
}

/// 保存された文字列からスコープへ。知らない値は `None`（呼び出し側が `Unknown` に倒す）。
fn scope_from_name(name: &str) -> Option<SessionScope> {
    match name {
        "standard" => Some(SessionScope::Standard),
        "recovery_passkey_registration" => Some(SessionScope::RecoveryPasskeyRegistration),
        _ => None,
    }
}

/// 記録つきの更新の行数から契約の結果へ。0 行は期限切れ・失効・未知を区別しない（THRT-25）。
fn recorded_update_from_rows(rows: u64, kinds_len: usize) -> Result<(), StoreError> {
    if kinds_len == 0 {
        Err(StoreError::Unknown)
    } else if rows == 0 {
        Err(StoreError::Rejected(Rejection::Expired))
    } else if rows == kinds_len as u64 {
        Ok(())
    } else {
        Err(StoreError::Unknown)
    }
}

/// スコープの保存が 0 行だったときの分類。生きていてスコープがあるときだけ `AlreadyRegistered`。
/// 期限切れ・失効済み・未知が優先する（区別しない。THRT-25）。
fn scope_rejection(row: Option<(bool, bool)>) -> Rejection {
    match row {
        Some((true, true)) => Rejection::AlreadyRegistered,
        _ => Rejection::Expired,
    }
}

/// 期限の 2 つの制約の違反か。
fn is_lifetime_violation(code: Option<&str>, constraint: Option<&str>) -> bool {
    matches!(
        (code, constraint),
        (
            Some("23514"),
            Some(EXPIRY_AFTER_CREATION_CHECK | LIFETIME_LIMIT_CHECK)
        )
    )
}

/// SQLSTATE と制約名から契約の分類へ。既定は `Unknown`（AUDB-28）。
fn classify(code: Option<&str>, constraint: Option<&str>) -> StoreError {
    match (code, constraint) {
        (Some("23505"), Some(UNIQUE_KEY | LINEAGE_UNIQUE_KEY | HANDLE_UNIQUE_KEY)) => {
            StoreError::Rejected(Rejection::AlreadyRegistered)
        }
        // 専用の拒否の種別は無いので、期限の検査の違反は `Expired`（仮置き）。
        _ if is_lifetime_violation(code, constraint) => StoreError::Rejected(Rejection::Expired),
        (Some("40001" | "40P01"), _) => StoreError::Retryable,
        _ => StoreError::Unknown,
    }
}

fn classify_sqlx(e: &sqlx::Error) -> StoreError {
    match e {
        sqlx::Error::PoolTimedOut => StoreError::Retryable,
        sqlx::Error::Database(db) => classify(db.code().as_deref(), db.constraint()),
        _ => StoreError::Unknown,
    }
}

/// `SessionStore` の参照実装。
///
/// DB の誤りコード・文・値・ID は外へ出さない（AUDB-5・SECR-23）。時刻は引数だけを使う（AUDB-16）。
pub struct PgSessionStore {
    pool: PgPool,
}

impl PgSessionStore {
    /// 接続プールから作る。
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// 試験の準備専用の 1 行の登録。発行の契約の操作ではない（発行は TASK-213 ほか）。
    pub async fn seed_session(
        &self,
        id: &SessionId,
        created_at_ms: i64,
        auth_time_ms: i64,
        expires_at_ms: i64,
    ) -> Result<(), StoreError> {
        self.seed_row(id, [created_at_ms, auth_time_ms, expires_at_ms], None)
            .await
    }

    /// 試験の準備専用（仮称）: 通常のスコープを持つ [`Self::seed_session`]。変更の記録は書かない。
    /// 認可コードの交換は通常のスコープを条件にする（LIFE-29）。
    pub async fn seed_standard_session(
        &self,
        id: &SessionId,
        created_at_ms: i64,
        auth_time_ms: i64,
        expires_at_ms: i64,
    ) -> Result<(), StoreError> {
        self.seed_row(
            id,
            [created_at_ms, auth_time_ms, expires_at_ms],
            Some("standard"),
        )
        .await
    }

    // `times` は作成・認証・期限の時刻。
    async fn seed_row(
        &self,
        id: &SessionId,
        times: [i64; 3],
        scope: Option<&str>,
    ) -> Result<(), StoreError> {
        sqlx::query(SEED)
            .bind(session_id_sha256(id))
            .bind(times[0])
            .bind(times[1])
            .bind(times[2])
            .bind(idle_timeout_limit_ms())
            .bind(scope)
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(|e| classify_sqlx(&e))
    }

    /// 試験専用（`fault-injection` feature）: `at` の位置で失敗させ、rollback の完了を待ってから `Unknown` を返す。
    #[cfg(feature = "fault-injection")]
    pub fn rotate_session_with_notice_interrupted(
        &self,
        presented: &PresentedSession,
        record: Recorded<SessionRecord>,
        at: SessionRotationFault,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        self.rotate_with(presented, record, Some(at))
    }

    // 旧い行の失効・通知と新しい行の保存を 1 つのトランザクションで書く（SESS-10・AUDB-2・AUDB-62）。
    // `install_revocation_schema` で表を作ってあることが前提。試験専用で、合格は確定に数えない（ACPT-7）。
    fn rotate_with(
        &self,
        presented: &PresentedSession,
        record: Recorded<SessionRecord>,
        stop: RotationStop,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        let pool = self.pool.clone();
        let hash = session_id_sha256(&presented_session_id(presented));
        let (row, records) = record.into_parts();
        let kinds: Vec<ChangeKind> = records.iter().map(|r| r.kind()).collect();
        async move {
            // HOST-11・HOST-12: 受け付けない記録の組は DB に触れず失敗にする。
            let names = rotation_new_row_kind_names(&kinds).ok_or(StoreError::Unknown)?;
            let mut tx = pool.begin().await.map_err(|e| classify_sqlx(&e))?;
            match rotate_statements(&mut tx, &hash, &row, names, stop).await {
                Ok(()) => tx.commit().await.map_err(|e| classify_sqlx(&e)),
                Err(e) => {
                    // rollback の完了を待つ。drop だけに任せない（AUDB-62）。
                    let _ = tx.rollback().await;
                    Err(e)
                }
            }
        }
    }

    /// 試験の準備専用: 提示された値に対応する `SessionId`（`seed_session` などに渡す）。契約の操作ではない。
    pub fn session_id_for_presented(&self, presented: &PresentedSession) -> SessionId {
        presented_session_id(presented)
    }
}

impl fmt::Debug for PgSessionStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PgSessionStore(..)")
    }
}

impl SessionStore for PgSessionStore {
    fn insert_session(
        &self,
        record: Recorded<SessionRecord>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        let pool = self.pool.clone();
        let (row, records) = record.into_parts();
        let kinds: Vec<ChangeKind> = records.iter().map(|r| r.kind()).collect();
        async move {
            // HOST-12・HOST-11: 発行の記録が無い組・未知の種別は DB に触れず失敗にする。
            let names = kind_names_with(&kinds, ChangeKind::Issuance).ok_or(StoreError::Unknown)?;
            let n = names.len();
            insert_query(&row, names)
                .execute(&pool)
                .await
                .map_err(|e| classify_sqlx(&e))
                .and_then(|r| inserted_from_rows(r.rows_affected(), n))
        }
    }

    fn rotate_session_with_notice(
        &self,
        presented: &PresentedSession,
        record: Recorded<SessionRecord>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        self.rotate_with(presented, record, Default::default())
    }

    fn renew_session_value(
        &self,
        presented: &PresentedSession,
        renewal: Recorded<SessionRenewal>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        let pool = self.pool.clone();
        let old_key = session_id_sha256(&presented_session_id(presented));
        let (change, records) = renewal.into_parts();
        let new_key = row_key_from_value_hash(change.value_hash());
        let at_ms = change.at_ms();
        let kinds: Vec<ChangeKind> = records.iter().map(|r| r.kind()).collect();
        async move {
            // HOST-11・HOST-12: 受け付けない記録の組は DB に触れず失敗にする。
            let names = renewal_kind_names(&kinds).ok_or(StoreError::Unknown)?;
            let n = names.len();
            sqlx::query(RENEW)
                .bind(old_key)
                .bind(new_key)
                .bind(at_ms)
                .bind(names)
                .execute(&pool)
                .await
                .map_err(|e| classify_sqlx(&e))
                .and_then(|r| recorded_update_from_rows(r.rows_affected(), n))
        }
    }

    fn authenticate_session(
        &self,
        presented: &PresentedSession,
        now_ms: i64,
    ) -> impl std::future::Future<Output = Result<Option<AuthenticatedSession>, StoreError>> + Send
    {
        let pool = self.pool.clone();
        let id = presented_session_id(presented);
        let hash = session_id_sha256(&id);
        async move {
            let rows: Vec<(Vec<u8>,)> = sqlx::query_as(AUTHENTICATE)
                .bind(hash)
                .bind(now_ms)
                .fetch_all(&pool)
                .await
                .map_err(|e| classify_sqlx(&e))?;
            // 失効・期限切れ・未知・本人なしは区別せず `None`（THRT-25・SESS-21）。
            match rows.as_slice() {
                [] => Ok(None),
                // 保存値が本人として読めないときも fail-closed で `None`。
                [(bytes,)] => Ok(PrincipalId::new(bytes.clone())
                    .map(|principal| AuthenticatedSession::new(id, principal))),
                // UNIQUE と PK で起きない形。認証済みとして扱わない（AUDB-28）。
                _ => Err(StoreError::Unknown),
            }
        }
    }
    fn touch_session(
        &self,
        id: &SessionId,
        now_ms: i64,
        interval: SessionTouchInterval,
    ) -> impl std::future::Future<Output = Result<SessionTouchOutcome, StoreError>> + Send {
        let pool = self.pool.clone();
        let hash = session_id_sha256(id);
        let interval_ms = interval.as_millis();
        async move {
            let row = sqlx::query(TOUCH)
                .bind(hash)
                .bind(now_ms)
                .bind(interval_ms)
                .fetch_one(&pool)
                .await
                .map_err(|e| classify_sqlx(&e))?;
            let written: bool = row.try_get(0).map_err(|e| classify_sqlx(&e))?;
            let live: bool = row.try_get(1).map_err(|e| classify_sqlx(&e))?;
            touched_from_flags(written, live)
        }
    }

    fn revoke_session(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        let pool = self.pool.clone();
        let (change, records) = revocation.into_parts();
        let hash = session_id_sha256(change.id());
        let at_ms = change.at_ms();
        let kinds: Vec<ChangeKind> = records.iter().map(|r| r.kind()).collect();
        async move {
            // HOST-12・HOST-11: 失効の記録が無い組・未知の種別は DB に触れず失敗にする。
            let names =
                kind_names_with(&kinds, ChangeKind::Revocation).ok_or(StoreError::Unknown)?;
            let n = names.len();
            sqlx::query(REVOKE)
                .bind(hash)
                .bind(at_ms)
                .bind(names)
                .execute(&pool)
                .await
                .map_err(|e| classify_sqlx(&e))
                .and_then(|r| revoked_from_rows(r.rows_affected(), n))
        }
    }

    // TODO(#5592): 接続 ID の列はまだ持たない。実装まで DB に触れず失敗にする（HOST-12。安全側）。
    fn revoke_sessions_by_connection(
        &self,
        _revocation: Recorded<SessionOriginRevocation>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn record_session_reauthentication(
        &self,
        reauthentication: Recorded<SessionReauthentication>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        let pool = self.pool.clone();
        let (change, records) = reauthentication.into_parts();
        let hash = session_id_sha256(change.id());
        let at_ms = change.at_ms();
        let names: Option<Vec<String>> = records
            .iter()
            .map(|r| kind_name(r.kind()).map(str::to_owned))
            .collect();
        async move {
            // HOST-12・HOST-11: 未知の種別・記録 0 件は DB に触れず失敗にする。
            let names = names.ok_or(StoreError::Unknown)?;
            let n = names.len();
            if n == 0 {
                return Err(StoreError::Unknown);
            }
            sqlx::query(REAUTH)
                .bind(hash)
                .bind(at_ms)
                .bind(names)
                .execute(&pool)
                .await
                .map_err(|e| classify_sqlx(&e))
                .and_then(|r| recorded_update_from_rows(r.rows_affected(), n))
        }
    }

    fn session_authentication(
        &self,
        id: &SessionId,
        now_ms: i64,
    ) -> impl std::future::Future<Output = Result<Option<SessionAuthentication>, StoreError>> + Send
    {
        let pool = self.pool.clone();
        let hash = session_id_sha256(id);
        async move {
            let row: Option<(Option<i64>, Option<String>)> = sqlx::query_as(READ_AUTH)
                .bind(hash)
                .bind(now_ms)
                .fetch_optional(&pool)
                .await
                .map_err(|e| classify_sqlx(&e))?;
            let Some((auth_time_ms, scope)) = row else {
                return Ok(None);
            };
            // fail-closed: 保存値が既知でなければ `None`（制限なし）に倒さず失敗にする。
            let scope = match scope {
                None => None,
                Some(name) => Some(scope_from_name(&name).ok_or(StoreError::Unknown)?),
            };
            Ok(Some(SessionAuthentication::new(auth_time_ms, scope)))
        }
    }

    fn assign_session_scope(
        &self,
        assignment: Recorded<SessionScopeAssignment>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        let pool = self.pool.clone();
        let (change, records) = assignment.into_parts();
        let hash = session_id_sha256(change.id());
        let at_ms = change.at_ms();
        let scope = scope_name(change.scope());
        let kinds: Vec<ChangeKind> = records.iter().map(|r| r.kind()).collect();
        async move {
            let scope = scope.ok_or(StoreError::Unknown)?;
            let names = kind_names_with(&kinds, ChangeKind::Issuance).ok_or(StoreError::Unknown)?;
            let n = names.len();
            let mut tx = pool.begin().await.map_err(|e| classify_sqlx(&e))?;
            let r = assign_statements(&mut tx, &hash, scope, at_ms, names, n).await;
            match r {
                Ok(()) => tx.commit().await.map_err(|e| classify_sqlx(&e)),
                Err(e) => {
                    let _ = tx.rollback().await;
                    Err(e)
                }
            }
        }
    }

    fn list_principal_sessions(
        &self,
        principal: &PrincipalId,
        current: Option<&SessionId>,
        now_ms: i64,
    ) -> impl std::future::Future<Output = Result<Vec<PrincipalSessionSummary>, StoreError>> + Send
    {
        let pool = self.pool.clone();
        let principal = principal.as_bytes().to_vec();
        let current = current.map(session_id_sha256);
        async move {
            let rows = sqlx::query(LIST_PRINCIPAL)
                .bind(principal)
                .bind(now_ms)
                .bind(current)
                .fetch_all(&pool)
                .await
                .map_err(|e| classify_sqlx(&e))?;
            rows.iter()
                .map(|r| {
                    let col = |_: sqlx::Error| StoreError::Unknown;
                    let summary = PrincipalSessionSummary::new(
                        r.try_get("created_at_ms").map_err(col)?,
                        r.try_get("auth_time_ms").map_err(col)?,
                        r.try_get("last_active_at_ms").map_err(col)?,
                        r.try_get("expires_at_ms").map_err(col)?,
                        r.try_get("is_current").map_err(col)?,
                    );
                    with_stored_handle(summary, r.try_get("session_handle").map_err(col)?)
                })
                .collect()
        }
    }
}

async fn assign_statements(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    hash: &[u8],
    scope: &str,
    at_ms: i64,
    names: Vec<String>,
    n: usize,
) -> Result<(), StoreError> {
    let rows = sqlx::query(ASSIGN_SCOPE)
        .bind(hash)
        .bind(scope)
        .bind(at_ms)
        .bind(names)
        .execute(&mut **tx)
        .await
        .map_err(|e| classify_sqlx(&e))?
        .rows_affected();
    if rows == n as u64 {
        return Ok(());
    }
    if rows != 0 {
        return Err(StoreError::Unknown);
    }
    let row: Option<(bool, bool)> = sqlx::query_as(CLASSIFY_SCOPE)
        .bind(hash)
        .bind(at_ms)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| classify_sqlx(&e))?;
    Err(StoreError::Rejected(scope_rejection(row)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use fandhe_auth_secret::SecretString;

    // LIFE-29: 再認証の 2 文は通常のスコープを条件に持つ。
    #[test]
    fn reauthentication_writes_require_the_standard_scope() {
        for q in [REAUTH, RENEW] {
            assert!(q.contains("AND scope = 'standard' RETURNING"));
        }
    }

    // SESS-38・LIFE-29・AUDB-2: 条件の読み取りは行を共有ロックし、本人・未失効・期限・スコープを条件に持つ。
    #[test]
    fn the_acting_session_read_locks_the_row_with_every_condition() {
        for w in [
            "s.session_id_sha256 = $1",
            "p.principal_id = $2",
            "s.revoked_at_ms IS NULL",
            "$3 < s.expires_at_ms",
            "THEN $3 < s.last_active_at_ms + s.idle_timeout_ms ELSE false END",
            "s.scope = 'standard'",
            "FOR SHARE OF s",
        ] {
            assert!(LOCK_ACTING.contains(w), "{w}");
        }
        assert_eq!(scope_name(SessionScope::Standard), Some("standard"));
        assert_eq!(acting_from_rows(1), Ok(()));
        assert_eq!(
            acting_from_rows(0),
            Err(StoreError::Rejected(Rejection::AlreadyConsumed))
        );
        assert_eq!(acting_from_rows(2), Err(StoreError::Unknown));
    }

    // SESS-19: 重要な操作でない読み書きの文も、無操作の期限の条件をちょうど 1 回、決まった時刻の引数で持つ。
    #[test]
    fn each_statement_has_the_idle_condition_once() {
        for (name, sql, table, param) in [
            ("list", LIST_PRINCIPAL, "s.", "$2"),
            ("reauth", REAUTH, "", "$2"),
            ("renew", RENEW, "", "$3"),
            ("read auth", READ_AUTH, "", "$2"),
            ("assign scope", ASSIGN_SCOPE, "", "$3"),
            ("classify scope", CLASSIFY_SCOPE, "", "$2"),
        ] {
            let condition = format!(
                "AND CASE WHEN {table}last_active_at_ms <= 9223372036854775807 - {table}idle_timeout_ms \
                THEN {param} < {table}last_active_at_ms + {table}idle_timeout_ms ELSE false END"
            );
            assert_eq!(sql.matches(&condition).count(), 1, "{name}");
            assert_eq!(sql.matches("idle_timeout_ms").count(), 2, "{name}");
        }
    }

    // SESS-19: 表の CHECK の上限は core の上限と同じ値。
    #[test]
    fn the_schema_idle_limit_matches_the_core_limit() {
        let want = format!("idle_timeout_ms <= {})", idle_timeout_limit_ms());
        assert!(SCHEMA_SESSIONS.contains(&want), "{want}");
    }

    #[test]
    fn authenticate_is_one_read_only_statement() {
        let q = AUTHENTICATE.to_ascii_lowercase();
        assert!(q.starts_with("select "));
        for w in ["update", "insert", "delete", "now()", ";"] {
            assert!(!q.contains(w), "{w}");
        }
        assert!(q.contains("revoked_at_ms is null"));
        assert!(q.contains("$2 < s.expires_at_ms"));
        assert!(q.contains("$2 < s.last_active_at_ms + s.idle_timeout_ms"));
        assert!(q.contains("join session_principals"));
        assert!(!q.contains("$3"));
    }

    #[test]
    fn insert_is_one_statement_without_prior_read() {
        let q = INSERT_SESSION.to_ascii_lowercase();
        assert!(q.starts_with("with s as (insert into auth_sessions"));
        for w in ["select * ", "for update", "now()", ";", "update "] {
            assert!(!q.contains(w), "{w}");
        }
        assert!(q.contains("insert into session_principals"));
        assert!(q.contains("insert into session_change_records"));
    }

    #[test]
    fn inserted_rows_must_match_kinds() {
        assert_eq!(inserted_from_rows(1, 1), Ok(()));
        assert_eq!(inserted_from_rows(0, 0), Err(StoreError::Unknown));
        assert_eq!(inserted_from_rows(0, 1), Err(StoreError::Unknown));
        assert_eq!(inserted_from_rows(2, 1), Err(StoreError::Unknown));
    }

    #[test]
    fn lineage_key_conflict_is_already_registered() {
        let dup = StoreError::Rejected(Rejection::AlreadyRegistered);
        assert_eq!(classify(Some("23505"), Some(LINEAGE_UNIQUE_KEY)), dup);
        assert_eq!(classify(Some("23505"), Some(UNIQUE_KEY)), dup);
        assert_eq!(
            classify(Some("23505"), Some("session_principals_pkey")),
            StoreError::Unknown
        );
    }

    #[test]
    fn presented_id_is_derived_hex_digest() {
        let v = SecretString::new(crate::test_util::rand_secret());
        let a = PresentedSession::new(SecretString::new(v.expose().to_owned())).expect("p");
        let b = PresentedSession::new(SecretString::new(v.expose().to_owned())).expect("p");
        let c =
            PresentedSession::new(SecretString::new(crate::test_util::rand_secret())).expect("p");
        let (ia, ib, ic) = (
            presented_session_id(&a),
            presented_session_id(&b),
            presented_session_id(&c),
        );
        assert!(ia.expose() == ib.expose());
        assert!(ia.expose() != ic.expose());
        assert_eq!(ia.expose().len(), 64);
        assert!(
            ia.expose()
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );
        assert!(ia.expose() != v.expose());
        assert_eq!(session_id_sha256(&ia).len(), 32);
    }

    #[test]
    fn rotation_records_require_both_and_keep_extras() {
        use ChangeKind::{Issuance, Link, Revocation};
        for (kinds, want) in [
            (&[Issuance, Revocation][..], &["issuance"][..]),
            (&[Revocation, Issuance], &["issuance"]),
            (&[Issuance, Revocation, Link], &["issuance", "link"]),
            (&[Link, Revocation, Issuance], &["link", "issuance"]),
            (&[Issuance, Issuance, Revocation], &["issuance", "issuance"]),
        ] {
            let names = rotation_new_row_kind_names(kinds).expect("accepted");
            assert_eq!(names, want, "{kinds:?}");
        }
        for bad in [
            &[][..],
            &[Issuance],
            &[Revocation],
            &[Issuance, Issuance],
            &[Issuance, Link],
            &[Revocation, Link],
            &[Issuance, Revocation, Revocation],
        ] {
            assert_eq!(rotation_new_row_kind_names(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn kind_names_with_requires_the_named_kind() {
        use ChangeKind::{Issuance, Link, Revocation};
        for (kinds, want) in [
            (&[Issuance][..], &["issuance"][..]),
            (&[Issuance, Link], &["issuance", "link"]),
            (&[Link, Issuance], &["link", "issuance"]),
        ] {
            let names = kind_names_with(kinds, Issuance).expect("accepted");
            assert_eq!(names, want, "{kinds:?}");
        }
        for bad in [&[][..], &[Revocation], &[Link]] {
            assert_eq!(kind_names_with(bad, Issuance), None, "{bad:?}");
        }
        assert_eq!(kind_names_with(&[Issuance], Revocation), None);
    }

    #[test]
    fn renewal_records_require_one_reauthentication_and_no_revocation() {
        use ChangeKind::{Issuance, Link, Reauthentication, Revocation};
        for (kinds, want) in [
            (&[Reauthentication][..], &["reauthentication"][..]),
            (&[Reauthentication, Link], &["reauthentication", "link"]),
            (&[Link, Reauthentication], &["link", "reauthentication"]),
        ] {
            let names = renewal_kind_names(kinds).expect("accepted");
            assert_eq!(names, want, "{kinds:?}");
        }
        for bad in [
            &[][..],
            &[Issuance],
            &[Link],
            &[Revocation],
            &[Reauthentication, Reauthentication],
            &[Reauthentication, Revocation],
        ] {
            assert_eq!(renewal_kind_names(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn classify_branches() {
        assert_eq!(
            classify(Some("23505"), Some(UNIQUE_KEY)),
            StoreError::Rejected(Rejection::AlreadyRegistered)
        );
        assert_eq!(classify(Some("23505"), Some("other")), StoreError::Unknown);
        assert_eq!(classify(Some("23505"), None), StoreError::Unknown);
        assert_eq!(classify(Some("40001"), None), StoreError::Retryable);
        assert_eq!(classify(Some("40P01"), None), StoreError::Retryable);
        assert_eq!(classify(Some("XX000"), None), StoreError::Unknown);
        assert_eq!(classify(None, None), StoreError::Unknown);
    }

    #[test]
    fn only_the_lifetime_checks_are_rejections() {
        for name in [EXPIRY_AFTER_CREATION_CHECK, LIFETIME_LIMIT_CHECK] {
            assert_eq!(
                classify(Some("23514"), Some(name)),
                StoreError::Rejected(Rejection::Expired)
            );
        }
        assert_eq!(classify(Some("23514"), Some("other")), StoreError::Unknown);
        assert_eq!(classify(Some("23514"), None), StoreError::Unknown);
    }

    /// 表の制約の名前と式が、分類の定数と core の行を作る関数の上限に一致すること。
    #[test]
    fn lifetime_checks_match_the_record_constructor() {
        const CREATED: i64 = 1_000;
        const LIMIT_MS: i64 = LIFETIME_LIMIT_MS;
        let make = |expires| {
            SessionRecord::at_login(
                fandhe_auth_core::db_contract::SessionLineageId::new(vec![1]).expect("lineage"),
                PrincipalId::new(vec![1]).expect("principal"),
                SessionValueHash::new([0; 32]),
                CREATED,
                expires,
                fandhe_auth_core::auth_config::AuthConfig::new().session_idle_timeout(),
                CREATED,
            )
        };
        assert!(make(CREATED + LIMIT_MS).is_ok());
        assert!(make(CREATED + LIMIT_MS + 1).is_err());
        let limit = format!(
            "CONSTRAINT {LIFETIME_LIMIT_CHECK} \
            CHECK (CAST(expires_at_ms AS numeric) - CAST(created_at_ms AS numeric) <= {LIMIT_MS}))"
        );
        assert!(SCHEMA_SESSIONS.contains(&limit));
        let after = format!(
            "CONSTRAINT {EXPIRY_AFTER_CREATION_CHECK} CHECK (expires_at_ms > created_at_ms)"
        );
        assert!(SCHEMA_SESSIONS.contains(&after));
    }

    #[test]
    fn row_count_mapping() {
        use SessionTouchOutcome::{Recorded, Thinned};
        assert_eq!(touched_from_flags(true, true), Ok(Recorded));
        assert_eq!(touched_from_flags(false, true), Ok(Thinned));
        assert_eq!(
            touched_from_flags(false, false),
            Err(StoreError::Rejected(Rejection::Expired))
        );
        assert_eq!(revoked_from_rows(2, 2), Ok(()));
        assert_eq!(
            revoked_from_rows(0, 1),
            Err(StoreError::Rejected(Rejection::AlreadyConsumed))
        );
        assert_eq!(revoked_from_rows(1, 2), Err(StoreError::Unknown));
        assert_eq!(revoked_from_rows(0, 0), Err(StoreError::Unknown));
        assert_eq!(revoked_from_rows(1, 0), Err(StoreError::Unknown));
    }

    #[test]
    fn kind_names_match_check_constraint() {
        let all = [
            ChangeKind::Issuance,
            ChangeKind::Revocation,
            ChangeKind::Link,
            ChangeKind::Unlink,
            ChangeKind::PrincipalCreation,
            ChangeKind::FirstPasskeyGrantIssuance,
            ChangeKind::FirstPasskeyGrantConsumption,
            ChangeKind::Reauthentication,
        ];
        for k in all {
            let n = kind_name(k).expect("known kind");
            assert!(SCHEMA_RECORDS.contains(&format!("'{n}'")), "{n}");
        }
    }

    #[test]
    fn sql_shape_keeps_absolute_expiry_and_single_statement() {
        assert!(!TOUCH.contains(';'));
        assert_eq!(TOUCH.matches("UPDATE auth_sessions").count(), 1);
        let set = TOUCH.split("SET ").nth(1).unwrap();
        assert_eq!(set.split(" FROM").next().unwrap(), "last_active_at_ms = $2");
        for cond in [
            "revoked_at_ms IS NULL",
            "$2 < expires_at_ms",
            "$2 < last_active_at_ms + idle_timeout_ms",
            "$2 >= cur.last_active_at_ms + $3",
            "FOR NO KEY UPDATE",
        ] {
            assert!(TOUCH.contains(cond), "{cond}");
        }
        for sql in [TOUCH, REVOKE] {
            for col in ["expires_at_ms =", "created_at_ms =", "auth_time_ms ="] {
                assert!(!sql.contains(col), "{col}");
            }
        }
        assert!(REVOKE.contains("revoked_at_ms IS NULL"));
    }

    #[test]
    fn scope_names_round_trip_and_match_check() {
        for sc in [
            SessionScope::Standard,
            SessionScope::RecoveryPasskeyRegistration,
        ] {
            let n = scope_name(sc).expect("known");
            assert_eq!(scope_from_name(n), Some(sc));
            assert!(SCHEMA_SESSIONS.contains(&format!("'{n}'")), "{n}");
        }
        assert_eq!(scope_from_name("unknown"), None);
        assert_eq!(scope_from_name(""), None);
    }

    #[test]
    fn recorded_update_and_scope_classification() {
        assert_eq!(recorded_update_from_rows(2, 2), Ok(()));
        assert_eq!(
            recorded_update_from_rows(0, 1),
            Err(StoreError::Rejected(Rejection::Expired))
        );
        assert_eq!(recorded_update_from_rows(1, 2), Err(StoreError::Unknown));
        assert_eq!(recorded_update_from_rows(0, 0), Err(StoreError::Unknown));
        assert_eq!(
            scope_rejection(Some((true, true))),
            Rejection::AlreadyRegistered
        );
        assert_eq!(scope_rejection(Some((true, false))), Rejection::Expired);
        assert_eq!(scope_rejection(Some((false, true))), Rejection::Expired);
        assert_eq!(scope_rejection(None), Rejection::Expired);
    }

    #[test]
    fn reauth_and_scope_sql_keep_invariants() {
        let set = REAUTH
            .split("SET ")
            .nth(1)
            .unwrap()
            .split(" WHERE")
            .next()
            .unwrap();
        assert!(set.starts_with("auth_time_ms = GREATEST("));
        for col in ["expires_at_ms =", "created_at_ms =", "last_active_at_ms ="] {
            assert!(!REAUTH.contains(col), "{col}");
        }
        // `scope` は条件にだけ現れ、書き換えない。
        assert!(!set.contains("scope"));
        assert!(REAUTH.contains("AND scope = 'standard' RETURNING"));
        assert!(ASSIGN_SCOPE.contains("scope IS NULL"));
        assert!(!READ_AUTH.contains("UPDATE"));
    }

    #[test]
    fn renew_sql_changes_only_value_hash_and_auth_time() {
        let set = RENEW
            .split("SET ")
            .nth(1)
            .unwrap()
            .split(" WHERE")
            .next()
            .unwrap();
        assert_eq!(
            set,
            "session_id_sha256 = $2, auth_time_ms = GREATEST(auth_time_ms, $3)"
        );
        for cond in [
            "session_id_sha256 = $1",
            "$2::bytea <> $1::bytea",
            "revoked_at_ms IS NULL",
            "$3 < expires_at_ms",
        ] {
            assert!(RENEW.contains(cond), "{cond}");
        }
        assert!(!RENEW.contains("now()"));
        assert!(!RENEW.contains(';'));
    }

    #[test]
    fn hash_is_32_bytes_and_deterministic() {
        let a = SessionId::new("a-session-id-for-test").expect("id");
        let b = SessionId::new("another-session-id").expect("id");
        assert_eq!(session_id_sha256(&a).len(), 32);
        assert_eq!(session_id_sha256(&a), session_id_sha256(&a.clone()));
        assert_ne!(session_id_sha256(&a), session_id_sha256(&b));
    }
}

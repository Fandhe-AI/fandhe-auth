//! `TokenStore` の PostgreSQL 実装のうち、refresh の回転（AUDB-17）。試験専用で、本番の DB 実装ではない。
//!
//! 旧いものの条件付きの消費・新しいものの発行・記録を 1 トランザクションで書く。値は鍵なしの SHA-256 だけで保存する
//! （SECR-1・SECR-4）。消費済みの再提示は、系列の失効・失効した jti の記録・失効の通知の記録（outbox）を同じトランザクションで確定して `ReuseDetected` を返す（AUDB-18。#780）。
//! 持ち主が未失効の登録の系列なら、登録の失効・他の系列・通知も同じトランザクションで書く（AUDB-55。ロック順は登録の失効と同じ「登録、系列」。TASK-622 3/6）。
//! 通知の宛先（クライアント・`sid`）と内容は未充足で、系列との結び付けの表は仮置き。
//! 回転は系列の持ち主のセッションが有効で通常のスコープのときだけ成立し、持ち主の無い系列は拒否する（AUDB-48・LIFE-29）。系列 1 本の失効は `revoke_refresh_lineage`。
//! 失敗の注入は `fault-injection` feature（既定で無効）の `RefreshFault`・`ReuseFault` で行う（#779・#780）。
//! 系列のロックは排他の 1 回で、順は「系列、refresh」に固定する（AUDB-33。参照実装での形で、R は未決）。
//! 同時提示・途中失敗のもとでの記録と失効の整合は `tests/refresh_revocation_records_pg.rs` で読み返す（TASK-595 4/8）。
//! 参照実装の合格は組込み先の合格に数えず、AUDB-17・AUDB-18・AUDB-48 を確定にしない（ACPT-7）。

use std::fmt;

use fandhe_auth_core::db_contract::{
    AuthCodeClientId, ChangeKind, NewRefresh, Recorded, RefreshLineageRevocation, RefreshRotation,
    RefreshRotationOutcome, Rejection, StoreError, TokenStore,
};
use sqlx::PgPool;

use crate::issuance_transfer::{IssuanceRecordCopy, IssuanceRoute, read_copy};
use crate::revocation::{
    OUTBOX_SCHEMA, SCHEMA_AGENT_REGISTRATIONS, SCHEMA_LINEAGE_OWNERS, Tx,
    install_revocation_schema, new_id, revoke_registration_of_lineage,
};
use crate::session::SCHEMA_SESSIONS;

/// 系列。失効の列は #780 で表の形を変えずに済むよう今から持つ。
/// `lineage_uid` は保存先の写しに入れる系列の ID。連番の `lineage_id` は復元で戻り、別の系列が同じ番号を持ちうる（`AAUD-11`）。
pub(crate) const LINEAGES_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS refresh_lineages (\
    lineage_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, \
    client_id bytea NOT NULL CHECK (octet_length(client_id) > 0), \
    revoked_at_ms bigint, \
    lineage_uid uuid NOT NULL DEFAULT gen_random_uuid() UNIQUE)";

/// refresh。平文・可逆な形の列を持たない（SECR-1・SECR-4）。時刻は UTC ミリ秒の整数だけ（AUDB-16）。
pub(crate) const TOKENS_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS refresh_tokens (\
    refresh_sha256 bytea NOT NULL CHECK (octet_length(refresh_sha256) = 32), \
    jti bytea NOT NULL CHECK (octet_length(jti) > 0), \
    lineage_id bigint NOT NULL REFERENCES refresh_lineages (lineage_id), \
    expires_at_ms bigint NOT NULL, \
    consumed_at_ms bigint, \
    CONSTRAINT refresh_tokens_sha256_key PRIMARY KEY (refresh_sha256), \
    CONSTRAINT refresh_tokens_jti_key UNIQUE (jti))";

/// 記録の観測用の表。文字列・秘密値の自由な欄を持たない（HOST-10・SECR-23）。
pub(crate) const RECORDS_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS refresh_change_records (\
    lineage_id bigint NOT NULL REFERENCES refresh_lineages (lineage_id), \
    kind text NOT NULL CHECK (kind IN ('issuance', 'revocation')), \
    at_ms bigint NOT NULL, \
    jti bytea, \
    record_id uuid NOT NULL DEFAULT gen_random_uuid() UNIQUE)";

/// 系列と失効の通知の結び付け（表は仮置き）。系列 1 つにつき通知 1 件（`D-2026-12-31-3` の (3)(s)）。宛先・内容の欄は持たない（HOST-10・SECR-23）。
pub(crate) const NOTICE_TARGETS_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS refresh_lineage_notice_targets (\
    entry_id bytea PRIMARY KEY REFERENCES outbox_notices (entry_id), \
    lineage_id bigint NOT NULL UNIQUE REFERENCES refresh_lineages (lineage_id))";

const INSERT_LINEAGE: &str =
    "INSERT INTO refresh_lineages (client_id) VALUES ($1) RETURNING lineage_id";
const INSERT_TOKEN: &str = "INSERT INTO refresh_tokens \
    (refresh_sha256, jti, lineage_id, expires_at_ms) VALUES ($1, $2, $3, $4)";

/// 持ち主のセッションを先に排他（`FOR NO KEY UPDATE`）でロックする（結果は判定に使わない）。失効の経路の「セッション、系列」の順にそろえ、
/// `CONSUME` の系列のロックとの逆順（40P01）を避ける。回転は同じ行を `TOUCH_OWNER` で書くので、共有から格上げしない。判定は `CONSUME` の条件だけで行う（AUDB-2・AUDB-33）。
/// 発行先でないクライアントは 0 行で、何もロックしない（OPRV-53）。
const LOCK_OWNER_SESSION: &str = "SELECT s.row_id FROM refresh_tokens t \
    JOIN refresh_lineage_owners o ON o.lineage_id = t.lineage_id \
    JOIN auth_sessions s ON s.row_id = o.session_row_id \
    JOIN refresh_lineages l ON l.lineage_id = t.lineage_id \
    WHERE t.refresh_sha256 = $1 AND l.client_id = $2 FOR NO KEY UPDATE OF s";

/// 持ち主が登録の系列で、系列より先に登録の行を排他（`FOR NO KEY UPDATE`）でロックする（結果は判定に使わない）。
/// 登録の失効の「登録、系列」の順にそろえ、逆順の待ち（40P01）を避ける。共有から格上げしない（AUDB-19・AUDB-55）。
/// 持ち主が登録でないか、発行先でないクライアントなら 0 行で何もロックしない（OPRV-53）。
const LOCK_OWNER_REGISTRATION: &str = "SELECT a.registration_id FROM refresh_tokens t \
    JOIN refresh_lineage_owners o ON o.lineage_id = t.lineage_id \
    JOIN agent_registrations a ON a.registration_id = o.agent_registration_id \
    JOIN refresh_lineages l ON l.lineage_id = t.lineage_id \
    WHERE t.refresh_sha256 = $1 AND l.client_id = $2 FOR NO KEY UPDATE OF a";

/// 提示の値と発行先のクライアントから系列を引く（書かない）。発行先でなければ 0 行。
const LOOKUP_LINEAGE: &str = "SELECT t.lineage_id FROM refresh_tokens t \
    JOIN refresh_lineages l ON l.lineage_id = t.lineage_id \
    WHERE t.refresh_sha256 = $1 AND l.client_id = $2";

/// 条件付きの 1 文の消費。読んでから書かない（AUDB-2）。持ち主のセッションを `LOCK_OWNER_SESSION` で先にロックし、
/// 系列を排他（`FOR NO KEY UPDATE`）で 1 回だけロックしてから refresh を更新する（順は「セッション、登録、系列、refresh」。登録は `LOCK_OWNER_REGISTRATION` で先に取る。AUDB-33・AUDB-19・AUDB-55）。
/// 持ち主が認証セッションなら未失効・`$2 < s.expires_at_ms`・無操作の期限の内（ちょうどは期限切れ。SESS-19）・通常のスコープ（未保存の NULL は不成立。LIFE-29）、
/// 登録なら行があること、持ち主が無ければ 0 行（AUDB-48）。返すのは系列と、持ち主が認証セッションか。系列の発行先が `$3` でなければ 0 行。DB の時計は使わない（AUDB-16）。
const CONSUME: &str = "WITH l AS (SELECT l.lineage_id FROM refresh_lineages l \
    JOIN refresh_tokens t ON t.lineage_id = l.lineage_id \
    WHERE t.refresh_sha256 = $1 AND l.client_id = $3 AND l.revoked_at_ms IS NULL \
    AND EXISTS (SELECT 1 FROM refresh_lineage_owners o \
    LEFT JOIN auth_sessions s ON s.row_id = o.session_row_id \
    WHERE o.lineage_id = l.lineage_id AND (o.agent_registration_id IS NOT NULL \
    OR (s.revoked_at_ms IS NULL AND $2 < s.expires_at_ms \
    AND CASE WHEN s.last_active_at_ms <= 9223372036854775807 - s.idle_timeout_ms \
    THEN $2 < s.last_active_at_ms + s.idle_timeout_ms ELSE false END AND s.scope = 'standard'))) FOR NO KEY UPDATE OF l) \
    UPDATE refresh_tokens t SET consumed_at_ms = $2 FROM l \
    WHERE t.refresh_sha256 = $1 AND t.lineage_id = l.lineage_id \
    AND t.consumed_at_ms IS NULL AND $2 < t.expires_at_ms \
    RETURNING t.lineage_id, EXISTS (SELECT 1 FROM refresh_lineage_owners o \
    WHERE o.lineage_id = t.lineage_id AND o.session_row_id IS NOT NULL)";

/// 持ち主のセッションの最後の操作の時刻を、回転と同じトランザクションで進める（SESS-19・SESS-20。間引かない）。
/// 期限の和を `bigint` で表せない行は、誤りにせず不成立にする（`CASE` で和を取る前に見る）。
/// 後ろへ戻さず、書くのは `last_active_at_ms` だけ（SESS-18）。有効の条件を書き込みにも持ち、0 行なら回転を成立させない（AUDB-2）。
const TOUCH_OWNER: &str = "UPDATE auth_sessions s SET last_active_at_ms = GREATEST(s.last_active_at_ms, $2) \
    FROM refresh_lineage_owners o WHERE o.lineage_id = $1 AND s.row_id = o.session_row_id \
    AND s.revoked_at_ms IS NULL AND $2 < s.expires_at_ms \
    AND CASE WHEN s.last_active_at_ms <= 9223372036854775807 - s.idle_timeout_ms \
    THEN $2 < s.last_active_at_ms + s.idle_timeout_ms ELSE false END";

/// 0 行だったときの分類専用の読み取り。何も書かない。
/// 発行先でないクライアントには行が無いのと同じに読ませる（OPRV-53）。再利用の失効に入れない（AUDB-18・D-2026-12-29-2 の (3)(d)）。
const CLASSIFY_READ: &str = "SELECT t.consumed_at_ms IS NOT NULL, t.lineage_id, t.jti \
    FROM refresh_tokens t JOIN refresh_lineages l ON l.lineage_id = t.lineage_id \
    WHERE t.refresh_sha256 = $1 AND l.client_id = $2";

/// 返す ID は、記録の写しを保存先と照らす印（`AAUD-11`）。
const INSERT_RECORD: &str = "INSERT INTO refresh_change_records (lineage_id, kind, at_ms) \
    VALUES ($1, $2, $3) RETURNING record_id::text";

/// 再利用時の系列の失効。既に失効済みなら 0 行で、時刻を上書きしない。
const REVOKE_LINEAGE: &str = "UPDATE refresh_lineages SET revoked_at_ms = $2 \
    WHERE lineage_id = $1 AND revoked_at_ms IS NULL";

/// 失効した jti の記録（AUDB-18）。系列内の jti を全件、系列の失効と同じトランザクションで書く。
/// 失効の文の後の別の文にするのは、系列のロックを取った後のスナップショットで読み、先に commit した勝者の新しい jti も入れるため
/// （1 文の CTE は文頭のスナップショットで読み、取りこぼしうる）。SERIALIZABLE では refresh の行の競合が 40001 になり、再試行で再利用の経路に入る。
const INSERT_REVOCATION_RECORD: &str = "INSERT INTO refresh_change_records \
    (lineage_id, kind, at_ms, jti) \
    SELECT lineage_id, 'revocation', $2, jti FROM refresh_tokens WHERE lineage_id = $1";

/// 失効の通知の記録（AUDB-18）。同じトランザクションで outbox に 1 行と系列の結び付けを書く。
const INSERT_NOTICE: &str = "INSERT INTO outbox_notices (entry_id, jti) VALUES ($1, $2)";
const INSERT_NOTICE_TARGET: &str =
    "INSERT INTO refresh_lineage_notice_targets (entry_id, lineage_id) VALUES ($1, $2)";

/// 表を作る。試験の準備専用で migration ではない（本番の migration は組込み先）。
/// 再利用で登録も失効するので、登録・持ち主・記録・通知の結び付けの表も作る（AUDB-55）。
pub async fn install_token_schema(pool: &PgPool) -> Result<(), sqlx::Error> {
    install_revocation_schema(pool).await?;
    for ddl in [
        SCHEMA_SESSIONS,
        SCHEMA_AGENT_REGISTRATIONS,
        LINEAGES_SCHEMA,
        SCHEMA_LINEAGE_OWNERS,
        TOKENS_SCHEMA,
        RECORDS_SCHEMA,
        OUTBOX_SCHEMA,
        NOTICE_TARGETS_SCHEMA,
    ] {
        sqlx::query(ddl).execute(pool).await?;
    }
    Ok(())
}

/// `TokenStore` の参照実装。
///
/// 全文を 1 つの明示トランザクションに置き、どの誤りでも commit しない（AUDB-17・HOST-11・HOST-12）。
/// 成否不明は `Unknown` で成功に倒さない（AUDB-28）。DB の誤りコード・文・値は外へ出さない（AUDB-5・SECR-23）。
pub struct PgTokenStore {
    pool: PgPool,
}

impl PgTokenStore {
    /// 接続プールから作る。
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// 新しい系列を始め、未消費の refresh を 1 件置く。試験の準備専用で、契約の操作ではない。
    /// 未失効・通常のスコープで refresh の期限より長く生きる合成のセッションを作り、系列の持ち主にする（回転できる系列を 1 本作る）。
    /// 最初の発行の記録は書かない（認可コードの交換の範囲。TASK-589）。
    pub async fn seed_refresh(
        &self,
        first: &NewRefresh,
        client: &AuthCodeClientId,
    ) -> Result<(), StoreError> {
        let hash = refresh_sha256(first);
        let jti = first.jti().as_bytes().to_vec();
        let expires = first.expires_at_ms();
        let mut tx = self.pool.begin().await.map_err(|e| classify_sqlx(&e))?;
        let r = seed_statements(&mut tx, client.as_bytes(), &hash, &jti, expires).await;
        match r {
            Ok(()) => tx.commit().await.map_err(|e| classify_sqlx(&e)),
            Err(e) => {
                let _ = tx.rollback().await;
                Err(e)
            }
        }
    }
}

/// 系列と最初の未消費の refresh を同じトランザクションに置き、系列 ID を返す。試験の準備専用（TASK-608 3/8）。
pub(crate) async fn seed_lineage_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    first: &NewRefresh,
    client: &AuthCodeClientId,
) -> Result<i64, StoreError> {
    insert_lineage(
        tx,
        client.as_bytes(),
        &refresh_sha256(first),
        first.jti().as_bytes(),
        first.expires_at_ms(),
    )
    .await
}

/// 系列 1 行と未消費の refresh 1 行を置き、系列 ID を返す。持ち主は呼び出し側が同じトランザクションで結ぶ。
///
/// 値か jti の重複は `AlreadyRegistered`。拒否に見せない呼び出し側は写し直す。
pub(crate) async fn insert_lineage(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    client: &[u8],
    hash: &[u8],
    jti: &[u8],
    expires_at_ms: i64,
) -> Result<i64, StoreError> {
    let lineage: i64 = sqlx::query_scalar(INSERT_LINEAGE)
        .bind(client)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| classify_sqlx(&e))?;
    let n = sqlx::query(INSERT_TOKEN)
        .bind(hash)
        .bind(jti)
        .bind(lineage)
        .bind(expires_at_ms)
        .execute(&mut **tx)
        .await
        .map_err(|e| classify_sqlx(&e))?
        .rows_affected();
    expect_one(n)?;
    Ok(lineage)
}

/// 合成のセッション。ID のハッシュは OS の乱数で作る（実際のセッション ID ではない）。
/// 時刻は渡した refresh の期限の前後 12 時間（表の期限の制約の内で、セッションが refresh より長く生きる）。
const SEED_SESSION: &str = "INSERT INTO auth_sessions \
    (session_id_sha256, created_at_ms, auth_time_ms, expires_at_ms, last_active_at_ms, scope, idle_timeout_ms) \
    VALUES ($1, $2, $2, $3, $5, 'standard', LEAST(GREATEST($3::bigint::numeric - $2::bigint::numeric, 1), $4::bigint)::bigint) RETURNING row_id";
const HALF_DAY_MS: i64 = 12 * 60 * 60 * 1_000;
const SEED_OWNER: &str =
    "INSERT INTO refresh_lineage_owners (lineage_id, session_row_id) VALUES ($1, $2)";

async fn seed_statements(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    client: &[u8],
    hash: &[u8],
    jti: &[u8],
    expires: i64,
) -> Result<(), StoreError> {
    let mut sid = new_id()?;
    sid.extend(new_id()?);
    let session: i64 = sqlx::query_scalar(SEED_SESSION)
        .bind(sid)
        .bind(
            expires
                .checked_sub(HALF_DAY_MS)
                .ok_or(StoreError::Unknown)?,
        )
        .bind(
            expires
                .checked_add(HALF_DAY_MS)
                .ok_or(StoreError::Unknown)?,
        )
        .bind(crate::session::idle_timeout_limit_ms())
        // 回転の時刻は準備では渡らないので、refresh の期限までを無操作の期限の内にする（SESS-19）。
        .bind(expires)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| classify_sqlx(&e))?;
    let lineage = insert_lineage(tx, client, hash, jti, expires).await?;
    let n = sqlx::query(SEED_OWNER)
        .bind(lineage)
        .bind(session)
        .execute(&mut **tx)
        .await
        .map_err(|e| classify_sqlx(&e))?
        .rows_affected();
    expect_one(n)
}

/// 試験専用の失敗の注入点（仮称）。`fault-injection` feature（既定で無効）の build だけに現れ、
/// 既定の build の公開面にも本番の操作経路にも入らない。この feature は検証を外さず、止めた誤りは
/// 必ず rollback して `Unknown` で返す（DPOL-30〜32・CSRF-7 の対象外。試験は `tests/token_contract_pg.rs`）。
#[cfg(feature = "fault-injection")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshFault {
    /// 旧いものの消費の後。
    AfterConsume,
    /// 新しいものの発行の後。
    AfterIssue,
    /// 全部を書いた後、commit の直前。
    BeforeCommit,
}

/// 試験専用の失敗の注入点（再利用の経路。仮称）。`RefreshFault` と同じ扱いで、止めた誤りは必ず rollback して `Unknown` で返す。
/// 登録の失効の段の 6 点は、再利用で登録も失効する場合だけ当たる（`revoke_refresh_lineage_interrupted` では当たらない）。
#[cfg(feature = "fault-injection")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReuseFault {
    /// 系列の失効の後。
    AfterRevokeLineage,
    /// 失効した jti の記録の後。
    AfterRevocationRecords,
    /// 失効の通知の記録の後。
    AfterNotice,
    /// 登録の失効の後。
    AfterRegistrationRevoke,
    /// 登録に属する他の系列の失効の印の後、jti の記録の前。
    AfterSiblingLineages,
    /// 他の系列の jti の記録の後、変更記録の前。
    AfterSiblingRecords,
    /// 変更記録の後、outbox の前。
    AfterChangeRecord,
    /// 登録の失効の通知の outbox の後、宛先の結び付けの前。
    AfterRegistrationNotice,
    /// 全部を書いた後、commit の直前。
    BeforeCommit,
}

impl fmt::Debug for PgTokenStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PgTokenStore(..)")
    }
}

/// refresh の SHA-256（鍵なし。SECR-4）。平文は DB へ送らない（SECR-23）。
fn sha256_of(plain: &str) -> Vec<u8> {
    ring::digest::digest(&ring::digest::SHA256, plain.as_bytes())
        .as_ref()
        .to_vec()
}

fn refresh_sha256(r: &NewRefresh) -> Vec<u8> {
    // SECR-16: expose はハッシュ化の直前だけ。
    sha256_of(r.secret().expose())
}

/// 記録の種別名。未知の種別は `None`（`non_exhaustive`。飛ばさず操作ごと失敗させる。HOST-12）。
pub(crate) fn kind_name(kind: ChangeKind) -> Option<&'static str> {
    Some(match kind {
        ChangeKind::Issuance => "issuance",
        ChangeKind::Revocation => "revocation",
        _ => return None,
    })
}

/// 記録の種別を写し、成立の経路に要る `Issuance` が無ければ `None`（HOST-11・HOST-12）。
/// 回転は発行にあたるので、状態を変える前に検査して、記録の無い変更を作らない。
pub(crate) fn issuance_kinds(
    kinds: impl IntoIterator<Item = ChangeKind>,
) -> Option<Vec<&'static str>> {
    let names: Vec<&'static str> = kinds
        .into_iter()
        .map(kind_name)
        .collect::<Option<Vec<_>>>()?;
    names.contains(&"issuance").then_some(names)
}

/// 1 行の更新・挿入の行数から契約の結果へ。1 以外は成功に倒さない（AUDB-28）。
fn expect_one(rows_affected: u64) -> Result<(), StoreError> {
    if rows_affected == 1 {
        Ok(())
    } else {
        Err(StoreError::Unknown)
    }
}

/// SQLSTATE から契約の分類へ。既定は `Unknown`（AUDB-28）。
fn classify(code: Option<&str>) -> StoreError {
    match code {
        Some("40001" | "40P01") => StoreError::Retryable,
        // 一意制約違反は確定した拒否（登録済み）。成否不明に倒さない（AUDB-5・AUDB-30）。
        Some("23505") => StoreError::Rejected(Rejection::AlreadyRegistered),
        _ => StoreError::Unknown,
    }
}

fn classify_sqlx(e: &sqlx::Error) -> StoreError {
    match e {
        sqlx::Error::PoolTimedOut => StoreError::Retryable,
        sqlx::Error::Database(db) => classify(db.code().as_deref()),
        _ => StoreError::Unknown,
    }
}

/// 消費が 0 行だったときの拒否。未知・不一致・発行先でない・期限切れ・系列の失効済みは区別しない（THRT-25）。
/// 消費済みの再提示は呼び出し側が再利用として扱う（AUDB-18）。
fn uniform_rejection() -> StoreError {
    StoreError::Rejected(Rejection::Expired)
}

struct RotateArgs<'a> {
    presented: &'a [u8],
    client: &'a [u8],
    next_hash: &'a [u8],
    next_jti: &'a [u8],
    next_expires: i64,
    kinds: &'a [&'static str],
    now_ms: i64,
    /// 転送する写しを読み返すか。
    want_copy: bool,
    #[cfg(feature = "fault-injection")]
    stop: Option<RefreshFault>,
    #[cfg(feature = "fault-injection")]
    reuse_stop: Option<ReuseFault>,
}

/// 注入点に当たったら `Unknown` で止める（`fault-injection` の build だけ。`None` では何もしない）。
#[cfg(feature = "fault-injection")]
fn inject(a: &RotateArgs<'_>, at: RefreshFault) -> Result<(), StoreError> {
    if a.stop == Some(at) {
        Err(StoreError::Unknown)
    } else {
        Ok(())
    }
}

/// 再利用の経路の注入点。
#[cfg(feature = "fault-injection")]
fn inject_reuse(stop: Option<ReuseFault>, at: ReuseFault) -> Result<(), StoreError> {
    if stop == Some(at) {
        Err(StoreError::Unknown)
    } else {
        Ok(())
    }
}

impl PgTokenStore {
    /// 試験専用（`fault-injection` feature）: 再利用の経路の `at` の位置で失敗させる。消費済みの値を提示したときだけ当たる。
    #[cfg(feature = "fault-injection")]
    pub fn rotate_refresh_reuse_interrupted(
        &self,
        rotation: Recorded<RefreshRotation>,
        at: ReuseFault,
    ) -> impl std::future::Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send {
        let rotate = self.rotate_with(rotation, false, None, Some(at));
        async move { rotate.await.map(|(outcome, _)| outcome) }
    }

    /// 試験専用（`fault-injection` feature）: `at` の位置で失敗させ、rollback の完了を待ってから `Unknown` を返す。
    /// 契約の操作と同じ関数・同じ文を通る（文の写しを作らない）。
    #[cfg(feature = "fault-injection")]
    pub fn rotate_refresh_interrupted(
        &self,
        rotation: Recorded<RefreshRotation>,
        at: RefreshFault,
    ) -> impl std::future::Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send {
        let rotate = self.rotate_with(rotation, false, Some(at), None);
        async move { rotate.await.map(|(outcome, _)| outcome) }
    }

    /// 試験専用（`fault-injection` feature）: 系列の失効の `at` の位置で失敗させる。契約の操作と同じ関数・同じ文を通る。
    #[cfg(feature = "fault-injection")]
    pub fn revoke_refresh_lineage_interrupted(
        &self,
        revocation: Recorded<RefreshLineageRevocation>,
        at: ReuseFault,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        self.revoke_with(revocation, Some(at))
    }

    fn revoke_with(
        &self,
        revocation: Recorded<RefreshLineageRevocation>,
        #[cfg(feature = "fault-injection")] stop: Option<ReuseFault>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        let pool = self.pool.clone();
        let (change, records) = revocation.into_parts();
        // 平文は future に持ち込まない（SECR-16・SECR-23）。
        let presented = sha256_of(change.presented().secret().expose());
        let client = change.client().as_bytes().to_vec();
        let at_ms = change.at_ms();
        let known = records_have_revocation(records.iter().map(|r| r.kind()));
        async move {
            if !known {
                return Err(StoreError::Unknown);
            }
            let mut tx = pool.begin().await.map_err(|e| classify_sqlx(&e))?;
            let res = revoke_by_presented(
                &mut tx,
                &presented,
                &client,
                at_ms,
                #[cfg(feature = "fault-injection")]
                stop,
            )
            .await;
            match res {
                Ok(()) => tx.commit().await.map_err(|e| classify_sqlx(&e)),
                Err(e) => {
                    let _ = tx.rollback().await;
                    Err(e)
                }
            }
        }
    }

    /// 回転し、新しいものを発行したら commit 済みの発行の記録の写しも返す。
    /// 写しを作れない発行（持ち主の本人が引けない）は `Unknown` で巻き戻す。
    pub(crate) fn rotate_recorded(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> impl std::future::Future<Output = Result<RotatedWithRecords, StoreError>> + Send {
        self.rotate_with(
            rotation,
            true,
            #[cfg(feature = "fault-injection")]
            None,
            #[cfg(feature = "fault-injection")]
            None,
        )
    }

    fn rotate_with(
        &self,
        rotation: Recorded<RefreshRotation>,
        want_copy: bool,
        #[cfg(feature = "fault-injection")] stop: Option<RefreshFault>,
        #[cfg(feature = "fault-injection")] reuse_stop: Option<ReuseFault>,
    ) -> impl std::future::Future<Output = Result<RotatedWithRecords, StoreError>> + Send {
        let pool = self.pool.clone();
        let (change, records) = rotation.into_parts();
        // 平文は future に持ち込まない（SECR-16・SECR-23）。
        let presented = sha256_of(change.presented().secret().expose());
        let client = change.client().as_bytes().to_vec();
        let next_hash = refresh_sha256(change.next());
        let next_jti = change.next().jti().as_bytes().to_vec();
        let next_expires = change.next().expires_at_ms();
        let now_ms = change.now_ms();
        let kinds = issuance_kinds(records.iter().map(|r| r.kind()));
        async move {
            let kinds = kinds.ok_or(StoreError::Unknown)?;
            let args = RotateArgs {
                presented: &presented,
                client: &client,
                next_hash: &next_hash,
                next_jti: &next_jti,
                next_expires,
                kinds: &kinds,
                now_ms,
                want_copy,
                #[cfg(feature = "fault-injection")]
                stop,
                #[cfg(feature = "fault-injection")]
                reuse_stop,
            };
            let mut tx = pool.begin().await.map_err(|e| classify_sqlx(&e))?;
            // どの誤りでも rollback の完了を待ってから返す。drop だけに任せない。
            let outcome = match rotate_statements(&mut tx, &args).await {
                Ok(o) => o,
                Err(e) => {
                    let _ = tx.rollback().await;
                    return Err(e);
                }
            };
            // 再利用でも失効と記録を commit する（巻き戻さない。AUDB-18）。
            tx.commit().await.map_err(|e| classify_sqlx(&e))?;
            Ok(outcome)
        }
    }
}

impl TokenStore for PgTokenStore {
    fn rotate_refresh(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> impl std::future::Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send {
        let rotate = self.rotate_with(
            rotation,
            false,
            #[cfg(feature = "fault-injection")]
            None,
            #[cfg(feature = "fault-injection")]
            None,
        );
        async move { rotate.await.map(|(outcome, _)| outcome) }
    }

    fn revoke_refresh_lineage(
        &self,
        revocation: Recorded<RefreshLineageRevocation>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        self.revoke_with(
            revocation,
            #[cfg(feature = "fault-injection")]
            None,
        )
    }
}

/// 記録に `Revocation` があり、全ての種別が既知か（HOST-11・HOST-12。状態を変える前に検査する）。
fn records_have_revocation(kinds: impl IntoIterator<Item = ChangeKind>) -> bool {
    let names: Option<Vec<&'static str>> = kinds.into_iter().map(kind_name).collect();
    names.is_some_and(|n| n.contains(&"revocation"))
}

/// 提示の値で系列を引いて失効させる。未知・発行先でない・失効済みは何も書かず一様の拒否（THRT-25・OPRV-53）。
async fn revoke_by_presented(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    presented: &[u8],
    client: &[u8],
    at_ms: i64,
    #[cfg(feature = "fault-injection")] stop: Option<ReuseFault>,
) -> Result<(), StoreError> {
    lock_owner_session(tx, presented, client).await?;
    lock_owner_registration(tx, presented, client).await?;
    let lineage: Option<i64> = sqlx::query_scalar(LOOKUP_LINEAGE)
        .bind(presented)
        .bind(client)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| classify_sqlx(&e))?;
    let Some(lineage) = lineage else {
        return Err(uniform_rejection());
    };
    let done = revoke_lineage_tx(
        tx,
        lineage,
        at_ms,
        #[cfg(feature = "fault-injection")]
        stop,
    )
    .await?;
    if done {
        Ok(())
    } else {
        Err(uniform_rejection())
    }
}

/// 持ち主のセッションを排他（`FOR NO KEY UPDATE`）でロックするだけで、結果は判定に使わない。
async fn lock_owner_session(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    presented: &[u8],
    client: &[u8],
) -> Result<(), StoreError> {
    sqlx::query(LOCK_OWNER_SESSION)
        .bind(presented)
        .bind(client)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| classify_sqlx(&e))?;
    Ok(())
}

/// 持ち主の登録の行を排他ロックだけする（結果を判定に使わない）。系列より先に呼ぶ。
async fn lock_owner_registration(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    presented: &[u8],
    client: &[u8],
) -> Result<(), StoreError> {
    sqlx::query(LOCK_OWNER_REGISTRATION)
        .bind(presented)
        .bind(client)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| classify_sqlx(&e))?;
    Ok(())
}

/// トランザクション内の全文。commit・rollback は呼び出し側が行う。
async fn rotate_statements(
    tx: &mut Tx,
    a: &RotateArgs<'_>,
) -> Result<RotatedWithRecords, StoreError> {
    // 文 0: 持ち主のセッションのロックだけ（失効の経路と順をそろえる。判定には使わない）。
    lock_owner_session(tx, a.presented, a.client).await?;
    // 文 0b: 持ち主が登録なら登録の行を系列より先にロックする（登録の失効と同じ順。判定には使わない）。
    lock_owner_registration(tx, a.presented, a.client).await?;
    // 文 1: 旧いものの条件付き消費。0 行なら何も書かずに捨てる。
    let lineages: Vec<(i64, bool)> = sqlx::query_as(CONSUME)
        .bind(a.presented)
        .bind(a.now_ms)
        .bind(a.client)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| classify_sqlx(&e))?;
    let (lineage, session_owned) = match lineages.as_slice() {
        [one] => *one,
        [] => {
            let row: Option<(bool, i64, Vec<u8>)> = sqlx::query_as(CLASSIFY_READ)
                .bind(a.presented)
                .bind(a.client)
                .fetch_optional(&mut **tx)
                .await
                .map_err(|e| classify_sqlx(&e))?;
            return match row {
                // 再利用の検知は発行が無いので、写しは空。
                Some((true, lineage, _)) => revoke_on_reuse(tx, a, lineage)
                    .await
                    .map(|outcome| (outcome, Vec::new())),
                _ => Err(uniform_rejection()),
            };
        }
        _ => return Err(StoreError::Unknown),
    };
    #[cfg(feature = "fault-injection")]
    inject(a, RefreshFault::AfterConsume)?;

    // 文 2: 新しいものの発行（同じ系列）。
    let n = sqlx::query(INSERT_TOKEN)
        .bind(a.next_hash)
        .bind(a.next_jti)
        .bind(lineage)
        .bind(a.next_expires)
        .execute(&mut **tx)
        .await
        .map_err(|e| classify_sqlx(&e))?
        .rows_affected();
    expect_one(n)?;
    #[cfg(feature = "fault-injection")]
    inject(a, RefreshFault::AfterIssue)?;

    // 文 2b: 持ち主が認証セッションなら、最後の操作の時刻を進める。0 行は一様の拒否で、呼び出し側が全部を戻す。
    if session_owned {
        let n = sqlx::query(TOUCH_OWNER)
            .bind(lineage)
            .bind(a.now_ms)
            .execute(&mut **tx)
            .await
            .map_err(|e| classify_sqlx(&e))?
            .rows_affected();
        if n == 0 {
            return Err(uniform_rejection());
        }
        expect_one(n)?;
    }

    // 文 3: 記録。回転は発行にあたる。
    let mut records = Vec::new();
    for kind in a.kinds.iter().filter(|k| **k == "issuance") {
        let ids: Vec<String> = sqlx::query_scalar(INSERT_RECORD)
            .bind(lineage)
            .bind(kind)
            .bind(a.now_ms)
            .fetch_all(&mut **tx)
            .await
            .map_err(|e| classify_sqlx(&e))?;
        let [id] = <[String; 1]>::try_from(ids).map_err(|_| StoreError::Unknown)?;
        if a.want_copy {
            records.push(read_copy(tx, IssuanceRoute::Rotation, &id).await?);
        }
    }
    #[cfg(feature = "fault-injection")]
    inject(a, RefreshFault::BeforeCommit)?;
    Ok((RefreshRotationOutcome::Rotated, records))
}

type RotatedWithRecords = (RefreshRotationOutcome, Vec<IssuanceRecordCopy>);

/// 消費済みの提示: 系列を失効し、系列内の jti を全件記録し、失効の通知を記録する。新しいものは発行しない（AUDB-18）。
/// 全部を呼び出し側の同じトランザクションで書き、どれかが書けなければ呼び出し側が rollback する。
async fn revoke_on_reuse(
    tx: &mut Tx,
    a: &RotateArgs<'_>,
    lineage: i64,
) -> Result<RefreshRotationOutcome, StoreError> {
    revoke_lineage_tx(
        tx,
        lineage,
        a.now_ms,
        #[cfg(feature = "fault-injection")]
        a.reuse_stop,
    )
    .await?;
    // AUDB-55: 持ち主が未失効の登録なら、同じトランザクションで登録も失効する。系列が失効済みでも閉じる。
    revoke_registration_of_lineage(
        tx,
        lineage,
        a.now_ms,
        a.kinds,
        #[cfg(feature = "fault-injection")]
        a.reuse_stop,
    )
    .await?;
    Ok(RefreshRotationOutcome::ReuseDetected)
}

/// 系列の失効・jti の失効の記録・通知を同じトランザクションで書く。今回失効させたら `true`、既に失効済みなら何も書かず `false`。
pub(crate) async fn revoke_lineage_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    lineage: i64,
    at_ms: i64,
    #[cfg(feature = "fault-injection")] stop: Option<ReuseFault>,
) -> Result<bool, StoreError> {
    let revoked = sqlx::query(REVOKE_LINEAGE)
        .bind(lineage)
        .bind(at_ms)
        .execute(&mut **tx)
        .await
        .map_err(|e| classify_reuse_sqlx(&e))?
        .rows_affected();
    #[cfg(feature = "fault-injection")]
    inject_reuse(stop, ReuseFault::AfterRevokeLineage)?;
    // 既に失効済みなら記録も通知も重ねない。
    if revoked == 1 {
        let n = sqlx::query(INSERT_REVOCATION_RECORD)
            .bind(lineage)
            .bind(at_ms)
            .execute(&mut **tx)
            .await
            .map_err(|e| classify_reuse_sqlx(&e))?
            .rows_affected();
        // 系列には最低 1 件ある（提示された値）。0 件は不整合。
        if n == 0 {
            return Err(StoreError::Unknown);
        }
        #[cfg(feature = "fault-injection")]
        inject_reuse(stop, ReuseFault::AfterRevocationRecords)?;
        record_notice(tx, lineage).await?;
        #[cfg(feature = "fault-injection")]
        inject_reuse(stop, ReuseFault::AfterNotice)?;
        Ok(true)
    } else if revoked == 0 {
        Ok(false)
    } else {
        Err(StoreError::Unknown)
    }
}

/// 失効の通知を outbox に 1 行書き、系列と結び付ける。ID は OS の乱数（RVPG-8。仮置き）。
async fn record_notice(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    lineage: i64,
) -> Result<(), StoreError> {
    let entry_id = new_id()?;
    let jti = new_id()?;
    let n = sqlx::query(INSERT_NOTICE)
        .bind(&entry_id)
        .bind(&jti)
        .execute(&mut **tx)
        .await
        .map_err(|e| classify_reuse_sqlx(&e))?
        .rows_affected();
    expect_one(n)?;
    let n = sqlx::query(INSERT_NOTICE_TARGET)
        .bind(&entry_id)
        .bind(lineage)
        .execute(&mut **tx)
        .await
        .map_err(|e| classify_reuse_sqlx(&e))?
        .rows_affected();
    expect_one(n)
}

/// 再利用の経路の分類。一意違反（乱数 ID の衝突など）は確定した拒否にせず `Unknown`（AUDB-28）。
fn classify_reuse(code: Option<&str>) -> StoreError {
    match code {
        Some("40001" | "40P01") => StoreError::Retryable,
        _ => StoreError::Unknown,
    }
}

fn classify_reuse_sqlx(e: &sqlx::Error) -> StoreError {
    match e {
        sqlx::Error::PoolTimedOut => StoreError::Retryable,
        sqlx::Error::Database(db) => classify_reuse(db.code().as_deref()),
        _ => StoreError::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use fandhe_auth_core::db_contract::RefreshJti;
    use fandhe_auth_secret::SecretString;

    use super::*;
    use crate::test_util::rand_secret;

    fn next(s: &str) -> NewRefresh {
        NewRefresh::new(
            RefreshJti::new(vec![1; 16]).expect("jti"),
            SecretString::new(s.to_owned()),
            10,
        )
        .expect("refresh")
    }

    #[test]
    fn revocation_record_statement_binds_lineage_and_no_db_clock() {
        assert!(INSERT_REVOCATION_RECORD.contains("lineage_id = $1"));
        assert!(INSERT_REVOCATION_RECORD.contains("'revocation', $2"));
        assert!(!INSERT_REVOCATION_RECORD.to_lowercase().contains("now()"));
    }

    #[test]
    fn classify_branches() {
        assert_eq!(classify(Some("40001")), StoreError::Retryable);
        assert_eq!(classify(Some("40P01")), StoreError::Retryable);
        assert_eq!(
            classify(Some("23505")),
            StoreError::Rejected(Rejection::AlreadyRegistered)
        );
        assert_eq!(classify(None), StoreError::Unknown);
    }

    #[test]
    fn reuse_classification_never_rejects() {
        assert_eq!(classify_reuse(Some("40001")), StoreError::Retryable);
        assert_eq!(classify_reuse(Some("40P01")), StoreError::Retryable);
        assert_eq!(classify_reuse(Some("23505")), StoreError::Unknown);
        assert_eq!(classify_reuse(None), StoreError::Unknown);
    }

    #[test]
    fn notice_statements_use_no_db_clock_and_bind_ids() {
        for q in [INSERT_NOTICE, INSERT_NOTICE_TARGET, NOTICE_TARGETS_SCHEMA] {
            assert!(!q.to_lowercase().contains("now()"));
        }
        assert!(INSERT_NOTICE.contains("entry_id") && INSERT_NOTICE.contains("jti"));
        assert!(NOTICE_TARGETS_SCHEMA.contains("lineage_id bigint NOT NULL UNIQUE"));
    }

    #[test]
    fn expect_one_only_accepts_one() {
        assert_eq!(expect_one(1), Ok(()));
        assert_eq!(expect_one(0), Err(StoreError::Unknown));
        assert_eq!(expect_one(2), Err(StoreError::Unknown));
    }

    #[test]
    fn rejection_is_uniform() {
        assert_eq!(
            uniform_rejection(),
            StoreError::Rejected(Rejection::Expired)
        );
    }

    #[test]
    fn record_kinds_need_issuance_and_known_kinds() {
        assert_eq!(
            issuance_kinds([ChangeKind::Issuance, ChangeKind::Revocation]),
            Some(vec!["issuance", "revocation"])
        );
        assert_eq!(
            issuance_kinds([ChangeKind::Issuance]),
            Some(vec!["issuance"])
        );
        assert_eq!(issuance_kinds([ChangeKind::Revocation]), None);
        assert_eq!(issuance_kinds([ChangeKind::Link]), None);
        assert_eq!(issuance_kinds([]), None);
    }

    #[test]
    fn kind_names_are_distinct() {
        assert_ne!(
            kind_name(ChangeKind::Issuance),
            kind_name(ChangeKind::Revocation)
        );
    }

    #[test]
    fn hash_is_32_bytes_deterministic_and_not_plaintext() {
        let s = rand_secret();
        let h = refresh_sha256(&next(&s));
        assert_eq!(h.len(), 32);
        assert_eq!(h, refresh_sha256(&next(&s)));
        assert_ne!(h, refresh_sha256(&next(&rand_secret())));
        assert_ne!(h, s.as_bytes());
    }

    #[test]
    fn consume_statement_has_every_condition_and_no_db_clock() {
        for want in [
            "consumed_at_ms IS NULL",
            "revoked_at_ms IS NULL",
            "$2 < t.expires_at_ms",
            "FOR NO KEY UPDATE OF l",
            "s.revoked_at_ms IS NULL AND $2 < s.expires_at_ms",
            "$2 < s.last_active_at_ms + s.idle_timeout_ms",
            "s.scope = 'standard'",
            "o.agent_registration_id IS NOT NULL",
            "refresh_lineage_owners o",
            "l.client_id = $3",
        ] {
            assert!(CONSUME.contains(want), "missing condition");
        }
        // 分類と失効の引き当ても発行先を条件にし、発行先を書き換える文は無い。
        for q in [
            CLASSIFY_READ,
            LOOKUP_LINEAGE,
            LOCK_OWNER_SESSION,
            LOCK_OWNER_REGISTRATION,
        ] {
            assert!(q.contains("l.client_id = $2"));
        }
        assert!(!REVOKE_LINEAGE.contains("client_id"));
        for q in [
            CONSUME,
            LOCK_OWNER_SESSION,
            LOCK_OWNER_REGISTRATION,
            LOOKUP_LINEAGE,
            SEED_SESSION,
        ] {
            assert!(!q.to_lowercase().contains("now()"));
        }
        assert!(LOCK_OWNER_SESSION.contains("FOR NO KEY UPDATE OF s"));
        assert!(LOCK_OWNER_REGISTRATION.contains("FOR NO KEY UPDATE OF a"));
        assert!(LOCK_OWNER_REGISTRATION.contains("agent_registrations"));
        assert!(LOCK_OWNER_REGISTRATION.contains("$1"));
        assert!(!CONSUME.contains("FOR SHARE"), "no lock upgrade");
        for want in [
            "SET last_active_at_ms = GREATEST(s.last_active_at_ms, $2)",
            "s.revoked_at_ms IS NULL AND $2 < s.expires_at_ms",
            "$2 < s.last_active_at_ms + s.idle_timeout_ms",
        ] {
            assert!(TOUCH_OWNER.contains(want), "missing condition");
        }
        assert!(!TOUCH_OWNER.to_lowercase().contains("now()"));
    }

    #[test]
    fn lineage_revocation_needs_revocation_kind() {
        assert!(records_have_revocation([ChangeKind::Revocation]));
        assert!(records_have_revocation([
            ChangeKind::Issuance,
            ChangeKind::Revocation
        ]));
        assert!(!records_have_revocation([ChangeKind::Issuance]));
        assert!(!records_have_revocation([ChangeKind::Link]));
        assert!(!records_have_revocation([]));
    }
}

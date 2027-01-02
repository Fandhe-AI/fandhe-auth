//! `LedgerApplicationStore` の PostgreSQL 参照実装（TASK-616 5/8。AUDB-68）。試験専用で、本番の保存先ではない。
//!
//! - 表は業務の DB に置く。台帳の DB とは別。
//! - 呼び出し元の義務: 復元か書き込みの失敗かの判定の結果か、運用担当の記録を固定する前に再適用を呼ばない（ORST-13）。
//! - 本人の状態の表を読むのは今は招待の発行・消費・照会・取り消しと、再招待の発行・消費
//!   （[`crate::invitation`]・`crate::reinvitation`）と停止・再開・削除（`crate::principal_state`）だけで、API Key・連絡先・接続・退役した鍵の表は、まだどの認証・発行・鍵の登録の経路からも読まれない。
//!   読む経路の追跡先（割り当ては Claude の読み）: 本人の状態のほかの経路 TODO(#2327)、API Key TODO(#5668)、
//!   連絡先 TODO(#1732)、接続 TODO(#5537)、退役した鍵 TODO(#1588)（再登録の拒否は #1588 の追記で追う）。
//!   また、停止・削除・passkey の削除（復旧での全削除を含む）の適用で、既存のセッション・refresh・エージェントの
//!   登録を失効させることを定めていない（未決。TODO(#8324)）。それらが使えるまま残るうちや、読む経路の無い種類が
//!   あるうちは、呼び出し元は `Ok` を理由に発行を再開しない（`ORST-5`・`ORST-7`・`AUDB-47`・`LIFE-32`・`SESS-33`）。
//! - ID の受理の範囲は台帳（`bytea`。長さの上限なし）に合わせる。適用先の ID の列は `bytea` にし、一意性は
//!   ID の SHA-256 の一意索引で持つ（失効した credential の表は hash の排他制約）。生成列は値がダンプに出ないので使わない。
//!   `text` の `signing_keys.kid` に入らない `kid` の退役は、退役の表にだけ残す。
//! - 行のロックは「適用した番号の行 → 対象の状態 → 番号の行」の順。番号を進める通常の操作も同じ順にする。
//!   再適用は番号の順、停止・再開・削除は ID の順で状態の行をロックするので、重なると `Retryable` になりうる。
//! - `ledger_id` の列は、アプリの役割に更新の権限を与えない（列ごとの権限で絞る）。登録は運用担当の役割で行う。
//!   この参照実装は権限を分けていない。組込み先の義務。
//!
//! 合格は組込み先の合格に数えず、AUDB-68・ORST-5 の確定にならない（ACPT-7）。名前は仮称で人の確認待ち。

use std::collections::BTreeSet;
use std::fmt;

use fandhe_auth_core::db_contract::{
    LedgerApplicationStore, LedgerApplyError, LedgerEntryKind, LedgerGapSettlement, LedgerId,
    LedgerIdRegistration, LedgerReapplyBatch, LedgerReapplyReport, LedgerRecord, LedgerSeq,
    LedgerSeqMatch, LedgerTarget, LedgerTip, Rejection, StoreError,
};
use fandhe_auth_core::external_login::ConnectionId;
use sqlx::{PgConnection, PgPool};

/// 適用済みの番号と確かめた番号（1 行だけ。確かめた番号の 0 は未確認）と、登録した台帳の ID（未登録は NULL）。初期値の投入は適用し直しても番号を戻さない。
pub(crate) const STATE_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS public.ledger_application_state (\
    state_id smallint PRIMARY KEY CHECK (state_id = 1), \
    applied_seq bigint NOT NULL CHECK (applied_seq >= 0), \
    confirmed_seq bigint NOT NULL DEFAULT 0, \
    CHECK (confirmed_seq >= 0 AND confirmed_seq <= applied_seq)); \
    ALTER TABLE public.ledger_application_state \
    ADD COLUMN IF NOT EXISTS ledger_id bytea CHECK (octet_length(ledger_id) = 16); \
    INSERT INTO public.ledger_application_state (state_id, applied_seq) VALUES (1, 0) \
    ON CONFLICT (state_id) DO NOTHING";

/// 適用した番号の 1 件ずつの記録。区分は適用と欠番。欠番は書き手を持たない。
pub(crate) const APPLIED_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS public.ledger_applied_records (\
    seq bigint PRIMARY KEY CHECK (seq >= 1), \
    writer bytea CHECK (octet_length(writer) = 16), \
    disposition text NOT NULL DEFAULT 'applied' CHECK (disposition IN ('applied', 'gap')), \
    CHECK (disposition <> 'gap' OR writer IS NULL))";

/// 本人ごとの状態。復元で本人の行が無くても残すので、外部キーは張らない。
pub(crate) const PRINCIPAL_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS public.principal_ledger_states (\
    principal_id bytea NOT NULL CHECK (octet_length(principal_id) > 0), \
    state text CHECK (state IN ('active', 'suspended', 'deleted')), \
    state_seq bigint CHECK (state_seq >= 1), \
    api_keys_revoked_seq bigint CHECK (api_keys_revoked_seq >= 1), \
    contact_reconfirm_seq bigint CHECK (contact_reconfirm_seq >= 1), \
    CHECK (state_seq IS NULL OR state IS NOT NULL)); \
    CREATE UNIQUE INDEX IF NOT EXISTS principal_ledger_states_id_key \
    ON public.principal_ledger_states ((sha256(principal_id)))";

/// 接続ごとの状態。
pub(crate) const CONNECTION_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS public.connection_ledger_states (\
    connection_id bytea NOT NULL CHECK (octet_length(connection_id) > 0), \
    disabled boolean NOT NULL, \
    seq bigint NOT NULL CHECK (seq >= 1)); \
    CREATE UNIQUE INDEX IF NOT EXISTS connection_ledger_states_id_key \
    ON public.connection_ledger_states ((sha256(connection_id)))";

/// 退役した kid。復元で鍵の行が無くても残すので、外部キーは張らない（ORST-7）。
pub(crate) const SIGNING_KEY_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS public.signing_key_ledger_states (\
    kid bytea NOT NULL CHECK (octet_length(kid) > 0), \
    retired_at bigint NOT NULL, \
    seq bigint NOT NULL CHECK (seq >= 1)); \
    CREATE UNIQUE INDEX IF NOT EXISTS signing_key_ledger_states_id_key \
    ON public.signing_key_ledger_states ((sha256(kid)))";

/// 欠番の操作の監査の記録（`AUDB-70`・`HOST-12`）。この実装は書き足すだけで、更新も削除もしない。
pub(crate) const SETTLEMENT_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS public.ledger_gap_settlements (\
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, \
    operator_id bytea NOT NULL CHECK (octet_length(operator_id) > 0), \
    at_ms bigint NOT NULL, \
    ledger_id bytea NOT NULL CHECK (octet_length(ledger_id) = 16), \
    seqs bigint[] NOT NULL)";

const INSERT_SETTLEMENT: &str = "INSERT INTO public.ledger_gap_settlements \
    (operator_id, at_ms, ledger_id, seqs) VALUES ($1, $2, $3, $4)";
const READ_COMMITTED: &str = "SET TRANSACTION ISOLATION LEVEL READ COMMITTED";
const APPLIED_SEQ: &str =
    "SELECT applied_seq FROM public.ledger_application_state WHERE state_id = 1";
const LOCK_APPLIED_SEQ: &str =
    "SELECT applied_seq FROM public.ledger_application_state WHERE state_id = 1 FOR UPDATE";
const LEDGER_ID: &str = "SELECT ledger_id FROM public.ledger_application_state WHERE state_id = 1";
/// 未登録のときだけ書く。書き換える文は置かないので、登録した値は変わらない。
const REGISTER_LEDGER_ID: &str = "UPDATE public.ledger_application_state SET ledger_id = $1 \
    WHERE state_id = 1 AND ledger_id IS NULL";
const CONFIRMED_SEQ: &str =
    "SELECT confirmed_seq FROM public.ledger_application_state WHERE state_id = 1";
/// 適用済みの番号が渡された番号と等しいときだけ進め、戻さない（AUDB-70）。
const CONFIRM: &str = "UPDATE public.ledger_application_state SET confirmed_seq = $1 \
    WHERE state_id = 1 AND applied_seq = $1 AND confirmed_seq < $1";
const ADVANCE: &str = "UPDATE public.ledger_application_state SET applied_seq = $1 \
    WHERE state_id = 1 AND applied_seq < $1";
const MARK_APPLIED: &str = "INSERT INTO public.ledger_applied_records (seq, writer) VALUES ($1, $2) \
    ON CONFLICT (seq) DO NOTHING RETURNING seq";
const APPLIED_WRITER: &str =
    "SELECT writer, disposition = 'applied' FROM public.ledger_applied_records WHERE seq = $1";
/// 昇順に入れて、並行する適用とのロックの順をそろえる。
const INSERT_GAPS: &str = "INSERT INTO public.ledger_applied_records (seq, disposition) \
    SELECT s, 'gap' FROM unnest($1::bigint[]) AS s ORDER BY s ON CONFLICT (seq) DO NOTHING";
/// 挿入とは別の文にする。READ COMMITTED で、並行して確定した別の区分の行が見える。
const COUNT_GAPS: &str = "SELECT count(*) FROM public.ledger_applied_records \
    WHERE seq = ANY($1) AND disposition = 'gap'";
const APPLIED_AFTER: &str =
    "SELECT seq FROM public.ledger_applied_records WHERE seq > $1 ORDER BY seq LIMIT $2";
/// 1 回に読む適用済みの番号の上限。欠番の後ろが増えても、番号の行のロック中に読む量を抑える。
const APPLIED_PAGE: u16 = 1000;

const REVOKE_CREDENTIAL: &str = "INSERT INTO credential_revocations (credential_id, revoked_at_ms) \
    VALUES ($1, $2) \
    ON CONFLICT ON CONSTRAINT credential_revocations_credential_id_excl DO NOTHING";
/// 停止・再開。削除済みは変えず、より大きい番号の記録だけを反映する（ORST-5）。
const SET_STATE: &str = "INSERT INTO public.principal_ledger_states AS t \
    (principal_id, state, state_seq) VALUES ($1, $2, $3) \
    ON CONFLICT ((sha256(principal_id))) DO UPDATE SET state = EXCLUDED.state, state_seq = EXCLUDED.state_seq \
    WHERE t.principal_id = EXCLUDED.principal_id AND t.state IS DISTINCT FROM 'deleted' \
    AND (t.state_seq IS NULL OR t.state_seq < EXCLUDED.state_seq)";
/// 削除は番号の前後によらず勝ち、戻らない（ORST-5）。
const SET_DELETED: &str = "INSERT INTO public.principal_ledger_states AS t \
    (principal_id, state, state_seq) VALUES ($1, 'deleted', $2) \
    ON CONFLICT ((sha256(principal_id))) DO UPDATE SET state = 'deleted', state_seq = \
    CASE WHEN t.state = 'deleted' THEN GREATEST(t.state_seq, EXCLUDED.state_seq) \
    ELSE EXCLUDED.state_seq END WHERE t.principal_id = EXCLUDED.principal_id";
pub(crate) const REVOKE_API_KEYS: &str = "INSERT INTO public.principal_ledger_states AS t \
    (principal_id, api_keys_revoked_seq) VALUES ($1, $2) \
    ON CONFLICT ((sha256(principal_id))) DO UPDATE SET api_keys_revoked_seq = \
    GREATEST(t.api_keys_revoked_seq, EXCLUDED.api_keys_revoked_seq) \
    WHERE t.principal_id = EXCLUDED.principal_id";
const RECONFIRM_CONTACT: &str = "INSERT INTO public.principal_ledger_states AS t \
    (principal_id, contact_reconfirm_seq) VALUES ($1, $2) \
    ON CONFLICT ((sha256(principal_id))) DO UPDATE SET contact_reconfirm_seq = \
    GREATEST(t.contact_reconfirm_seq, EXCLUDED.contact_reconfirm_seq) \
    WHERE t.principal_id = EXCLUDED.principal_id";
/// 鍵の行の有無によらず退役を残す（再登録の拒否は TODO(#1588)。再登録の拒否は #1588 の追記で追う）。
const KEEP_RETIRED_KEY: &str = "INSERT INTO public.signing_key_ledger_states AS t \
    (kid, retired_at, seq) VALUES ($1, $2, $3) \
    ON CONFLICT ((sha256(kid))) DO UPDATE SET \
    seq = GREATEST(t.seq, EXCLUDED.seq) WHERE t.kid = EXCLUDED.kid";
const RETIRE_KEY: &str = "UPDATE signing_keys SET state = 'retired', retired_at = $2 \
    WHERE kid = $1 AND state <> 'retired'";
const SET_CONNECTION: &str = "INSERT INTO public.connection_ledger_states AS t \
    (connection_id, disabled, seq) VALUES ($1, $2, $3) \
    ON CONFLICT ((sha256(connection_id))) DO UPDATE SET disabled = EXCLUDED.disabled, seq = EXCLUDED.seq \
    WHERE t.connection_id = EXCLUDED.connection_id AND t.seq < EXCLUDED.seq";
const CONNECTION_STATE: &str = "SELECT disabled FROM public.connection_ledger_states \
    WHERE sha256(connection_id) = sha256($1) AND connection_id = $1";

/// 同じハッシュで別の ID の行があれば真。一意索引はハッシュだけなので、各 `DO UPDATE` は元の ID の一致を条件にし、
/// 書いた後に確かめる。並行で確定した衝突の行も見えるので、0 行のまま成功にせず `Err` で巻き戻る。
/// SHA-256 の衝突が前提で、試験では確かめられない。
const OTHER_PRINCIPAL: &str = "SELECT EXISTS (SELECT 1 FROM public.principal_ledger_states \
    WHERE sha256(principal_id) = sha256($1) AND principal_id <> $1)";
const OTHER_KID: &str = "SELECT EXISTS (SELECT 1 FROM public.signing_key_ledger_states \
    WHERE sha256(kid) = sha256($1) AND kid <> $1)";
const OTHER_CONNECTION: &str = "SELECT EXISTS (SELECT 1 FROM public.connection_ledger_states \
    WHERE sha256(connection_id) = sha256($1) AND connection_id <> $1)";

/// 表を作る。試験の準備専用で migration ではない（本番の migration は組込み先）。
///
/// 再適用には `credential_revocations`（`install_revocation_schema`）と
/// `signing_keys`（`install_signing_key_schema`）の表も要る。
pub async fn install_ledger_application_schema(pool: &PgPool) -> Result<(), sqlx::Error> {
    // 複数の文を持つ定数があるので `raw_sql` で流す。
    sqlx::raw_sql(STATE_SCHEMA).execute(pool).await?;
    sqlx::raw_sql(APPLIED_SCHEMA).execute(pool).await?;
    sqlx::raw_sql(PRINCIPAL_SCHEMA).execute(pool).await?;
    sqlx::raw_sql(SIGNING_KEY_SCHEMA).execute(pool).await?;
    sqlx::raw_sql(SETTLEMENT_SCHEMA).execute(pool).await?;
    sqlx::raw_sql(CONNECTION_SCHEMA)
        .execute(pool)
        .await
        .map(|_| ())
}

/// 記録 1 件の適用先。ID を生のまま持つので、`Debug` は付けない（SECR-23）。
enum Effect<'a> {
    RevokeCredential(&'a [u8]),
    /// 停止は API Key・PAT のまとめての失効を兼ねる（`D-2026-12-23-4` の (3)(d)）。
    Suspend(&'a [u8]),
    Reactivate(&'a [u8]),
    /// 削除も API Key・PAT のまとめての失効を兼ねる。
    Delete(&'a [u8]),
    RevokeApiKeys(&'a [u8]),
    ReconfirmContact(&'a [u8]),
    RetireKey(&'a str),
    Connection(&'a ConnectionId, bool),
    /// 印。状態は変えず、番号だけを適用済みにする（AUDB-70）。
    Mark,
}

/// 種類と対象の組から適用先を選ぶ。知らない組は誤りで、適用済みに数えない。
fn effect<'a>(kind: LedgerEntryKind, target: &'a LedgerTarget) -> Result<Effect<'a>, StoreError> {
    use LedgerEntryKind as K;
    use LedgerTarget as T;
    Ok(match (kind, target) {
        (K::CredentialRemoval | K::RecoveryCredentialRemoval, T::Credential(id)) => {
            Effect::RevokeCredential(id.as_bytes())
        }
        (K::PrincipalSuspension, T::Principal(id)) => Effect::Suspend(id.as_bytes()),
        (K::PrincipalReactivation, T::Principal(id)) => Effect::Reactivate(id.as_bytes()),
        (K::PrincipalDeletion, T::Principal(id)) => Effect::Delete(id.as_bytes()),
        (K::PrincipalApiKeysRevocation, T::Principal(id)) => Effect::RevokeApiKeys(id.as_bytes()),
        (K::ContactChange, T::Principal(id)) => Effect::ReconfirmContact(id.as_bytes()),
        (K::SigningKeyRetirement, T::SigningKey(id)) => Effect::RetireKey(id.as_str()),
        (K::ConnectionDisable, T::Connection(id)) => Effect::Connection(id, true),
        (K::ConnectionReenable, T::Connection(id)) => Effect::Connection(id, false),
        (K::Mark, T::NoTarget) => Effect::Mark,
        _ => return Err(StoreError::Unknown),
    })
}

/// 並びを適用した後の番号の下限。`records` は（番号, 飛ばしたか）の昇順。
///
/// 並びの中の記録の無い番号は越える（並びは台帳の読み取りから作られ、無い番号は正しく読んだ欠番と扱う）。
/// 今の番号より大きい飛ばした記録があれば、その直前の記録まで。戻り値の `true` は飛ばしがあったこと。
fn advance_over_batch(current: i64, records: &[(i64, bool)]) -> (i64, bool) {
    let mut reached = current;
    for &(seq, skipped) in records {
        if seq <= current {
            continue;
        }
        if skipped {
            return (reached, true);
        }
        reached = seq;
    }
    (reached, false)
}

/// `from` から 1 ずつ続けて済んでいる所まで進める。`applied` は `from` より後の昇順で、済みと記録していない欠番は越えない。
fn advance_contiguous(from: i64, applied: &[i64]) -> i64 {
    applied.iter().fold(from, |reached, &seq| {
        if reached.checked_add(1) == Some(seq) {
            seq
        } else {
            reached
        }
    })
}

fn classify(code: Option<&str>) -> StoreError {
    match code {
        Some("40001" | "40P01") => StoreError::Retryable,
        _ => StoreError::Unknown,
    }
}

pub(crate) fn classify_sqlx(e: &sqlx::Error) -> StoreError {
    match e {
        sqlx::Error::PoolTimedOut => StoreError::Retryable,
        sqlx::Error::Database(db) => classify(db.code().as_deref()),
        _ => StoreError::Unknown,
    }
}

/// `text` の列に入る値か。PostgreSQL の `text` は NUL を持てない。
fn fits_text(value: &str) -> bool {
    !value.contains('\0')
}

/// ハッシュが衝突していれば誤り。衝突した行への書き込みを黙って捨てない。
async fn reject_collision(conn: &mut PgConnection, effect: &Effect<'_>) -> Result<(), StoreError> {
    let (sql, id) = match *effect {
        // 排他制約は元の値を比べるので衝突は無く、印は何も書かない。
        Effect::RevokeCredential(_) | Effect::Mark => return Ok(()),
        Effect::Suspend(id)
        | Effect::Reactivate(id)
        | Effect::Delete(id)
        | Effect::RevokeApiKeys(id)
        | Effect::ReconfirmContact(id) => (OTHER_PRINCIPAL, id),
        Effect::RetireKey(kid) => (OTHER_KID, kid.as_bytes()),
        Effect::Connection(id, _) => (OTHER_CONNECTION, id.as_str().as_bytes()),
    };
    let collides: bool = sqlx::query_scalar(sql)
        .bind(id)
        .fetch_one(conn)
        .await
        .map_err(|e| classify_sqlx(&e))?;
    if collides {
        return Err(StoreError::Unknown);
    }
    Ok(())
}

async fn apply(
    conn: &mut PgConnection,
    record: &LedgerRecord,
    effect: Effect<'_>,
) -> Result<(), StoreError> {
    let seq = record.seq().get();
    let at_ms = record.at_ms();
    let queries = match effect {
        Effect::RevokeCredential(id) => {
            vec![sqlx::query(REVOKE_CREDENTIAL).bind(id).bind(at_ms)]
        }
        Effect::Suspend(id) => vec![
            sqlx::query(SET_STATE).bind(id).bind("suspended").bind(seq),
            sqlx::query(REVOKE_API_KEYS).bind(id).bind(seq),
        ],
        Effect::Reactivate(id) => {
            vec![sqlx::query(SET_STATE).bind(id).bind("active").bind(seq)]
        }
        Effect::Delete(id) => vec![
            sqlx::query(SET_DELETED).bind(id).bind(seq),
            sqlx::query(REVOKE_API_KEYS).bind(id).bind(seq),
        ],
        Effect::RevokeApiKeys(id) => vec![sqlx::query(REVOKE_API_KEYS).bind(id).bind(seq)],
        Effect::ReconfirmContact(id) => vec![sqlx::query(RECONFIRM_CONTACT).bind(id).bind(seq)],
        Effect::RetireKey(kid) => {
            let mut queries = vec![
                sqlx::query(KEEP_RETIRED_KEY)
                    .bind(kid.as_bytes())
                    .bind(at_ms)
                    .bind(seq),
            ];
            // `text` に入らない kid の行は `signing_keys` に存在しえないので、退役の表にだけ残す。
            if fits_text(kid) {
                queries.push(sqlx::query(RETIRE_KEY).bind(kid).bind(at_ms));
            }
            queries
        }
        Effect::Connection(id, disabled) => vec![
            sqlx::query(SET_CONNECTION)
                .bind(id.as_str().as_bytes())
                .bind(disabled)
                .bind(seq),
        ],
        Effect::Mark => Vec::new(),
    };
    for query in queries {
        query
            .execute(&mut *conn)
            .await
            .map_err(|e| classify_sqlx(&e))?;
    }
    // 書いた後に確かめる。前だと、確かめの後に並行で確定した衝突の行を見落とす。
    reject_collision(conn, &effect).await
}

/// 通常の操作が台帳の記録を伴うトランザクションの、最初の文。後の番号の行の読みが確定済みを見る。
pub(crate) async fn begin_ledger_backed(conn: &mut PgConnection) -> Result<(), StoreError> {
    sqlx::query(READ_COMMITTED)
        .execute(conn)
        .await
        .map(|_| ())
        .map_err(|e| classify_sqlx(&e))
}

/// 記録の台帳の ID を、登録した ID と照らす。通常の操作の経路で、`begin_ledger_backed` の後、何も書く前に呼ぶ。
/// 全部の記録を見る。記録が 0 件なら読まない。
pub(crate) async fn check_record_ledgers<'a>(
    conn: &mut PgConnection,
    records: impl IntoIterator<Item = &'a LedgerRecord>,
) -> Result<(), StoreError> {
    let mut registered = None;
    for record in records {
        if registered.is_none() {
            registered = Some(read_ledger_id(&mut *conn).await?);
        }
        match registered.flatten() {
            None => return Err(StoreError::Rejected(Rejection::UnregisteredLedger)),
            Some(id) if id != record.ledger() => {
                return Err(StoreError::Rejected(Rejection::DifferentLedger));
            }
            Some(_) => {}
        }
    }
    Ok(())
}

/// 記録を示さない通常の操作を、台帳の ID を登録した DB では拒む（`D-2026-12-31-2` の (3)(a)）。
/// 何も書く前に、書き込みと同じトランザクションで呼ぶ。ID を読めなければ、その保存の失敗を返す（未登録とみなさない）。
pub(crate) async fn refuse_unrecorded(conn: &mut PgConnection) -> Result<(), StoreError> {
    match read_ledger_id(conn).await? {
        Some(_) => Err(StoreError::Rejected(Rejection::LedgerRecordRequired)),
        None => Ok(()),
    }
}

/// 番号を適用済みとして記録する。`false` は同じ書き手で適用済み（再適用か通常の操作が先）。
///
/// 記録済みの書き手の ID が違うか、欠番の番号なら `Unknown`（台帳と DB の食い違いを成功にしない）。書き手が同じ別の記録は
/// 見分けない（適用済みの表は番号と書き手だけを持つ）。
pub(crate) async fn mark_applied(
    conn: &mut PgConnection,
    record: &LedgerRecord,
) -> Result<bool, StoreError> {
    let writer = record.writer().map(|w| w.to_bytes().to_vec());
    let first: Option<i64> = sqlx::query_scalar(MARK_APPLIED)
        .bind(record.seq().get())
        .bind(writer.clone())
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| classify_sqlx(&e))?;
    if first.is_some() {
        return Ok(true);
    }
    let (stored, applied): (Option<Vec<u8>>, bool) = sqlx::query_as(APPLIED_WRITER)
        .bind(record.seq().get())
        .fetch_one(conn)
        .await
        .map_err(|e| classify_sqlx(&e))?;
    if applied && stored == writer {
        Ok(false)
    } else {
        Err(StoreError::Unknown)
    }
}

/// 通常の操作の最後に、適用済みの番号を続けて済んでいる所まで進める。番号の行のロックはここで取る。
pub(crate) async fn advance_applied(conn: &mut PgConnection) -> Result<(), StoreError> {
    let current = lock_applied_seq(conn).await?;
    let next = reach_applied(conn, current).await?;
    store_applied_seq(conn, next).await
}

async fn lock_applied_seq(conn: &mut PgConnection) -> Result<i64, StoreError> {
    sqlx::query_scalar(LOCK_APPLIED_SEQ)
        .fetch_one(conn)
        .await
        .map_err(|e| classify_sqlx(&e))
}

/// `from` より後の済みの番号を、済みと記録していない欠番の手前まで辿る。番号の行のロック後に呼ぶ（並行の確定分が見える）。
async fn reach_applied(conn: &mut PgConnection, from: i64) -> Result<i64, StoreError> {
    let mut reached = from;
    loop {
        let applied: Vec<i64> = sqlx::query_scalar(APPLIED_AFTER)
            .bind(reached)
            .bind(i64::from(APPLIED_PAGE))
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| classify_sqlx(&e))?;
        reached = advance_contiguous(reached, &applied);
        // 頁が埋まらないか、途中の済みと記録していない欠番で止まったら終わり。
        if applied.len() < usize::from(APPLIED_PAGE) || applied.last() != Some(&reached) {
            return Ok(reached);
        }
    }
}

async fn store_applied_seq(conn: &mut PgConnection, next: i64) -> Result<(), StoreError> {
    sqlx::query(ADVANCE)
        .bind(next)
        .execute(conn)
        .await
        .map(|_| ())
        .map_err(|e| classify_sqlx(&e))
}

/// 登録した台帳の ID。行が無い・長さが違う値は失敗で、未登録に倒さない。
async fn read_ledger_id<'e>(
    executor: impl sqlx::PgExecutor<'e>,
) -> Result<Option<LedgerId>, StoreError> {
    let stored: Option<Vec<u8>> = sqlx::query_scalar(LEDGER_ID)
        .fetch_one(executor)
        .await
        .map_err(|e| classify_sqlx(&e))?;
    stored
        .map(|bytes| {
            <[u8; 16]>::try_from(bytes)
                .map(LedgerId::new)
                .map_err(|_| StoreError::Unknown)
        })
        .transpose()
}

/// 並び・欠番の台帳の ID を、登録した ID と照らす。呼び出し元は、何も書く前に同じトランザクションで呼ぶ。
/// 登録した値は書き換えないので、番号の行のロックを待たずに読んでよい。番号の行を先にロックすると
/// 「適用した番号の行 → 対象の状態 → 番号の行」の順が崩れる。
async fn check_ledger(conn: &mut PgConnection, ledger: LedgerId) -> Result<(), LedgerApplyError> {
    match read_ledger_id(conn)
        .await
        .map_err(LedgerApplyError::Store)?
    {
        None => Err(LedgerApplyError::UnregisteredLedger),
        Some(registered) if registered != ledger => Err(LedgerApplyError::DifferentLedger),
        Some(_) => Ok(()),
    }
}

/// `LedgerApplicationStore` の参照実装。DB の誤りコード・文・ID は外へ出さない（AUDB-5・SECR-23）。
pub struct PgLedgerApplicationStore {
    pool: PgPool,
}

impl PgLedgerApplicationStore {
    /// 業務の DB への接続プールから作る。
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl fmt::Debug for PgLedgerApplicationStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PgLedgerApplicationStore(..)")
    }
}

impl LedgerApplicationStore for PgLedgerApplicationStore {
    async fn register_ledger_id(&self, id: LedgerId) -> Result<LedgerIdRegistration, StoreError> {
        sqlx::query(REGISTER_LEDGER_ID)
            .bind(id.to_bytes().to_vec())
            .execute(&self.pool)
            .await
            .map_err(|e| classify_sqlx(&e))?;
        // 値は書き換わらないので、書いた後の別の文の読みで結果が決まる。
        match read_ledger_id(&self.pool).await? {
            Some(registered) if registered == id => Ok(LedgerIdRegistration::Registered),
            Some(_) => Ok(LedgerIdRegistration::DifferentLedger),
            None => Err(StoreError::Unknown),
        }
    }

    async fn registered_ledger_id(&self) -> Result<Option<LedgerId>, StoreError> {
        read_ledger_id(&self.pool).await
    }

    async fn applied_ledger_seq(&self) -> Result<Option<LedgerSeq>, StoreError> {
        // 行が無いのは失敗で、`None` に倒さない。
        let seq: i64 = sqlx::query_scalar(APPLIED_SEQ)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| classify_sqlx(&e))?;
        seq_from(seq)
    }

    /// 印は状態の表に触れず、番号だけを記録する。誤りは全体を巻き戻し、中で再試行しない。
    async fn apply_ledger_mark(&self, mark: &LedgerRecord) -> Result<(), LedgerApplyError> {
        let store = LedgerApplyError::Store;
        if mark.kind() != LedgerEntryKind::Mark || !mark.kind().accepts_actor(mark.actor()) {
            return Err(store(StoreError::Unknown));
        }
        let begun = self.pool.begin().await;
        let mut tx = begun.map_err(|e| store(classify_sqlx(&e)))?;
        begin_ledger_backed(&mut tx).await.map_err(store)?;
        check_ledger(&mut tx, mark.ledger()).await?;
        mark_applied(&mut tx, mark).await.map_err(store)?;
        advance_applied(&mut tx).await.map_err(store)?;
        tx.commit().await.map_err(|e| store(classify_sqlx(&e)))
    }

    /// 欠番は区分の行と監査の記録を書く。1 つでも別の区分か、記録を書けなければ全体を巻き戻す。
    async fn settle_ledger_gaps(
        &self,
        settlement: &LedgerGapSettlement,
    ) -> Result<(), LedgerApplyError> {
        let seqs: Vec<i64> = settlement.numbers().iter().map(|s| s.get()).collect();
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| LedgerApplyError::Store(classify_sqlx(&e)))?;
        begin_ledger_backed(&mut tx)
            .await
            .map_err(LedgerApplyError::Store)?;
        check_ledger(&mut tx, settlement.ledger()).await?;
        settle_numbers(&mut tx, &seqs)
            .await
            .map_err(LedgerApplyError::Store)?;
        sqlx::query(INSERT_SETTLEMENT)
            .bind(settlement.operator().as_bytes())
            .bind(settlement.at_ms())
            .bind(settlement.ledger().to_bytes().to_vec())
            .bind(&seqs)
            .execute(&mut *tx)
            .await
            .map_err(|e| LedgerApplyError::Store(classify_sqlx(&e)))?;
        tx.commit()
            .await
            .map_err(|e| LedgerApplyError::Store(classify_sqlx(&e)))
    }

    async fn confirmed_ledger_seq(&self) -> Result<Option<LedgerSeq>, StoreError> {
        // 行が無いのは失敗で、`None` に倒さない。
        let seq: i64 = sqlx::query_scalar(CONFIRMED_SEQ)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| classify_sqlx(&e))?;
        seq_from(seq)
    }

    /// ロックは番号の行だけ。誤りは全体を巻き戻し、中で再試行しない。
    async fn advance_confirmed_ledger_seq(
        &self,
        tip: LedgerTip,
    ) -> Result<LedgerSeqMatch, StoreError> {
        let last = tip.last();
        let mut tx = self.pool.begin().await.map_err(|e| classify_sqlx(&e))?;
        begin_ledger_backed(&mut tx).await?;
        // 番号の行をロックしてから照らし、違う・未登録なら番号を追い付かせもしない。
        lock_applied_seq(&mut tx).await?;
        match read_ledger_id(&mut *tx).await? {
            None => return Ok(LedgerSeqMatch::UnregisteredLedger),
            Some(registered) if registered != tip.ledger() => {
                return Ok(LedgerSeqMatch::DifferentLedger);
            }
            Some(_) => {}
        }
        advance_applied(&mut tx).await?;
        // 行はロック済み。更新の件数は 2 回目の一致で 0 になるので、一致の判定に使わない。
        let applied: i64 = sqlx::query_scalar(APPLIED_SEQ)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| classify_sqlx(&e))?;
        sqlx::query(CONFIRM)
            .bind(last.get())
            .execute(&mut *tx)
            .await
            .map_err(|e| classify_sqlx(&e))?;
        let seq: i64 = sqlx::query_scalar(CONFIRMED_SEQ)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| classify_sqlx(&e))?;
        tx.commit().await.map_err(|e| classify_sqlx(&e))?;
        if applied == last.get() {
            Ok(LedgerSeqMatch::Matched)
        } else {
            Ok(LedgerSeqMatch::Unmatched {
                confirmed: seq_from(seq)?,
            })
        }
    }

    /// 1 つのトランザクションで適用する。誤りは全体を巻き戻し、中で再試行しない。
    async fn reapply_ledger_records(
        &self,
        batch: &LedgerReapplyBatch,
    ) -> Result<LedgerReapplyReport, LedgerApplyError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| LedgerApplyError::Store(classify_sqlx(&e)))?;
        sqlx::query(READ_COMMITTED)
            .execute(&mut *tx)
            .await
            .map_err(|e| LedgerApplyError::Store(classify_sqlx(&e)))?;
        check_ledger(&mut tx, batch.ledger()).await?;

        let report = reapply_records(&mut tx, batch)
            .await
            .map_err(LedgerApplyError::Store)?;
        tx.commit()
            .await
            .map_err(|e| LedgerApplyError::Store(classify_sqlx(&e)))?;
        Ok(report)
    }
}

/// 欠番の区分の書き込み。呼び出し元が台帳の ID を照らした後の同じトランザクションで呼ぶ。
async fn settle_numbers(conn: &mut PgConnection, seqs: &[i64]) -> Result<(), StoreError> {
    sqlx::query(INSERT_GAPS)
        .bind(seqs)
        .execute(&mut *conn)
        .await
        .map_err(|e| classify_sqlx(&e))?;
    let settled: i64 = sqlx::query_scalar(COUNT_GAPS)
        .bind(seqs)
        .fetch_one(&mut *conn)
        .await
        .map_err(|e| classify_sqlx(&e))?;
    if usize::try_from(settled).ok() != Some(seqs.len()) {
        return Err(StoreError::Unknown);
    }
    advance_applied(conn).await
}

/// 再適用の書き込み。呼び出し元が台帳の ID を照らした後の同じトランザクションで呼ぶ。
async fn reapply_records(
    conn: &mut PgConnection,
    batch: &LedgerReapplyBatch,
) -> Result<LedgerReapplyReport, StoreError> {
    let mut walked = Vec::new();
    let mut skipped = Vec::new();
    let mut connections = BTreeSet::new();
    for record in batch.records() {
        let seq = record.seq();
        // 人の actor の判定は core の 1 か所だけを使う（ORST-13）。
        let accepted = record.kind().accepts_actor(record.actor());
        walked.push((seq.get(), !accepted));
        if !accepted {
            skipped.push(seq);
            continue;
        }
        let effect = effect(record.kind(), record.target())?;
        if let Effect::Connection(id, _) = effect {
            connections.insert(id.as_str());
        }
        if mark_applied(&mut *conn, record).await? {
            apply(&mut *conn, record, effect).await?;
        }
    }

    let current = lock_applied_seq(&mut *conn).await?;
    // DB が `after` より前に戻っていれば、間の記録が抜けるので適用しない。
    if batch.after().map_or(0, LedgerSeq::get) > current {
        return Err(StoreError::Unknown);
    }
    let (mut next, has_skip) = advance_over_batch(current, &walked);
    if !has_skip {
        next = reach_applied(&mut *conn, next).await?;
    }
    store_applied_seq(&mut *conn, next).await?;

    // 適用後の状態から作るので、同じ並びを渡し直しても同じ一覧になる。
    let mut to_disable = Vec::new();
    let mut to_reenable = Vec::new();
    for id in connections {
        let disabled: bool = sqlx::query_scalar(CONNECTION_STATE)
            .bind(id.as_bytes())
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| classify_sqlx(&e))?;
        let id = ConnectionId::new(id).map_err(|_| StoreError::Unknown)?;
        if disabled {
            to_disable.push(id);
        } else {
            to_reenable.push(id);
        }
    }
    Ok(LedgerReapplyReport::new(seq_from(next)?, skipped)
        .with_connection_changes(to_disable, to_reenable))
}

/// 保存した番号。0 は未適用、負は壊れた値。
fn seq_from(value: i64) -> Result<Option<LedgerSeq>, StoreError> {
    match value {
        0 => Ok(None),
        v => LedgerSeq::new(v).map(Some).ok_or(StoreError::Unknown),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fandhe_auth_core::db_contract::{CredentialId, LedgerChange, PrincipalId, SigningKeyId};

    #[test]
    fn every_buildable_state_change_has_a_destination() {
        type C = LedgerChange;
        let p = PrincipalId::new(vec![1]).expect("principal");
        let c = CredentialId::new(vec![2]).expect("credential");
        let k = SigningKeyId::new("k1".to_owned()).expect("key");
        let n = ConnectionId::new("c1").expect("connection");
        let changes = [
            C::credential_removal(c.clone()),
            C::recovery_credential_removal(c),
            C::principal_suspension(p.clone()),
            C::principal_reactivation(p.clone()),
            C::principal_deletion(p.clone()),
            C::principal_api_keys_revocation(p.clone()),
            C::contact_change(p),
            C::signing_key_retirement(k),
            C::connection_disable(n.clone()),
            C::connection_reenable(n),
        ];
        for change in &changes {
            assert!(
                effect(change.kind(), change.target()).is_ok(),
                "{:?}",
                change.kind()
            );
        }
        let mark = C::automatic_mark();
        assert!(matches!(
            effect(mark.kind(), mark.target()),
            Ok(Effect::Mark)
        ));
        // 印と対象なしは互いの組だけ。
        for (kind, target) in [
            (mark.kind(), changes[2].target()),
            (changes[2].kind(), mark.target()),
        ] {
            assert!(
                matches!(effect(kind, target), Err(StoreError::Unknown)),
                "{kind:?}"
            );
        }
        // 種類と対象の食い違いと、適用先の無い種類。
        let target = changes[2].target();
        for kind in [
            LedgerEntryKind::CredentialRemoval,
            LedgerEntryKind::ApiKeyRevocation,
            LedgerEntryKind::IdentityUnlink,
            LedgerEntryKind::TotpRemoval,
            LedgerEntryKind::ConsentWithdrawal,
        ] {
            assert!(
                matches!(effect(kind, target), Err(StoreError::Unknown)),
                "{kind:?}"
            );
        }
    }

    #[test]
    fn number_stops_before_a_skipped_record_and_never_goes_back() {
        assert_eq!(advance_over_batch(0, &[]), (0, false));
        // 欠番は止めない。
        assert_eq!(advance_over_batch(0, &[(1, false), (4, false)]), (4, false));
        assert_eq!(advance_over_batch(2, &[(3, true), (4, false)]), (2, true));
        assert_eq!(advance_over_batch(2, &[(3, false), (5, true)]), (3, true));
        assert_eq!(advance_over_batch(2, &[(3, false), (4, true)]), (3, true));
        // 並びが今の番号より前から始まる。
        assert_eq!(advance_over_batch(5, &[(2, true), (3, false)]), (5, false));
        assert_eq!(advance_over_batch(5, &[(3, false), (6, false)]), (6, false));
    }

    #[test]
    fn contiguous_records_are_followed_without_crossing_gaps() {
        assert_eq!(advance_contiguous(3, &[]), 3);
        assert_eq!(advance_contiguous(3, &[4, 5, 7, 8]), 5);
        assert_eq!(advance_contiguous(3, &[5]), 3);
        assert_eq!(advance_contiguous(i64::MAX, &[]), i64::MAX);
    }

    #[test]
    fn errors_are_never_success_or_contract_rejection() {
        for code in ["40001", "40P01"] {
            assert_eq!(classify(Some(code)), StoreError::Retryable);
        }
        for code in [Some("23505"), Some("42P01"), Some("08006"), None] {
            assert_eq!(classify(code), StoreError::Unknown);
        }
        assert_eq!(
            classify_sqlx(&sqlx::Error::PoolTimedOut),
            StoreError::Retryable
        );
        assert_eq!(
            classify_sqlx(&sqlx::Error::RowNotFound),
            StoreError::Unknown
        );
        assert_eq!(seq_from(0), Ok(None));
        assert_eq!(seq_from(-1), Err(StoreError::Unknown));
    }

    #[tokio::test]
    async fn debug_hides_the_pool() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy_with(sqlx::postgres::PgConnectOptions::new());
        let shown = format!("{:?}", PgLedgerApplicationStore::new(pool));
        assert_eq!(shown, "PgLedgerApplicationStore(..)");
    }
}

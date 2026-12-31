//! `RecoveryFlowStore` の PostgreSQL 実装（TASK-621 2/6。AUDB-54）。試験専用で、本番の DB 実装ではない。
//!
//! 開始・完了とも 1 つの明示トランザクションで、失敗したら使用済みの印を含む全部が戻る。
//! 参照実装の合格は組込み先の合格に数えず、AUDB-54・LIFE-30〜LIFE-33 の確定にもならない（ACPT-7）。
//! 完了の各段の後の失敗の注入は `fault-injection` feature 限定（3/6）。再試行の正式な試験は 4/6 の範囲。

use std::fmt;

use fandhe_auth_core::db_contract::{
    LedgerRecord, LedgerTarget, Recorded, RecoveryCompletion, RecoveryFlowStore, RecoveryStart,
    Rejection, StoreError,
};
use sqlx::PgPool;

use crate::credential;
use crate::ledger_application::{
    advance_applied, begin_ledger_backed, check_record_ledgers, mark_applied, refuse_unrecorded,
};
use crate::recovery_code::{
    classify_sqlx, consume_recovery_code_in, finish, install_recovery_code_schema, lock_principal,
    revoke_for_reissue, sha256, store_reissued,
};
use crate::revocation::{Tx, install_revocation_schema, kinds_of, revoke_principal_in};
use crate::session::{LIFETIME_LIMIT_MS, session_id_sha256};

/// 試験専用の完了の失敗の注入点（仮称）。`fault-injection` feature（既定で無効）の build だけに現れ、
/// 既定の build の公開面にも本番の操作経路にも入らない。検証を外さず、止めた誤りは必ず rollback して
/// `Unknown` で返す（DPOL-30〜32・CSRF-7 の対象外）。旧コードの失効（C）と新コードの保存（F）は別の文で、間にも 1 点を置く。
#[cfg(feature = "fault-injection")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryFault {
    /// 復旧セッションの使用済み化（H）の後。
    AfterMarkUsed,
    /// 旧い passkey の全削除（D）の後。
    AfterRevokeCredentials,
    /// 新しい passkey の登録（E）の後。
    AfterRegisterCredential,
    /// 残りのコードの失効（C）の後、新コードの保存（F）の前。
    AfterRevokeCodes,
    /// 新コードの保存（F）の後。
    AfterReissueCodes,
    /// セッション等の失効と通知の記録（G）の後。
    AfterRevocation,
    /// 全部を書いた後、commit の直前。
    BeforeCommit,
}

/// 試験専用の開始の失敗の注入点（仮称）。`RecoveryFault` と同じ条件で `fault-injection` feature 限定。
#[cfg(feature = "fault-injection")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryStartFault {
    /// コードの消費の後。
    AfterConsume,
    /// 復旧セッションの発行（記録を含む）の後。
    AfterIssueSession,
    /// 全部を書いた後、commit の直前。
    BeforeCommit,
}

/// 開始の注入の指定。既定の build では常に何も止めない（値を持たない型）。
#[cfg(feature = "fault-injection")]
type StartStop = Option<RecoveryStartFault>;
#[cfg(not(feature = "fault-injection"))]
#[derive(Default, Clone, Copy)]
struct StartStop;

#[derive(Clone, Copy)]
enum StartPoint {
    AfterConsume,
    AfterIssueSession,
    BeforeCommit,
}

#[cfg(feature = "fault-injection")]
fn inject_start(stop: StartStop, at: StartPoint) -> Result<(), StoreError> {
    let here = match at {
        StartPoint::AfterConsume => RecoveryStartFault::AfterConsume,
        StartPoint::AfterIssueSession => RecoveryStartFault::AfterIssueSession,
        StartPoint::BeforeCommit => RecoveryStartFault::BeforeCommit,
    };
    if stop == Some(here) {
        Err(StoreError::Unknown)
    } else {
        Ok(())
    }
}

#[cfg(not(feature = "fault-injection"))]
fn inject_start(_: StartStop, _: StartPoint) -> Result<(), StoreError> {
    Ok(())
}

/// 注入の指定。既定の build では常に何も止めない（値を持たない型）。
#[cfg(feature = "fault-injection")]
type Stop = Option<RecoveryFault>;
#[cfg(not(feature = "fault-injection"))]
#[derive(Default, Clone, Copy)]
struct Stop;

#[derive(Clone, Copy)]
enum Point {
    AfterMarkUsed,
    AfterRevokeCredentials,
    AfterRegisterCredential,
    AfterRevokeCodes,
    AfterReissueCodes,
    AfterRevocation,
    BeforeCommit,
}

/// 注入点に当たったら `Unknown` で止める（`fault-injection` の build だけ）。
#[cfg(feature = "fault-injection")]
fn inject(stop: Stop, at: Point) -> Result<(), StoreError> {
    let here = match at {
        Point::AfterMarkUsed => RecoveryFault::AfterMarkUsed,
        Point::AfterRevokeCredentials => RecoveryFault::AfterRevokeCredentials,
        Point::AfterRegisterCredential => RecoveryFault::AfterRegisterCredential,
        Point::AfterRevokeCodes => RecoveryFault::AfterRevokeCodes,
        Point::AfterReissueCodes => RecoveryFault::AfterReissueCodes,
        Point::AfterRevocation => RecoveryFault::AfterRevocation,
        Point::BeforeCommit => RecoveryFault::BeforeCommit,
    };
    if stop == Some(here) {
        Err(StoreError::Unknown)
    } else {
        Ok(())
    }
}

#[cfg(not(feature = "fault-injection"))]
fn inject(_: Stop, _: Point) -> Result<(), StoreError> {
    Ok(())
}

/// 復旧セッションを条件付きで 1 回だけ使用済みにする。本人・スコープ・未失効・期限内を 1 文の条件に含める（AUDB-2・AUDB-15）。
/// DB の時計は読まない（AUDB-16）。
const MARK_USED: &str = "UPDATE auth_sessions s SET revoked_at_ms = $3 \
    FROM session_principals p \
    WHERE p.session_row_id = s.row_id AND p.principal_id = $2 AND s.session_id_sha256 = $1 \
    AND s.scope = 'recovery_passkey_registration' AND s.revoked_at_ms IS NULL AND $3 < s.expires_at_ms \
    RETURNING s.row_id";

/// 本人の既存の passkey を全て失効の印にする（物理削除しない。新しい passkey の登録より前に実行する）。
const REVOKE_ALL_CREDENTIALS: &str = "INSERT INTO credential_revocations (credential_id, revoked_at_ms) \
    SELECT credential_id, $2 FROM credentials WHERE principal_id = $1 \
    ON CONFLICT ON CONSTRAINT credential_revocations_credential_id_excl DO NOTHING \
    RETURNING credential_id";

/// 台帳の記録の対象のうち、本人の passkey の数。
const OWNED_CREDENTIALS: &str = "SELECT count(*) FROM credentials \
    WHERE principal_id = $1 AND credential_id = ANY($2::bytea[])";

const INSERT_RECOVERY_SESSION: &str = "INSERT INTO auth_sessions \
    (session_id_sha256, created_at_ms, auth_time_ms, expires_at_ms, last_active_at_ms, scope, idle_timeout_ms) \
    VALUES ($1, $2, $2, $3, $2, 'recovery_passkey_registration', LEAST(GREATEST($3::bigint::numeric - $2::bigint::numeric, 1), $4::bigint)::bigint) RETURNING row_id";

const INSERT_SESSION_PRINCIPAL: &str =
    "INSERT INTO session_principals (session_row_id, principal_id) VALUES ($1, $2)";

const INSERT_SESSION_RECORDS: &str = "INSERT INTO session_change_records (session_row_id, kind, at_ms) \
    SELECT $1, k, $2 FROM unnest($3::text[]) AS k";

/// 表を作る。試験の準備専用で migration ではない（本番の migration は組込み先）。新しい表は足さない。
pub async fn install_recovery_flow_schema(pool: &PgPool) -> Result<(), sqlx::Error> {
    // `credential::INSERT` が書く `principal_enrollments` は `install_revocation_schema` の DDL 一覧（`crate::enrollment::SCHEMA`）で作られる（TASK-758）。
    install_revocation_schema(pool).await?;
    install_recovery_code_schema(pool).await
}

/// `RecoveryFlowStore` の参照実装。
///
/// コード・復旧セッションの不一致、期限切れ、スコープ違い、使用済み、別の本人は区別せず同じ拒否で、どの行も記録も変えない
/// （THRT-25・LIFE-24）。開始の期限が上限を超えるときは、コードを見る前に `Expired` で拒否する（結果はコードの正否で変わらない）。DB の誤りコード・文・値・秘密部・セッション値は外へ出さない（AUDB-5・SECR-23）。
pub struct PgRecoveryFlowStore {
    pool: PgPool,
}

impl PgRecoveryFlowStore {
    /// 接続プールから作る。
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl fmt::Debug for PgRecoveryFlowStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PgRecoveryFlowStore(..)")
    }
}

fn rejected() -> StoreError {
    StoreError::Rejected(Rejection::AlreadyConsumed)
}

/// 行数がちょうど期待どおりのときだけ成功。違えば成功に倒さない（AUDB-28）。
fn expect_rows(rows: u64, want: usize) -> Result<(), StoreError> {
    if rows == want as u64 {
        Ok(())
    } else {
        Err(StoreError::Unknown)
    }
}

/// 使用済み化の結果の行数。0 件は拒否、2 件以上は成功に倒さない。
fn marked_one(rows: &[i64]) -> Result<i64, StoreError> {
    match rows {
        [one] => Ok(*one),
        [] => Err(rejected()),
        _ => Err(StoreError::Unknown),
    }
}

fn names_of(kinds: &[&'static str]) -> Vec<String> {
    kinds.iter().map(|k| (*k).to_owned()).collect()
}

async fn write_session_records(
    tx: &mut Tx,
    row_id: i64,
    at_ms: i64,
    kinds: &[&'static str],
) -> Result<(), StoreError> {
    let r = sqlx::query(INSERT_SESSION_RECORDS)
        .bind(row_id)
        .bind(at_ms)
        .bind(names_of(kinds))
        .execute(&mut **tx)
        .await
        .map_err(|e| classify_sqlx(&e))?;
    expect_rows(r.rows_affected(), kinds.len())
}

/// 段 H: 復旧セッションの条件付き使用済み化と記録。完了の先頭で行う（後の失効が復旧セッション自身を失効させるため）。
async fn stage_mark_used(
    tx: &mut Tx,
    session_hash: &[u8],
    principal: &[u8],
    at_ms: i64,
    kinds: &[&'static str],
) -> Result<(), StoreError> {
    let rows: Vec<i64> = sqlx::query_scalar(MARK_USED)
        .bind(session_hash)
        .bind(principal)
        .bind(at_ms)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| classify_sqlx(&e))?;
    let row_id = marked_one(&rows)?;
    write_session_records(tx, row_id, at_ms, kinds).await
}

/// 段 D: 本人の既存の passkey の全削除（失効の印）。0 件でも成功。
///
/// `records` があれば、今回失効させた passkey に記録の無いものがある場合と、記録の対象に本人のものでない
/// ID がある場合は拒否する（呼び出し側が全体を戻す。`ORST-16`）。
async fn stage_revoke_credentials(
    tx: &mut Tx,
    principal: &[u8],
    at_ms: i64,
    records: Option<&[LedgerRecord]>,
) -> Result<(), StoreError> {
    let marked: Vec<Vec<u8>> = sqlx::query_scalar(REVOKE_ALL_CREDENTIALS)
        .bind(principal)
        .bind(at_ms)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| classify_sqlx(&e))?;
    let Some(records) = records else {
        return Ok(());
    };
    let targets = records
        .iter()
        .map(|r| match r.target() {
            LedgerTarget::Credential(id) => Ok(id.as_bytes().to_vec()),
            _ => Err(StoreError::Unknown),
        })
        .collect::<Result<Vec<_>, _>>()?;
    if marked.iter().any(|id| !targets.contains(id)) {
        return Err(rejected());
    }
    let owned: i64 = sqlx::query_scalar(OWNED_CREDENTIALS)
        .bind(principal)
        .bind(&targets)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| classify_sqlx(&e))?;
    if usize::try_from(owned) == Ok(targets.len()) {
        Ok(())
    } else {
        Err(rejected())
    }
}

/// 段 E: 新しい passkey の登録。登録状態も同じ文で更新する（AUDB-79）。衝突は `AlreadyRegistered` のまま返す。
async fn stage_register_credential(
    tx: &mut Tx,
    credential_id: &[u8],
    principal: &[u8],
) -> Result<(), StoreError> {
    sqlx::query(credential::INSERT)
        .bind(credential_id)
        .bind(principal)
        .execute(&mut **tx)
        .await
        .map(|_| ())
        .map_err(|e| credential::classify_sqlx(&e))
}

/// 開始の期限が表の制約の上限を超えれば拒否する（SESS-18）。提示されたコードに依らず、渡された時刻だけで決める
/// （THRT-25。コードの消費の後の制約違反に頼ると、拒否の種別でコードの正否が分かる）。
/// 期限が時刻以前の組は `RecoveryStart::new` が作らせない。差は `i128` で取る。
fn check_start_lifetime(start: &RecoveryStart) -> Result<(), StoreError> {
    let length = i128::from(start.expires_at_ms()) - i128::from(start.at_ms());
    if length > i128::from(LIFETIME_LIMIT_MS) {
        Err(StoreError::Rejected(Rejection::Expired))
    } else {
        Ok(())
    }
}

/// 段 A・B: コードの条件付き消費と復旧セッションの発行。
async fn start_statements(
    tx: &mut Tx,
    start: &RecoveryStart,
    kinds: &[&'static str],
    stop: StartStop,
) -> Result<(), StoreError> {
    check_start_lifetime(start)?;
    let principal = start.code().principal().as_bytes();
    lock_principal(tx, principal).await?;
    consume_recovery_code_in(&mut **tx, start.code()).await?;
    inject_start(stop, StartPoint::AfterConsume)?;
    let row_id: i64 = sqlx::query_scalar(INSERT_RECOVERY_SESSION)
        .bind(session_id_sha256(start.session()))
        .bind(start.at_ms())
        .bind(start.expires_at_ms())
        .bind(crate::session::idle_timeout_limit_ms())
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| classify_sqlx(&e))?;
    let r = sqlx::query(INSERT_SESSION_PRINCIPAL)
        .bind(row_id)
        .bind(principal)
        .execute(&mut **tx)
        .await
        .map_err(|e| classify_sqlx(&e))?;
    expect_rows(r.rows_affected(), 1)?;
    write_session_records(tx, row_id, start.at_ms(), kinds).await?;
    inject_start(stop, StartPoint::AfterIssueSession)?;
    inject_start(stop, StartPoint::BeforeCommit)
}

/// 完了の全段。順序は H → D → E → C → F → G（commit は呼び出し側）。
async fn complete_statements(
    tx: &mut Tx,
    completion: &RecoveryCompletion,
    kinds: &[&'static str],
    stop: Stop,
) -> Result<(), StoreError> {
    let principal = completion.credential().principal().as_bytes();
    let at_ms = completion.at_ms();
    let records = completion.ledger_records();
    if let Some(records) = records {
        begin_ledger_backed(tx).await?;
        check_record_ledgers(tx, records).await?;
        for record in records {
            mark_applied(tx, record).await?;
        }
    } else {
        refuse_unrecorded(tx).await?;
    }
    lock_principal(tx, principal).await?;
    stage_mark_used(
        tx,
        &session_id_sha256(completion.session()),
        principal,
        at_ms,
        kinds,
    )
    .await?;
    inject(stop, Point::AfterMarkUsed)?;
    stage_revoke_credentials(tx, principal, at_ms, records).await?;
    inject(stop, Point::AfterRevokeCredentials)?;
    stage_register_credential(
        tx,
        completion.credential().credential_id().as_bytes(),
        principal,
    )
    .await?;
    inject(stop, Point::AfterRegisterCredential)?;
    let ids = completion
        .codes()
        .iter()
        .map(|c| c.id().as_bytes().to_vec())
        .collect();
    let hashes = completion
        .codes()
        .iter()
        .map(|c| sha256(c.secret()))
        .collect();
    revoke_for_reissue(tx, principal).await?;
    inject(stop, Point::AfterRevokeCodes)?;
    store_reissued(tx, principal, at_ms, ids, hashes, names_of(kinds)).await?;
    inject(stop, Point::AfterReissueCodes)?;
    revoke_principal_in(tx, principal, at_ms, kinds).await?;
    inject(stop, Point::AfterRevocation)?;
    if records.is_some() {
        advance_applied(tx).await?;
    }
    inject(stop, Point::BeforeCommit)
}

impl PgRecoveryFlowStore {
    async fn complete_with(
        pool: PgPool,
        completion: Recorded<RecoveryCompletion>,
        stop: Stop,
    ) -> Result<(), StoreError> {
        let (change, records) = completion.into_parts();
        let kinds = kinds_of(&records).ok_or(StoreError::Unknown)?;
        let mut tx = pool.begin().await.map_err(|e| classify_sqlx(&e))?;
        let r = complete_statements(&mut tx, &change, &kinds, stop).await;
        finish(tx, r).await
    }

    /// 試験専用（`fault-injection` feature）: `at` の位置で失敗させ、rollback の完了を待ってから `Unknown` を返す。
    /// 契約の `complete_recovery` と同じ文の並びを通る。
    #[cfg(feature = "fault-injection")]
    pub fn complete_recovery_interrupted(
        &self,
        completion: Recorded<RecoveryCompletion>,
        at: RecoveryFault,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        Self::complete_with(self.pool.clone(), completion, Some(at))
    }
}

impl PgRecoveryFlowStore {
    async fn start_with(
        pool: PgPool,
        start: Recorded<RecoveryStart>,
        stop: StartStop,
    ) -> Result<(), StoreError> {
        let (change, records) = start.into_parts();
        // HOST-11・HOST-12: 記録を書けない形は DB に触れず失敗にする。
        let kinds = kinds_of(&records).ok_or(StoreError::Unknown)?;
        let mut tx = pool.begin().await.map_err(|e| classify_sqlx(&e))?;
        let r = start_statements(&mut tx, &change, &kinds, stop).await;
        finish(tx, r).await
    }

    /// 試験専用（`fault-injection` feature）: `at` の位置で失敗させ、rollback の完了を待ってから `Unknown` を返す。
    /// 契約の `start_recovery` と同じ文の並びを通る。
    #[cfg(feature = "fault-injection")]
    pub fn start_recovery_interrupted(
        &self,
        start: Recorded<RecoveryStart>,
        at: RecoveryStartFault,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        Self::start_with(self.pool.clone(), start, Some(at))
    }
}

impl RecoveryFlowStore for PgRecoveryFlowStore {
    fn start_recovery(
        &self,
        start: Recorded<RecoveryStart>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        Self::start_with(self.pool.clone(), start, StartStop::default())
    }

    fn complete_recovery(
        &self,
        completion: Recorded<RecoveryCompletion>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        Self::complete_with(self.pool.clone(), completion, Stop::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mark_used_sql_binds_principal_scope_expiry_and_no_db_clock() {
        assert!(MARK_USED.contains("p.principal_id = $2"));
        assert!(MARK_USED.contains("s.scope = 'recovery_passkey_registration'"));
        assert!(MARK_USED.contains("s.revoked_at_ms IS NULL"));
        assert!(MARK_USED.contains("$3 < s.expires_at_ms"));
        assert!(INSERT_RECOVERY_SESSION.contains("'recovery_passkey_registration'"));
        for sql in [MARK_USED, REVOKE_ALL_CREDENTIALS, INSERT_RECOVERY_SESSION] {
            assert!(!sql.to_ascii_lowercase().contains("now()"));
            assert!(!sql.to_ascii_lowercase().contains("current_timestamp"));
        }
    }

    #[test]
    fn revoke_all_credentials_is_a_mark_not_a_delete() {
        assert!(REVOKE_ALL_CREDENTIALS.contains("credential_revocations"));
        assert!(
            !REVOKE_ALL_CREDENTIALS
                .to_ascii_uppercase()
                .contains("DELETE")
        );
    }

    #[test]
    fn marked_one_maps_rows() {
        assert_eq!(marked_one(&[7]), Ok(7));
        assert_eq!(marked_one(&[]), Err(rejected()));
        assert_eq!(marked_one(&[1, 2]), Err(StoreError::Unknown));
    }

    #[test]
    fn expect_rows_must_match() {
        assert_eq!(expect_rows(2, 2), Ok(()));
        assert_eq!(expect_rows(1, 2), Err(StoreError::Unknown));
    }
}

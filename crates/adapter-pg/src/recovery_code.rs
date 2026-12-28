//! `RecoveryCodeStore` の PostgreSQL 実装（AUDB-12）。試験専用で、本番の DB 実装ではない。
//!
//! 秘密部は鍵なしの SHA-256 だけで保存する（SECR-4）。参照実装の合格は組込み先の合格に数えず、
//! AUDB-12 の確定の範囲を広げない（ACPT-7）。同時消費・遅延・変異 M4-1 の契約テストは `tests/recovery_code_contract_pg.rs`（#734・#735）。

use std::fmt;

use fandhe_auth_core::db_contract::{
    PresentedRecoveryCode, PrincipalId, Recorded, RecoveryCodeId, RecoveryCodeReissue,
    RecoveryCodeRevocation, RecoveryCodeStore, Rejection, SecretString, StoreError,
};
use sqlx::{PgExecutor, PgPool};

use crate::session::{kind_name, require_acting_session, session_id_sha256};

const PRIMARY_KEY: &str = "recovery_codes_code_id_key";

/// 1 コード 1 行（SECR-3）。形は `D-2026-12-19-5` の (3)(a)（TASK-505）。平文・可逆な形の列と時刻の列は持たない（SECR-4・AUDB-16）。
/// `revoked` は再発行・失効で立てる（AUDB-49）。時刻は記録の表に書く。
pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS recovery_codes (\
    code_id bytea NOT NULL CHECK (octet_length(code_id) > 0), \
    principal_id bytea NOT NULL CHECK (octet_length(principal_id) > 0), \
    secret_sha256 bytea NOT NULL CHECK (octet_length(secret_sha256) = 32), \
    consumed boolean NOT NULL DEFAULT FALSE, \
    revoked boolean NOT NULL DEFAULT FALSE, \
    CONSTRAINT recovery_codes_code_id_key PRIMARY KEY (code_id))";

/// 失効・再発行の記録（HOST-11）。自由な文字列・JSON・秘密値の欄を持たない（HOST-10）。
pub(crate) const RECORDS_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS recovery_code_change_records (\
    principal_id bytea NOT NULL CHECK (octet_length(principal_id) > 0), \
    kind text NOT NULL CHECK (kind IN ('issuance','revocation','link','unlink',\
'principal_creation','first_passkey_grant_issuance','first_passkey_grant_consumption')), \
    at_ms bigint NOT NULL)";

const INSERT: &str =
    "INSERT INTO recovery_codes (code_id, principal_id, secret_sha256) VALUES ($1, $2, $3)";

/// 本人ごとの直列化。同じ本人の再発行が並ぶと、どちらも旧い組だけを失効させ、新しい組が 2 つ残るため。
/// 鍵は本人 ID から作る。衝突しても余計に直列化されるだけで、正しさは変わらない。
const LOCK_PRINCIPAL: &str =
    "SELECT pg_advisory_xact_lock(hashtextextended(encode($1, 'hex'), 610))";

/// 所有者の読み取り 1 文。状態は変えない。未使用は未消費かつ未失効（AUDB-49）。
const FIND_OWNER: &str = "SELECT principal_id FROM recovery_codes \
    WHERE code_id = $1 AND secret_sha256 = $2 AND consumed = FALSE AND revoked = FALSE";

/// 再発行と失効の、未使用のコードを失効させる文（記録は最後にまとめて書く）。
const REVOKE_FOR_REISSUE: &str = "UPDATE recovery_codes SET revoked = TRUE \
    WHERE principal_id = $1 AND consumed = FALSE AND revoked = FALSE";

const INSERT_MANY: &str = "INSERT INTO recovery_codes (code_id, principal_id, secret_sha256) \
    SELECT t.id, $3, t.h FROM unnest($1::bytea[], $2::bytea[]) AS t(id, h)";

const INSERT_RECORDS: &str = "INSERT INTO recovery_code_change_records (principal_id, kind, at_ms) \
    SELECT $1, k, $2 FROM unnest($3::text[]) AS k";

/// 再発行と失効が書く行（操作中のセッションと本人の復旧セッション。失効は `$2` が NULL）を、`row_id` の順で先にロックする。
/// 全失効などと行の取り方が逆になる機会を減らす。無くなりはせず、そのときは `Retryable` になる。
const LOCK_REISSUE_SESSIONS: &str = "SELECT s.row_id FROM auth_sessions s \
    JOIN session_principals p ON p.session_row_id = s.row_id \
    WHERE p.principal_id = $1 AND s.revoked_at_ms IS NULL \
    AND (s.session_id_sha256 = $2 OR s.scope = 'recovery_passkey_registration') \
    ORDER BY s.row_id FOR UPDATE OF s";

/// 本人の復旧セッションを全て失効させる（期限切れも含める）。通常のスコープの行と別の本人の行は条件に入らない。
const REVOKE_RECOVERY_SESSIONS: &str = "UPDATE auth_sessions s SET revoked_at_ms = $2 \
    FROM session_principals p \
    WHERE p.session_row_id = s.row_id AND p.principal_id = $1 \
    AND s.scope = 'recovery_passkey_registration' AND s.revoked_at_ms IS NULL";

/// 試験専用の再発行と失効の失敗の注入点（仮称）。`fault-injection` feature（既定で無効）の build だけに現れる。
/// 止めた誤りは rollback して `Unknown` で返す。
#[cfg(feature = "fault-injection")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReissueFault {
    /// 旧いコードの失効の後。
    AfterRevokeCodes,
    /// 復旧セッションの失効の後。
    AfterRevokeRecoverySessions,
    /// 全部を書いた後、commit の直前。
    BeforeCommit,
}

/// 注入の指定。既定の build では常に何も止めない（値を持たない型）。
#[cfg(feature = "fault-injection")]
type ReissueStop = Option<ReissueFault>;
#[cfg(not(feature = "fault-injection"))]
#[derive(Default, Clone, Copy)]
struct ReissueStop;

#[derive(Clone, Copy)]
enum ReissuePoint {
    AfterRevokeCodes,
    AfterRevokeRecoverySessions,
    BeforeCommit,
}

#[cfg(feature = "fault-injection")]
fn inject_reissue(stop: ReissueStop, at: ReissuePoint) -> Result<(), StoreError> {
    let here = match at {
        ReissuePoint::AfterRevokeCodes => ReissueFault::AfterRevokeCodes,
        ReissuePoint::AfterRevokeRecoverySessions => ReissueFault::AfterRevokeRecoverySessions,
        ReissuePoint::BeforeCommit => ReissueFault::BeforeCommit,
    };
    if stop == Some(here) {
        Err(StoreError::Unknown)
    } else {
        Ok(())
    }
}

#[cfg(not(feature = "fault-injection"))]
fn inject_reissue(_: ReissueStop, _: ReissuePoint) -> Result<(), StoreError> {
    Ok(())
}

/// 条件付きの 1 文の更新。読んでから書かない（AUDB-2・AUDB-15）。
const CONSUME: &str = "UPDATE recovery_codes SET consumed = TRUE \
    WHERE code_id = $1 AND principal_id = $2 AND secret_sha256 = $3 \
    AND consumed = FALSE AND revoked = FALSE";

/// 表を作る。試験の準備専用で migration ではない（本番の migration は組込み先）。
///
/// 再発行と失効はセッションの行も読み書きするので、[`install_session_schema`](crate::install_session_schema) の表も要る。
pub async fn install_recovery_code_schema(pool: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query(SCHEMA).execute(pool).await?;
    sqlx::query(RECORDS_SCHEMA).execute(pool).await.map(|_| ())
}

/// 秘密部の SHA-256（鍵なし。SECR-4）。平文は DB へ送らない（SECR-23）。
fn secret_sha256(code: &PresentedRecoveryCode) -> Vec<u8> {
    sha256(code.secret())
}

pub(crate) fn sha256(secret: &SecretString) -> Vec<u8> {
    // SECR-16: expose はハッシュ化の直前だけ。
    ring::digest::digest(&ring::digest::SHA256, secret.expose().as_bytes())
        .as_ref()
        .to_vec()
}

/// 記録の種別名を全て写す。1 件でも未知なら `None`、0 件も `None`（HOST-11・HOST-12）。
fn record_names<'a>(
    kinds: impl Iterator<Item = &'a fandhe_auth_core::db_contract::ChangeRecord>,
) -> Option<Vec<String>> {
    let names: Option<Vec<String>> = kinds
        .map(|r| kind_name(r.kind()).map(str::to_owned))
        .collect();
    names.filter(|n| !n.is_empty())
}

/// 複数行の挿入の行数から契約の結果へ。件数が合わなければ成功に倒さない（AUDB-28）。
fn expect_rows(rows: u64, want: usize) -> Result<(), StoreError> {
    if rows == want as u64 {
        Ok(())
    } else {
        Err(StoreError::Unknown)
    }
}

/// 更新の行数から契約の結果へ。1 以外は成功に倒さない（AUDB-28）。
fn outcome(rows_affected: u64) -> Result<(), StoreError> {
    match rows_affected {
        1 => Ok(()),
        0 => Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
        _ => Err(StoreError::Unknown),
    }
}

async fn consume_hashed<'e, E: PgExecutor<'e>>(
    executor: E,
    id: Vec<u8>,
    principal: Vec<u8>,
    hash: Vec<u8>,
) -> Result<(), StoreError> {
    sqlx::query(CONSUME)
        .bind(id)
        .bind(principal)
        .bind(hash)
        .execute(executor)
        .await
        .map_err(|e| classify_sqlx(&e))
        .and_then(|r| outcome(r.rows_affected()))
}

/// 復旧コードを消費する。自分では commit しない。
///
/// TASK-621 の 1 操作の中で、同じトランザクション・同じ条件で呼ぶための口（`D-2026-12-12-14`）。
/// プール・接続・トランザクションのどれでも呼べる。
pub async fn consume_recovery_code_in<'e, E: PgExecutor<'e>>(
    executor: E,
    code: &PresentedRecoveryCode,
) -> Result<(), StoreError> {
    consume_hashed(
        executor,
        code.id().as_bytes().to_vec(),
        code.principal().as_bytes().to_vec(),
        secret_sha256(code),
    )
    .await
}

/// `RecoveryCodeStore` の参照実装。
///
/// 識別部が無い・別の本人・秘密部の不一致・消費済みは区別せず同じ拒否で、どの行も変えない（THRT-25・LIFE-24）。
/// DB の誤りコード・文・値・秘密部は外へ出さない（AUDB-5・SECR-23）。
pub struct PgRecoveryCodeStore {
    pool: PgPool,
}

impl PgRecoveryCodeStore {
    /// 接続プールから作る。
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// 試験の準備専用の登録。発行の契約の操作ではない（発行は TASK-505・TASK-257 の範囲）。
    pub async fn seed_recovery_code(&self, code: &PresentedRecoveryCode) -> Result<(), StoreError> {
        sqlx::query(INSERT)
            .bind(code.id().as_bytes().to_vec())
            .bind(code.principal().as_bytes().to_vec())
            .bind(secret_sha256(code))
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(|e| classify_sqlx(&e))
    }
}

impl PgRecoveryCodeStore {
    fn revoke_with(
        pool: PgPool,
        revocation: Recorded<RecoveryCodeRevocation>,
        stop: ReissueStop,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        let (change, records) = revocation.into_parts();
        let principal = change.principal().as_bytes().to_vec();
        let at_ms = change.at_ms();
        let names = record_names(records.iter());
        async move {
            // HOST-11・HOST-12: 記録を書けない形は DB に触れず失敗にする。
            let names = names.ok_or(StoreError::Unknown)?;
            let mut tx = pool.begin().await.map_err(|e| classify_sqlx(&e))?;
            let r = revoke_statements(&mut tx, &principal, at_ms, names, stop).await;
            finish(tx, r).await
        }
    }

    /// 試験専用（`fault-injection` feature）: `at` の位置で失敗させる失効。契約の操作と同じ関数を通る。
    #[cfg(feature = "fault-injection")]
    pub fn revoke_unused_recovery_codes_interrupted(
        &self,
        revocation: Recorded<RecoveryCodeRevocation>,
        at: ReissueFault,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        Self::revoke_with(self.pool.clone(), revocation, Some(at))
    }

    fn reissue_with(
        pool: PgPool,
        reissue: Recorded<RecoveryCodeReissue>,
        stop: ReissueStop,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        let (change, records) = reissue.into_parts();
        let principal = change.principal().as_bytes().to_vec();
        let at_ms = change.at_ms();
        let session = session_id_sha256(change.acting_session().session());
        let ids: Vec<Vec<u8>> = change
            .codes()
            .iter()
            .map(|c| c.id().as_bytes().to_vec())
            .collect();
        let hashes: Vec<Vec<u8>> = change.codes().iter().map(|c| sha256(c.secret())).collect();
        let names = record_names(records.iter());
        async move {
            let names = names.ok_or(StoreError::Unknown)?;
            // AUDB-28: 挿入するコードが 0 件なら、旧コードの失効より前に DB へ触れず拒否する
            reject_empty_reissue(ids.len())?;
            let mut tx = pool.begin().await.map_err(|e| classify_sqlx(&e))?;
            let r = reissue_statements(
                &mut tx, &session, &principal, at_ms, ids, hashes, names, stop,
            )
            .await;
            finish(tx, r).await
        }
    }

    /// 試験専用（`fault-injection` feature）: `at` の位置で失敗させる再発行。契約の操作と同じ文の並びを通る。
    #[cfg(feature = "fault-injection")]
    pub fn reissue_recovery_codes_interrupted(
        &self,
        reissue: Recorded<RecoveryCodeReissue>,
        at: ReissueFault,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        Self::reissue_with(self.pool.clone(), reissue, Some(at))
    }
}

impl fmt::Debug for PgRecoveryCodeStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PgRecoveryCodeStore(..)")
    }
}

/// SQLSTATE と制約名から契約の分類へ。既定は `Unknown`（AUDB-28）。
fn classify(code: Option<&str>, constraint: Option<&str>) -> StoreError {
    match (code, constraint) {
        (Some("23505"), Some(PRIMARY_KEY)) => StoreError::Rejected(Rejection::AlreadyRegistered),
        (Some("40001" | "40P01"), _) => StoreError::Retryable,
        _ => StoreError::Unknown,
    }
}

pub(crate) fn classify_sqlx(e: &sqlx::Error) -> StoreError {
    match e {
        sqlx::Error::PoolTimedOut => StoreError::Retryable,
        sqlx::Error::Database(db) => classify(db.code().as_deref(), db.constraint()),
        _ => StoreError::Unknown,
    }
}

/// どの誤りでも rollback の完了を待ってから返す。drop だけに任せない。
pub(crate) async fn finish(
    tx: sqlx::Transaction<'_, sqlx::Postgres>,
    result: Result<(), StoreError>,
) -> Result<(), StoreError> {
    match result {
        Ok(()) => tx.commit().await.map_err(|e| classify_sqlx(&e)),
        Err(e) => {
            let _ = tx.rollback().await;
            Err(e)
        }
    }
}

pub(crate) async fn lock_principal(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    principal: &[u8],
) -> Result<(), StoreError> {
    sqlx::query(LOCK_PRINCIPAL)
        .bind(principal)
        .execute(&mut **tx)
        .await
        .map(|_| ())
        .map_err(|e| classify_sqlx(&e))
}

/// 順は再発行と同じ。本人の直列化、復旧セッションの行、コード、復旧セッション、記録。
/// 失効させる対象が何も無ければ記録も書かない。
async fn revoke_statements(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    principal: &[u8],
    at_ms: i64,
    names: Vec<String>,
    stop: ReissueStop,
) -> Result<(), StoreError> {
    lock_principal(tx, principal).await?;
    lock_written_sessions(tx, principal, None).await?;
    let codes = revoke_for_reissue(tx, principal).await?;
    inject_reissue(stop, ReissuePoint::AfterRevokeCodes)?;
    let sessions = revoke_recovery_sessions(tx, principal, at_ms).await?;
    inject_reissue(stop, ReissuePoint::AfterRevokeRecoverySessions)?;
    if codes > 0 || sessions > 0 {
        let n = names.len();
        let rows = sqlx::query(INSERT_RECORDS)
            .bind(principal)
            .bind(at_ms)
            .bind(names)
            .execute(&mut **tx)
            .await
            .map_err(|e| classify_sqlx(&e))?
            .rows_affected();
        expect_rows(rows, n)?;
    }
    inject_reissue(stop, ReissuePoint::BeforeCommit)
}

async fn lock_written_sessions(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    principal: &[u8],
    acting: Option<&[u8]>,
) -> Result<(), StoreError> {
    sqlx::query(LOCK_REISSUE_SESSIONS)
        .bind(principal)
        .bind(acting)
        .execute(&mut **tx)
        .await
        .map(|_| ())
        .map_err(|e| classify_sqlx(&e))
}

async fn revoke_recovery_sessions(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    principal: &[u8],
    at_ms: i64,
) -> Result<u64, StoreError> {
    sqlx::query(REVOKE_RECOVERY_SESSIONS)
        .bind(principal)
        .bind(at_ms)
        .execute(&mut **tx)
        .await
        .map(|r| r.rows_affected())
        .map_err(|e| classify_sqlx(&e))
}

fn reject_empty_reissue(codes: usize) -> Result<(), StoreError> {
    if codes == 0 {
        return Err(StoreError::Unknown);
    }
    Ok(())
}

/// 順は、本人の直列化、書くセッションの行（`row_id` の順のロック）、操作中の行の条件、旧いコードの失効、復旧セッションの失効、保存と記録。
/// 開始・完了も本人の直列化を最初に取るので、互いの復旧セッションの行を逆順に待たない。
#[allow(clippy::too_many_arguments)]
async fn reissue_statements(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    session_hash: &[u8],
    principal: &[u8],
    at_ms: i64,
    ids: Vec<Vec<u8>>,
    hashes: Vec<Vec<u8>>,
    names: Vec<String>,
    stop: ReissueStop,
) -> Result<(), StoreError> {
    lock_principal(tx, principal).await?;
    lock_written_sessions(tx, principal, Some(session_hash)).await?;
    require_acting_session(tx, session_hash, principal, at_ms).await?;
    revoke_for_reissue(tx, principal).await?;
    inject_reissue(stop, ReissuePoint::AfterRevokeCodes)?;
    revoke_recovery_sessions(tx, principal, at_ms).await?;
    inject_reissue(stop, ReissuePoint::AfterRevokeRecoverySessions)?;
    store_reissued(tx, principal, at_ms, ids, hashes, names).await?;
    inject_reissue(stop, ReissuePoint::BeforeCommit)
}

/// 再発行の前段 C: 残りの未使用のコードを失効させる（AUDB-54 の注入点の分割のため単独で呼べる）。
pub(crate) async fn revoke_for_reissue(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    principal: &[u8],
) -> Result<u64, StoreError> {
    sqlx::query(REVOKE_FOR_REISSUE)
        .bind(principal)
        .execute(&mut **tx)
        .await
        .map(|r| r.rows_affected())
        .map_err(|e| classify_sqlx(&e))
}

/// 再発行の後段 F: 新しいコードの保存と記録。
pub(crate) async fn store_reissued(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    principal: &[u8],
    at_ms: i64,
    ids: Vec<Vec<u8>>,
    hashes: Vec<Vec<u8>>,
    names: Vec<String>,
) -> Result<(), StoreError> {
    let (codes, n) = (ids.len(), names.len());
    let rows = sqlx::query(INSERT_MANY)
        .bind(ids)
        .bind(hashes)
        .bind(principal)
        .execute(&mut **tx)
        .await
        .map_err(|e| classify_sqlx(&e))?
        .rows_affected();
    expect_rows(rows, codes)?;
    let rows = sqlx::query(INSERT_RECORDS)
        .bind(principal)
        .bind(at_ms)
        .bind(names)
        .execute(&mut **tx)
        .await
        .map_err(|e| classify_sqlx(&e))?
        .rows_affected();
    expect_rows(rows, n)
}

impl RecoveryCodeStore for PgRecoveryCodeStore {
    fn find_recovery_code_owner(
        &self,
        id: &RecoveryCodeId,
        secret: &SecretString,
    ) -> impl std::future::Future<Output = Result<Option<PrincipalId>, StoreError>> + Send {
        let pool = self.pool.clone();
        let id = id.as_bytes().to_vec();
        let hash = sha256(secret);
        async move {
            let row: Option<(Vec<u8>,)> = sqlx::query_as(FIND_OWNER)
                .bind(id)
                .bind(hash)
                .fetch_optional(&pool)
                .await
                .map_err(|e| classify_sqlx(&e))?;
            match row {
                None => Ok(None),
                Some((p,)) => PrincipalId::new(p).map(Some).ok_or(StoreError::Unknown),
            }
        }
    }

    fn revoke_unused_recovery_codes(
        &self,
        revocation: Recorded<RecoveryCodeRevocation>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        Self::revoke_with(self.pool.clone(), revocation, ReissueStop::default())
    }

    fn reissue_recovery_codes(
        &self,
        reissue: Recorded<RecoveryCodeReissue>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        Self::reissue_with(self.pool.clone(), reissue, ReissueStop::default())
    }

    fn consume_recovery_code(
        &self,
        code: &PresentedRecoveryCode,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        let pool = self.pool.clone();
        let id = code.id().as_bytes().to_vec();
        let principal = code.principal().as_bytes().to_vec();
        let hash = secret_sha256(code);
        async move { consume_hashed(&pool, id, principal, hash).await }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};

    use fandhe_auth_core::db_contract::SecretString;
    use fandhe_auth_core::db_contract::{PrincipalId, RecoveryCodeId};

    use super::*;

    fn rand_secret() -> String {
        let mut s = String::new();
        for _ in 0..4 {
            s.push_str(&format!(
                "{:016x}",
                RandomState::new().build_hasher().finish()
            ));
        }
        s
    }

    fn code(secret: &str) -> PresentedRecoveryCode {
        PresentedRecoveryCode::new(
            PrincipalId::new(vec![1; 16]).expect("principal"),
            RecoveryCodeId::new(vec![2; 16]).expect("id"),
            SecretString::new(secret.to_owned()),
        )
        .expect("code")
    }

    #[test]
    fn empty_reissue_is_rejected() {
        assert!(matches!(reject_empty_reissue(0), Err(StoreError::Unknown)));
        assert!(reject_empty_reissue(1).is_ok());
    }

    #[test]
    fn primary_key_violation_is_already_registered() {
        assert_eq!(
            classify(Some("23505"), Some(PRIMARY_KEY)),
            StoreError::Rejected(Rejection::AlreadyRegistered)
        );
        assert_eq!(classify(Some("23505"), Some("other")), StoreError::Unknown);
        assert_eq!(classify(Some("23505"), None), StoreError::Unknown);
    }

    #[test]
    fn serialization_and_deadlock_are_retryable() {
        assert_eq!(classify(Some("40001"), None), StoreError::Retryable);
        assert_eq!(classify(Some("40P01"), None), StoreError::Retryable);
        assert_eq!(classify(Some("XX000"), None), StoreError::Unknown);
        assert_eq!(classify(None, None), StoreError::Unknown);
    }

    #[test]
    fn outcome_maps_rows_affected() {
        assert_eq!(outcome(1), Ok(()));
        assert_eq!(
            outcome(0),
            Err(StoreError::Rejected(Rejection::AlreadyConsumed))
        );
        assert_eq!(outcome(2), Err(StoreError::Unknown));
    }

    #[test]
    fn row_helpers() {
        assert_eq!(expect_rows(3, 3), Ok(()));
        assert_eq!(expect_rows(2, 3), Err(StoreError::Unknown));
    }

    #[test]
    fn consume_and_find_require_unrevoked() {
        assert!(CONSUME.contains("revoked = FALSE"));
        assert!(FIND_OWNER.contains("revoked = FALSE"));
        assert!(FIND_OWNER.contains("consumed = FALSE"));
        assert!(!FIND_OWNER.contains("UPDATE"));
    }

    #[test]
    fn record_kinds_match_check_and_empty_is_refused() {
        use fandhe_auth_core::db_contract::ChangeKind;
        let r = Recorded::new((), ChangeKind::Revocation).with_kind(ChangeKind::Issuance);
        let (_, recs) = r.into_parts();
        let names = record_names(recs.iter()).expect("known");
        for n in &names {
            assert!(RECORDS_SCHEMA.contains(&format!("'{n}'")), "{n}");
        }
        assert_eq!(record_names(std::iter::empty()), None);
    }

    #[test]
    fn hash_is_32_bytes_deterministic_and_not_plaintext() {
        let s = rand_secret();
        let h = secret_sha256(&code(&s));
        assert_eq!(h.len(), 32);
        assert_eq!(h, secret_sha256(&code(&s)));
        assert_ne!(h, secret_sha256(&code(&rand_secret())));
    }

    /// SCHEMA の列定義（CONSTRAINT の句を除く）から (列名, 残りの定義) を取り出す。
    fn schema_columns() -> Vec<(String, String)> {
        let body = SCHEMA
            .split_once("recovery_codes (")
            .expect("table header")
            .1;
        body.split(", ")
            .filter(|d| !d.trim_start().starts_with("CONSTRAINT"))
            .map(|d| {
                let (name, rest) = d.trim().split_once(' ').expect("column definition");
                (name.to_owned(), rest.to_owned())
            })
            .collect()
    }

    /// SECR-4・TASK-505: 保存の列は許可の集合と完全一致で、秘密部の列は鍵なし SHA-256 の 1 つだけ。
    /// argon2・HMAC・salt・平文の列を足すと許可の集合から外れて落ちる。
    #[test]
    fn schema_columns_are_exactly_the_allowed_set() {
        let cols = schema_columns();
        assert!(!cols.is_empty(), "column extraction must see columns");
        let mut names: Vec<&str> = cols.iter().map(|(n, _)| n.as_str()).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "code_id",
                "consumed",
                "principal_id",
                "revoked",
                "secret_sha256"
            ],
            "recovery_codes columns must match the allowed set"
        );
        let secret = cols
            .iter()
            .find(|(n, _)| n == "secret_sha256")
            .expect("secret column");
        assert!(secret.1.starts_with("bytea"), "secret column is bytea");
        assert!(
            secret.1.contains("octet_length(secret_sha256) = 32"),
            "secret column is 32 bytes"
        );
    }

    /// SECR-4・TASK-505: 入力は秘密部のバイト列だけで、鍵・salt・識別部を混ぜない。
    /// 同じ ring を使うため SHA-256 の実装の証明ではなく、入力の範囲だけを示す。
    #[test]
    fn hash_input_is_the_secret_only() {
        let s = rand_secret();
        let direct = ring::digest::digest(&ring::digest::SHA256, s.as_bytes());
        assert!(
            secret_sha256(&code(&s))[..] == *direct.as_ref(),
            "hash input differs from the secret-only digest"
        );
        let other = PresentedRecoveryCode::new(
            PrincipalId::new(vec![9; 16]).expect("principal"),
            RecoveryCodeId::new(vec![8; 16]).expect("id"),
            SecretString::new(s.clone()),
        )
        .expect("code");
        assert!(
            secret_sha256(&other) == secret_sha256(&code(&s)),
            "hash depends on non-secret input"
        );
    }
}

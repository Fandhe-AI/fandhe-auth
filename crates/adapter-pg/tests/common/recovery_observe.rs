//! 復旧・失効の契約テストが共有する、状態の読み戻しと注入点の対応（試験専用）。

use fandhe_auth_adapter_pg::{RecoveryFault, RevocationFault};
use fandhe_auth_core::db_contract::{PrincipalId, StoreError};
use fandhe_auth_db_tests::contract::recovery_flow::{CompleteInjection, RecoveryObservation};
use fandhe_auth_db_tests::contract::revocation::principal_injection::PrincipalRevokeInjection;
use sqlx::PgPool;

const VALID: &str = "SELECT count(*) FROM credentials c WHERE c.principal_id = $1 AND NOT EXISTS (SELECT 1 FROM credential_revocations r WHERE r.credential_id = c.credential_id)";
const ROWS: &str = "SELECT count(*) FROM credentials WHERE principal_id = $1";
const UNUSED: &str =
    "SELECT count(*) FROM recovery_codes WHERE principal_id = $1 AND NOT revoked AND NOT consumed";
const CONSUMED: &str = "SELECT count(*) FROM recovery_codes WHERE principal_id = $1 AND consumed";
const REVOKED: &str = "SELECT count(*) FROM recovery_codes WHERE principal_id = $1 AND revoked";
const OTHER: &str = "SELECT count(*) FROM auth_sessions s JOIN session_principals p ON p.session_row_id = s.row_id WHERE p.principal_id = $1 AND s.revoked_at_ms IS NULL AND (s.scope IS NULL OR s.scope <> 'recovery_passkey_registration')";
const RECOVERY: &str = "SELECT count(*) FROM auth_sessions s JOIN session_principals p ON p.session_row_id = s.row_id WHERE p.principal_id = $1 AND s.revoked_at_ms IS NULL AND s.scope = 'recovery_passkey_registration'";
/// 通知と記録は表全体の数で、直列の前後比較でだけ意味を持つ。
const NOTICES: &str = "SELECT count(*) FROM outbox_notices";
const RECORDS: &str = "SELECT (SELECT count(*) FROM session_change_records) + (SELECT count(*) FROM recovery_code_change_records) + (SELECT count(*) FROM revocation_change_records)";

/// 本人の状態の件数を読む。DB の誤りの本文は出さない（SECR-23）。
pub async fn observe_recovery(
    pool: &PgPool,
    principal: &PrincipalId,
) -> Result<RecoveryObservation, StoreError> {
    let id = principal.as_bytes();
    let mut n = [0usize; 9];
    for (slot, sql) in n.iter_mut().zip([
        VALID, ROWS, UNUSED, CONSUMED, REVOKED, OTHER, RECOVERY, NOTICES, RECORDS,
    ]) {
        let q = sqlx::query_scalar::<_, i64>(sql);
        let q = if sql.contains("$1") { q.bind(id) } else { q };
        let c = q.fetch_one(pool).await.map_err(|_| StoreError::Unknown)?;
        *slot = usize::try_from(c).map_err(|_| StoreError::Unknown)?;
    }
    Ok(RecoveryObservation {
        valid_credentials: n[0],
        credential_rows: n[1],
        unused_codes: n[2],
        consumed_codes: n[3],
        revoked_codes: n[4],
        active_other_sessions: n[5],
        active_recovery_sessions: n[6],
        notices: n[7],
        records: n[8],
    })
}

/// 復旧の完了の注入点を参照実装の点へ写す。
pub fn recovery_fault(at: CompleteInjection) -> RecoveryFault {
    match at {
        CompleteInjection::AfterMarkUsed => RecoveryFault::AfterMarkUsed,
        CompleteInjection::AfterRevokeCredentials => RecoveryFault::AfterRevokeCredentials,
        CompleteInjection::AfterRegisterCredential => RecoveryFault::AfterRegisterCredential,
        CompleteInjection::AfterRevokeCodes => RecoveryFault::AfterRevokeCodes,
        CompleteInjection::AfterReissueCodes => RecoveryFault::AfterReissueCodes,
        CompleteInjection::AfterRevocation => RecoveryFault::AfterRevocation,
        CompleteInjection::BeforeCommit => RecoveryFault::BeforeCommit,
    }
}

/// 失効の注入点を参照実装の点へ写す。
pub fn revocation_fault(at: PrincipalRevokeInjection) -> RevocationFault {
    match at {
        PrincipalRevokeInjection::AfterCredentialMark => RevocationFault::AfterCredentialMark,
        PrincipalRevokeInjection::AfterSessions => RevocationFault::AfterSessions,
        PrincipalRevokeInjection::AfterAgents => RevocationFault::AfterAgents,
        PrincipalRevokeInjection::AfterLineages => RevocationFault::AfterLineages,
        PrincipalRevokeInjection::AfterLineageRecords => RevocationFault::AfterRevoke,
        PrincipalRevokeInjection::AfterRecord => RevocationFault::AfterRecord,
        PrincipalRevokeInjection::AfterNotice => RevocationFault::AfterNotice,
        PrincipalRevokeInjection::BeforeCommit => RevocationFault::BeforeCommit,
    }
}

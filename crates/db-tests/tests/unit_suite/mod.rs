//! 全ての契約の準備用の trait を `Unit` に揃え、入口を全部流す（TASK-718 2/10）。

use super::{Unit, block_on};
use crate::s256::s256;
use fandhe_auth_core::db_contract::AuditCopyKey;
use fandhe_auth_core::db_contract::AuditCopyReconcileError;
use fandhe_auth_core::db_contract::AuditCopyReconciler;
use fandhe_auth_core::db_contract::AuditCopyReport;
use fandhe_auth_core::db_contract::AuditKind;
use fandhe_auth_core::db_contract::AuthCodeBinding;
use fandhe_auth_core::db_contract::AuthCodeGrant;
use fandhe_auth_core::db_contract::AuthCodeValue;
use fandhe_auth_core::db_contract::CredentialRevocation;
use fandhe_auth_core::db_contract::ExternalIdentityKey;
use fandhe_auth_core::db_contract::ExternalIdentityLink;
use fandhe_auth_core::db_contract::ExternalIdentityUnlink;
use fandhe_auth_core::db_contract::ExternalRegistration;
use fandhe_auth_core::db_contract::ExternalStore;
use fandhe_auth_core::db_contract::IdentityLinkOutcome;
use fandhe_auth_core::db_contract::IdentityLinkStore;
use fandhe_auth_core::db_contract::IssuanceRecordTransfer;
use fandhe_auth_core::db_contract::IssuedTokenSet;
use fandhe_auth_core::db_contract::NewAuditEntry;
use fandhe_auth_core::db_contract::PrincipalId;
use fandhe_auth_core::db_contract::PrincipalRevocation;
use fandhe_auth_core::db_contract::PrincipalSessionsRevocation;
use fandhe_auth_core::db_contract::Recorded;
use fandhe_auth_core::db_contract::RecoveryCompletion;
use fandhe_auth_core::db_contract::RecoveryFlowStore;
use fandhe_auth_core::db_contract::RecoveryStart;
use fandhe_auth_core::db_contract::SessionId;
use fandhe_auth_core::db_contract::StoreError;
use fandhe_auth_core::external_assertion::ConnectionId;
use fandhe_auth_core::external_login::{PluginError, PluginId};
use fandhe_auth_core::outbound_http::{
    ConnectionOutbound, OutboundHttp, OutboundRequest, OutboundResponse,
};
use fandhe_auth_core::plugin_registry::{
    ExternalAuthMethod, PluginContractVersion, PluginDescriptor,
};
use fandhe_auth_db_tests::contract::acting_change::{InterleavedOperation, InterleavedOutcome};
use fandhe_auth_db_tests::contract::audit::AuditTamperOutcome;
use fandhe_auth_db_tests::contract::audit::AuditTamperProbe;
use fandhe_auth_db_tests::contract::audit::copy::AuditCopyRewriteScope;
use fandhe_auth_db_tests::contract::audit::copy::AuditCopyTamperProbe;
use fandhe_auth_db_tests::contract::auth_code::injection::AuthCodeInterruptedExchange;
use fandhe_auth_db_tests::contract::auth_code::injection::AuthCodeRecordReadBack;
use fandhe_auth_db_tests::contract::auth_code::injection::ExchangeInjection;
use fandhe_auth_db_tests::contract::auth_code::injection::RecordCounts;
use fandhe_auth_db_tests::contract::credential::additional::CredentialInterleavedAddition;
use fandhe_auth_db_tests::contract::credential::delete_condition::CredentialInterleavedRevocation;
use fandhe_auth_db_tests::contract::identity_link::boundary::IdentityLinkInjection;
use fandhe_auth_db_tests::contract::identity_link::boundary::IdentityLinkInterrupted;
use fandhe_auth_db_tests::contract::identity_link::boundary::IdentityLinkReadBack;
use fandhe_auth_db_tests::contract::identity_link::boundary::IdentityLinkRecordCounts;
use fandhe_auth_db_tests::contract::identity_link::unlink::IdentityLinkConditionSeed;
use fandhe_auth_db_tests::contract::identity_link::unlink::IdentityLinkPasskeyRevocationSeed;
use fandhe_auth_db_tests::contract::issuance::IssuanceStopSeed;
use fandhe_auth_db_tests::contract::issuance_transfer::{IssuanceTransferProbe, TransferRoute};
use fandhe_auth_db_tests::contract::plugin::ReauthenticationParameter;
use fandhe_auth_db_tests::contract::plugin::{
    CodeChallengeSource, IdpAnswer, IdpIdentifier, PluginFlow, PluginOutcome, PluginUnderTest,
};
use fandhe_auth_db_tests::contract::port::ProbeFailed;
use fandhe_auth_db_tests::contract::principal::profile::PrincipalProfileReadBack;
use fandhe_auth_db_tests::contract::principal::profile::PrincipalProfileRows;
use fandhe_auth_db_tests::contract::principal::profile::PrincipalWriteInjection;
use fandhe_auth_db_tests::contract::principal::profile::PrincipalWriteInterrupted;
use fandhe_auth_db_tests::contract::recovery_code::RecoveryCodeInterleavedReissue;
use fandhe_auth_db_tests::contract::recovery_code::RecoveryCodeRecordCounts;
use fandhe_auth_db_tests::contract::recovery_code::RecoveryCodeRecordReadBack;
use fandhe_auth_db_tests::contract::recovery_flow::CompleteInjection;
use fandhe_auth_db_tests::contract::recovery_flow::HeldStartOutcome;
use fandhe_auth_db_tests::contract::recovery_flow::RecoveryFlowInterruptedComplete;
use fandhe_auth_db_tests::contract::recovery_flow::RecoveryFlowInterruptedStart;
use fandhe_auth_db_tests::contract::recovery_flow::RecoveryFlowReadBack;
use fandhe_auth_db_tests::contract::recovery_flow::RecoveryFlowSeed;
use fandhe_auth_db_tests::contract::recovery_flow::RecoveryFlowUnscopedSessionSeed;
use fandhe_auth_db_tests::contract::recovery_flow::RecoveryObservation;
use fandhe_auth_db_tests::contract::recovery_flow::RecoverySeedPlan;
use fandhe_auth_db_tests::contract::recovery_flow::StartInjection;
use fandhe_auth_db_tests::contract::recovery_flow::{
    RecoveryFlowInterleavedStart, RecoveryFlowReissueControl, ReissueInjectionPoint,
};
use fandhe_auth_db_tests::contract::revocation::credential_delete::CredentialDeleteReadBack;
use fandhe_auth_db_tests::contract::revocation::credential_delete::CredentialDeleteSessionTimes;
use fandhe_auth_db_tests::contract::revocation::credential_delete::CredentialDeleteSessionTimesReadBack;
use fandhe_auth_db_tests::contract::revocation::principal_injection::PrincipalInterruptedRevoke;
use fandhe_auth_db_tests::contract::revocation::principal_injection::PrincipalRevokeInjection;
use fandhe_auth_db_tests::contract::revocation::principal_notice::PrincipalNoticeCounts;
use fandhe_auth_db_tests::contract::revocation::principal_notice::PrincipalNoticeReadBack;
use fandhe_auth_db_tests::contract::revocation::principal_notice::PrincipalNoticeSeed;
use fandhe_auth_db_tests::contract::revocation::principal_scope::PrincipalScopeFixture;
use fandhe_auth_db_tests::contract::revocation::principal_scope::PrincipalScopeReadBack;
use fandhe_auth_db_tests::contract::revocation::principal_scope::PrincipalScopeSeed;
use fandhe_auth_db_tests::contract::revocation::principal_scope::PrincipalScopeState;
use fandhe_auth_db_tests::contract::session::OwnRevocationInterleavedChange;
use fandhe_auth_db_tests::contract::token::exchange_lineage::notice::ExchangeNoticeReadBack;
use fandhe_auth_db_tests::contract::tombstone_ledger::distinct::DistinctLedgers;
use fandhe_auth_db_tests::contract::type_roundtrip::TypeRoundTrip;
use fandhe_auth_db_tests::suite::{self, Report};
use fandhe_auth_secret::SecretString;
use std::collections::BTreeSet;
use std::future::Future;

impl AuditTamperProbe for Unit {
    fn try_update_audit_entries(
        &self,
        _: AuditKind,
    ) -> impl Future<Output = AuditTamperOutcome> + Send {
        std::future::ready(AuditTamperOutcome::Failed)
    }
    fn try_delete_audit_entries(
        &self,
        _: AuditKind,
    ) -> impl Future<Output = AuditTamperOutcome> + Send {
        std::future::ready(AuditTamperOutcome::Failed)
    }
}

impl AuditCopyReconciler for Unit {
    fn reconcile_audit_copy(
        &self,
    ) -> impl Future<Output = Result<AuditCopyReport, AuditCopyReconcileError>> + Send {
        std::future::ready(Err(AuditCopyReconcileError::StoreUnavailable))
    }
}

impl IssuanceRecordTransfer for Unit {
    fn transfer_pending_issuance_records(
        &self,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl IssuanceTransferProbe for Unit {
    fn prepare_issuance(
        &self,
        _: TransferRoute,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn issue(&self, _: u64) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn issue_stopping_before_transfer(
        &self,
        _: u64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn issue_with_record_failure(
        &self,
        _: u64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn set_sink_available(&self, _: bool) {}
    fn committed_records(&self) -> impl Future<Output = Result<Vec<String>, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn sink_records(&self) -> impl Future<Output = Result<Vec<String>, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl AuditCopyTamperProbe for Unit {
    fn transfer_audit_copy(&self) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn rewrite_audit_entry_as_admin(
        &self,
        _: AuditKind,
        _: i64,
        _: &NewAuditEntry,
        _: AuditCopyRewriteScope,
    ) -> impl Future<Output = Result<AuditCopyKey, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl AuthCodeRecordReadBack for Unit {
    fn count_records(
        &self,
        _: &AuthCodeValue,
    ) -> impl Future<Output = Result<RecordCounts, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl AuthCodeInterruptedExchange for Unit {
    fn exchange_auth_code_interrupted(
        &self,
        _: &AuthCodeValue,
        _: &AuthCodeBinding,
        _: i64,
        _: Recorded<&IssuedTokenSet>,
        _: ExchangeInjection,
    ) -> impl Future<Output = Result<AuthCodeGrant, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl ExchangeNoticeReadBack for Unit {
    fn session_notice_clients(
        &self,
        _: &fandhe_auth_core::db_contract::SessionId,
    ) -> impl Future<
        Output = Result<Vec<fandhe_auth_core::db_contract::AuthCodeClientId>, StoreError>,
    > + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl IdentityLinkStore for Unit {
    fn link_external_identity(
        &self,
        _: Recorded<ExternalIdentityLink>,
    ) -> impl Future<Output = Result<IdentityLinkOutcome, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn find_linked_principal(
        &self,
        _: &ExternalIdentityKey,
    ) -> impl Future<Output = Result<Option<PrincipalId>, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn list_external_identities(
        &self,
        _: &PrincipalId,
    ) -> impl Future<Output = Result<Vec<ExternalIdentityKey>, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl IdentityLinkInterrupted for Unit {
    fn link_interrupted(
        &self,
        _: Recorded<ExternalIdentityLink>,
        _: IdentityLinkInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn unlink_interrupted(
        &self,
        _: Recorded<ExternalIdentityUnlink>,
        _: IdentityLinkInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl IdentityLinkReadBack for Unit {
    fn link_record_counts(
        &self,
    ) -> impl Future<Output = Result<IdentityLinkRecordCounts, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl IdentityLinkPasskeyRevocationSeed for Unit {
    fn revoke_seeded_passkeys(
        &self,
        _: &PrincipalId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl IdentityLinkConditionSeed for Unit {
    fn seed_passkey(&self, _: &PrincipalId) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn mark_connection_active(
        &self,
        _: &ConnectionId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn mark_connection_inactive(
        &self,
        _: &ConnectionId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn mark_principal_inactive(
        &self,
        _: &PrincipalId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl IssuanceStopSeed for Unit {
    fn seed_stop_principal(
        &self,
        _: &PrincipalId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl ExternalStore for Unit {
    fn put_connection_registration(
        &self,
        _: &ExternalRegistration,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn list_connection_registrations(
        &self,
    ) -> impl Future<Output = Result<Vec<ExternalRegistration>, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl RecoveryFlowStore for Unit {
    fn start_recovery(
        &self,
        _: Recorded<RecoveryStart>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn complete_recovery(
        &self,
        _: Recorded<RecoveryCompletion>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl fandhe_auth_db_tests::contract::ledger_backed::UnusableSessionSeed for Unit {
    fn seed_unusable_session(
        &self,
        _: &PrincipalId,
        _: fandhe_auth_db_tests::contract::ledger_backed::UnusableSession,
        _: i64,
    ) -> impl Future<Output = Result<SessionId, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl RecoveryFlowSeed for Unit {
    fn seed_recovery_flow(
        &self,
        _: RecoverySeedPlan,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl RecoveryFlowUnscopedSessionSeed for Unit {
    fn seed_unscoped_session(
        &self,
        _: &PrincipalId,
        _: &SessionId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl RecoveryFlowInterruptedComplete for Unit {
    fn complete_recovery_interrupted(
        &self,
        _: Recorded<RecoveryCompletion>,
        _: CompleteInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl RecoveryFlowInterruptedStart for Unit {
    fn start_recovery_interrupted(
        &self,
        _: Recorded<RecoveryStart>,
        _: StartInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl RecoveryFlowInterleavedStart for Unit {
    fn holds_before_consume(&self) -> bool {
        false
    }

    fn start_recovery_with_interleaved_change<'a>(
        &'a self,
        _: Recorded<RecoveryStart>,
        _: InterleavedOperation<'a>,
    ) -> impl Future<Output = Result<InterleavedOutcome<()>, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn start_recovery_held_before_consume<'a>(
        &'a self,
        _: Recorded<RecoveryStart>,
        _: InterleavedOperation<'a>,
    ) -> impl Future<Output = Result<HeldStartOutcome, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl RecoveryFlowReissueControl for Unit {
    fn holds_before_commit(&self) -> bool {
        false
    }

    fn reissue_recovery_codes_interrupted(
        &self,
        _: Recorded<fandhe_auth_core::db_contract::RecoveryCodeReissue>,
        _: ReissueInjectionPoint,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn revoke_unused_recovery_codes_interrupted(
        &self,
        _: Recorded<fandhe_auth_core::db_contract::RecoveryCodeRevocation>,
        _: ReissueInjectionPoint,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn start_recovery_held_before_commit<'a>(
        &'a self,
        _: Recorded<RecoveryStart>,
        _: InterleavedOperation<'a>,
    ) -> impl Future<Output = Result<HeldStartOutcome, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl RecoveryFlowReadBack for Unit {
    fn observe_recovery(
        &self,
        _: &PrincipalId,
    ) -> impl Future<Output = Result<RecoveryObservation, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl PrincipalScopeSeed for Unit {
    fn seed_principal_scope(
        &self,
        _: &PrincipalScopeFixture,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn revoke_session_mark_only(
        &self,
        _: &PrincipalScopeFixture,
        _: usize,
        _: usize,
        _: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl PrincipalScopeReadBack for Unit {
    fn read_principal_scope(
        &self,
        _: &PrincipalScopeFixture,
    ) -> impl Future<Output = Result<PrincipalScopeState, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl PrincipalNoticeSeed for Unit {
    fn seed_session_clients(
        &self,
        _: &PrincipalScopeFixture,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl PrincipalNoticeReadBack for Unit {
    fn count_principal_notices(
        &self,
        _: &PrincipalScopeFixture,
        _: i64,
    ) -> impl Future<Output = Result<PrincipalNoticeCounts, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl CredentialDeleteReadBack for Unit {
    fn read_credential_marks(
        &self,
        _: &PrincipalScopeFixture,
    ) -> impl Future<Output = Result<[bool; 2], StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl CredentialDeleteSessionTimesReadBack for Unit {
    fn read_session_times(
        &self,
        _: &SessionId,
    ) -> impl Future<Output = Result<CredentialDeleteSessionTimes, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl PrincipalInterruptedRevoke for Unit {
    fn revoke_principal_interrupted(
        &self,
        _: Recorded<PrincipalRevocation>,
        _: PrincipalRevokeInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn revoke_principal_sessions_interrupted(
        &self,
        _: Recorded<PrincipalSessionsRevocation>,
        _: PrincipalRevokeInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn revoke_credential_interrupted(
        &self,
        _: Recorded<CredentialRevocation>,
        _: PrincipalRevokeInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl TypeRoundTrip for Unit {
    fn round_trip_uuid(
        &self,
        _: &[[u8; 16]],
    ) -> impl Future<Output = Result<Vec<[u8; 16]>, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn round_trip_bytea(
        &self,
        _: &[Vec<u8>],
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn round_trip_millis(
        &self,
        _: &[i64],
    ) -> impl Future<Output = Result<Vec<i64>, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn round_trip_text(
        &self,
        _: &[String],
    ) -> impl Future<Output = Result<Vec<String>, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

/// 常に失敗する Plugin。
struct FailingPlugin(ExternalAuthMethod);

pub(crate) fn saml_plugin() -> impl PluginUnderTest {
    FailingPlugin(ExternalAuthMethod::Saml)
}

impl CodeChallengeSource for FailingPlugin {
    fn code_challenge(&self, code_verifier: &SecretString) -> SecretString {
        SecretString::new(s256(code_verifier.expose()))
    }
}

impl PluginUnderTest for FailingPlugin {
    fn descriptor(&self) -> PluginDescriptor {
        PluginDescriptor::new(
            PluginId::new("unit").expect("id"),
            self.0,
            PluginContractVersion::CURRENT,
            BTreeSet::new(),
        )
    }
    fn destinations(&self, _: &PluginFlow) -> Vec<String> {
        Vec::new()
    }
    fn token_destination(&self, _: &PluginFlow) -> String {
        String::new()
    }
    fn issued_to_destination(&self, _: &PluginFlow) -> Option<String> {
        None
    }
    fn reauthentication_parameter(&self) -> Option<ReauthenticationParameter> {
        None
    }
    fn identifier(&self, n: u32) -> IdpIdentifier {
        IdpIdentifier::Number(u64::from(n))
    }
    fn max_response_bytes(&self) -> usize {
        1
    }
    fn begin(&self, _: &PluginFlow) -> Result<SecretString, PluginError> {
        Err(PluginError::InvalidResponse)
    }
    async fn complete<H: OutboundHttp>(
        &self,
        _: &PluginFlow,
        _: &ConnectionOutbound<'_, H>,
    ) -> Result<PluginOutcome, PluginError> {
        Err(PluginError::InvalidResponse)
    }
    fn encode(&self, _: &OutboundRequest, _: &IdpAnswer) -> OutboundResponse {
        OutboundResponse::new(500, Vec::new(), SecretString::new(""))
    }
}

impl PrincipalProfileReadBack for Unit {
    fn principal_profile(
        &self,
        _: &PrincipalId,
    ) -> impl Future<Output = Result<PrincipalProfileRows, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl PrincipalWriteInterrupted for Unit {
    fn register_principal_contact_interrupted(
        &self,
        _: Recorded<fandhe_auth_core::db_contract::ContactRegistration>,
        _: PrincipalWriteInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn assign_principal_role_interrupted(
        &self,
        _: Recorded<fandhe_auth_core::db_contract::RoleAssignment>,
        _: PrincipalWriteInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

/// 全部の入口の報告を `Unit` に対して取る。
fn all_reports() -> Vec<Report> {
    vec![
        block_on(suite::audit_report("unit", || Unit)),
        block_on(suite::auth_code_report("unit", || Unit)),
        block_on(suite::auth_event_sink_report("unit", || Unit)),
        block_on(suite::clock_report("unit", || Unit)),
        block_on(suite::credential_report("unit", || Unit)),
        block_on(suite::device_request_report("unit", || Unit)),
        block_on(suite::distinct_ledgers_report("unit", || DistinctLedgers {
            first: Unit,
            second: Unit,
            reopened: Unit,
        })),
        block_on(suite::enrollment_report("unit", || Unit)),
        block_on(suite::external_report("unit", || Unit)),
        block_on(suite::host_authorizer_report("unit", || Unit)),
        block_on(suite::identity_link_report("unit", || Unit)),
        block_on(suite::invitation_report("unit", || Unit)),
        block_on(suite::issuance_report("unit", || Unit)),
        block_on(suite::issuance_transfer_report("unit", || Unit)),
        block_on(suite::ledger_application_report("unit", || Unit)),
        block_on(suite::ledger_backed_report("unit", || Unit)),
        block_on(suite::ledger_effects_report("unit", || Unit)),
        block_on(suite::ledger_identity_report("unit", || Unit)),
        block_on(suite::ledger_invitations_report("unit", || Unit)),
        block_on(suite::ledger_raw_records_report("unit", || Unit)),
        block_on(suite::ledger_settlement_report("unit", || Unit)),
        block_on(suite::outbound_http_report("unit", || Unit)),
        block_on(suite::pairwise_id_report("unit", || Unit)),
        block_on(suite::pending_authz_report("unit", || Unit)),
        block_on(suite::principal_report("unit", || Unit)),
        block_on(suite::principal_state_report("unit", || Unit)),
        block_on(suite::recovery_code_report("unit", || Unit)),
        block_on(suite::recovery_flow_report("unit", || Unit)),
        block_on(suite::revocation_report("unit", || Unit)),
        block_on(suite::rng_report("unit", || Unit)),
        block_on(suite::secret_provider_report("unit", || Unit)),
        block_on(suite::session_report("unit", || Unit)),
        block_on(suite::signing_key_report("unit", || Unit)),
        block_on(suite::token_report("unit", || Unit)),
        block_on(suite::tombstone_ledger_report("unit", || Unit)),
        block_on(suite::type_roundtrip_report("unit", || Unit)),
        block_on(suite::webauthn_state_report("unit", || Unit)),
    ]
}

#[test]
fn every_entry_runs_every_listed_table_and_unknown_is_a_failure() {
    let reports = all_reports();
    let plugins: Vec<_> = [ExternalAuthMethod::Oidc, ExternalAuthMethod::OAuth]
        .into_iter()
        .map(|method| block_on(suite::plugin_report("unit", || FailingPlugin(method))))
        .collect();
    let run: BTreeSet<(&str, &str)> = reports
        .iter()
        .flat_map(|r| r.tables().iter().map(|(t, _)| (r.contract(), *t)))
        .chain(
            plugins
                .iter()
                .flat_map(|r| r.tables().iter().map(|(t, _)| (r.contract(), *t))),
        )
        .collect();
    for report in &plugins {
        assert!(report.executed() > 0);
        assert_eq!(report.failed(), report.executed());
    }
    assert_eq!(run, suite::TABLES.iter().copied().collect());
    for report in &reports {
        for (table, outcomes) in report.tables() {
            assert!(outcomes.executed() > 0, "{table}");
        }
        assert!(report.failed() > 0, "{}", report.contract());
    }
}

#[test]
#[should_panic(expected = "contract external failed for unit")]
fn an_entry_fails_the_test_for_a_failing_implementation() {
    block_on(suite::external("unit", || Unit));
}

impl RecoveryCodeRecordReadBack for Unit {
    fn recovery_code_record_counts(
        &self,
        _: &PrincipalId,
    ) -> impl std::future::Future<Output = Result<RecoveryCodeRecordCounts, StoreError>> + Send
    {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl RecoveryCodeInterleavedReissue for Unit {
    fn reissue_recovery_codes_with_interleaved_change<'a>(
        &'a self,
        _: Recorded<fandhe_auth_core::db_contract::RecoveryCodeReissue>,
        _: InterleavedOperation<'a>,
    ) -> impl Future<Output = Result<InterleavedOutcome<()>, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl CredentialInterleavedRevocation for Unit {
    async fn revoke_credential_with_interleaved_change<'a>(
        &'a self,
        _: Recorded<CredentialRevocation>,
        _: InterleavedOperation<'a>,
    ) -> Result<InterleavedOutcome<()>, StoreError> {
        Err(StoreError::Unknown)
    }
}

impl CredentialInterleavedAddition for Unit {
    fn register_additional_credential_with_interleaved_change<'a>(
        &'a self,
        _: &'a fandhe_auth_core::db_contract::CredentialAddition,
        _: InterleavedOperation<'a>,
    ) -> impl Future<Output = Result<InterleavedOutcome<()>, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl OwnRevocationInterleavedChange for Unit {
    fn revoke_own_session_with_interleaved_change<'a>(
        &'a self,
        _: Recorded<fandhe_auth_core::db_contract::OwnSessionRevocation>,
        _: InterleavedOperation<'a>,
    ) -> impl Future<
        Output = Result<
            InterleavedOutcome<fandhe_auth_core::db_contract::OwnSessionRevoked>,
            StoreError,
        >,
    > + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl fandhe_auth_core::db_contract::TombstoneLedger for Unit {
    fn append_ledger_entry(
        &self,
        _: &fandhe_auth_core::db_contract::NewLedgerEntry,
    ) -> impl Future<Output = Result<fandhe_auth_core::db_contract::LedgerReceipt, StoreError>> + Send
    {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn ledger_head(
        &self,
    ) -> impl Future<Output = Result<fandhe_auth_core::db_contract::LedgerHead, StoreError>> + Send
    {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn read_ledger_records_after(
        &self,
        _: Option<fandhe_auth_core::db_contract::LedgerSeq>,
        _: std::num::NonZeroU32,
    ) -> impl Future<Output = Result<fandhe_auth_core::db_contract::LedgerPage, StoreError>> + Send
    {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl fandhe_auth_db_tests::contract::ledger_raw_records::LedgerRawAppend for Unit {
    fn append_raw_ledger_record(
        &self,
        _: &fandhe_auth_core::db_contract::LedgerChange,
        _: Option<&fandhe_auth_core::db_contract::LedgerActor>,
        _: i64,
        _: Option<fandhe_auth_core::db_contract::LedgerWriterId>,
    ) -> impl Future<Output = Result<fandhe_auth_core::db_contract::LedgerSeq, StoreError>> + Send
    {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl fandhe_auth_db_tests::contract::ledger_effects::LedgerEffectSeed for Unit {
    fn seed_active_principal(
        &self,
        _: &fandhe_auth_core::db_contract::PrincipalId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn seed_active_credential(
        &self,
        _: &fandhe_auth_core::db_contract::PrincipalId,
        _: &fandhe_auth_core::db_contract::CredentialId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn seed_unretired_signing_key(
        &self,
        _: &fandhe_auth_core::db_contract::SigningKeyId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl fandhe_auth_db_tests::contract::ledger_effects::LedgerEffectReadBack for Unit {
    fn read_ledger_principal_effects(
        &self,
        _: &fandhe_auth_core::db_contract::PrincipalId,
    ) -> impl Future<
        Output = Result<
            fandhe_auth_db_tests::contract::ledger_effects::LedgerPrincipalEffects,
            StoreError,
        >,
    > + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn read_ledger_credential_revoked_at(
        &self,
        _: &fandhe_auth_core::db_contract::CredentialId,
    ) -> impl Future<Output = Result<Option<i64>, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn read_ledger_signing_key_retired_at(
        &self,
        _: &fandhe_auth_core::db_contract::SigningKeyId,
    ) -> impl Future<Output = Result<Option<i64>, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl fandhe_auth_db_tests::contract::ledger_invitations::LedgerInvitationSeed for Unit {
    fn seed_ledger_invitation(
        &self,
        _: &fandhe_auth_core::db_contract::PrincipalId,
        _: &fandhe_auth_core::db_contract::PresentedInvitation,
        _: &fandhe_auth_core::db_contract::Contact,
        _: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl fandhe_auth_core::db_contract::LedgerApplicationStore for Unit {
    fn register_ledger_id(
        &self,
        _: fandhe_auth_core::db_contract::LedgerId,
    ) -> impl Future<
        Output = Result<fandhe_auth_core::db_contract::LedgerIdRegistration, StoreError>,
    > + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn registered_ledger_id(
        &self,
    ) -> impl Future<Output = Result<Option<fandhe_auth_core::db_contract::LedgerId>, StoreError>> + Send
    {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn settle_ledger_gaps(
        &self,
        _: &fandhe_auth_core::db_contract::LedgerGapSettlement,
    ) -> impl Future<Output = Result<(), fandhe_auth_core::db_contract::LedgerApplyError>> + Send
    {
        std::future::ready(Err(fandhe_auth_core::db_contract::LedgerApplyError::Store(
            StoreError::Unknown,
        )))
    }
    fn confirmed_ledger_seq(
        &self,
    ) -> impl Future<Output = Result<Option<fandhe_auth_core::db_contract::LedgerSeq>, StoreError>> + Send
    {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn advance_confirmed_ledger_seq(
        &self,
        _: fandhe_auth_core::db_contract::LedgerTip,
    ) -> impl Future<Output = Result<fandhe_auth_core::db_contract::LedgerSeqMatch, StoreError>> + Send
    {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn apply_ledger_mark(
        &self,
        _: &fandhe_auth_core::db_contract::LedgerRecord,
    ) -> impl Future<Output = Result<(), fandhe_auth_core::db_contract::LedgerApplyError>> + Send
    {
        std::future::ready(Err(fandhe_auth_core::db_contract::LedgerApplyError::Store(
            StoreError::Unknown,
        )))
    }
    fn applied_ledger_seq(
        &self,
    ) -> impl Future<Output = Result<Option<fandhe_auth_core::db_contract::LedgerSeq>, StoreError>> + Send
    {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn reapply_ledger_records(
        &self,
        _: &fandhe_auth_core::db_contract::LedgerReapplyBatch,
    ) -> impl Future<
        Output = Result<
            fandhe_auth_core::db_contract::LedgerReapplyReport,
            fandhe_auth_core::db_contract::LedgerApplyError,
        >,
    > + Send {
        std::future::ready(Err(fandhe_auth_core::db_contract::LedgerApplyError::Store(
            StoreError::Unknown,
        )))
    }
}

impl fandhe_auth_db_tests::contract::session::SessionRecordFailure for Unit {
    fn insert_session_failing_record(
        &self,
        _: Recorded<fandhe_auth_core::db_contract::SessionRecord>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn assign_session_scope_failing_record(
        &self,
        _: Recorded<fandhe_auth_core::db_contract::SessionScopeAssignment>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

// 依存ポートの不合格の対照（入口ごとに 1 件以上の不合格）。待つ上限は即時に解決する。
static UNIT_CLOCK: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(i64::MAX);

impl fandhe_auth_core::ports::Clock for Unit {
    fn now(&self) -> i64 {
        UNIT_CLOCK.fetch_sub(1, std::sync::atomic::Ordering::SeqCst)
    }
}

impl fandhe_auth_core::ports::Rng for Unit {
    fn fill(&self, _: &mut [u8]) -> Result<(), fandhe_auth_core::ports::RngError> {
        Err(fandhe_auth_core::ports::RngError::Unavailable)
    }
}

impl fandhe_auth_db_tests::contract::rng::RngProbe for Unit {
    fn inject(&self, _: fandhe_auth_core::ports::RngError) -> Result<(), ProbeFailed> {
        Ok(())
    }

    fn another(&self) -> Self {
        Unit
    }
}

impl fandhe_auth_core::secret_provider::SecretProvider for Unit {
    fn connection_secrets(
        &self,
        _: &ConnectionId,
    ) -> impl Future<
        Output = Result<
            fandhe_auth_core::secret_provider::ConnectionSecrets,
            fandhe_auth_core::secret_provider::SecretError,
        >,
    > + Send {
        std::future::ready(Err(
            fandhe_auth_core::secret_provider::SecretError::Unavailable,
        ))
    }
}

impl fandhe_auth_db_tests::contract::secret_provider::SecretProviderProbe for Unit {
    fn prepare(
        &self,
        _: Vec<(ConnectionId, SecretString)>,
    ) -> impl Future<Output = Result<(), ProbeFailed>> + Send {
        std::future::ready(Ok(()))
    }
    fn inject(
        &self,
        _: &ConnectionId,
        _: fandhe_auth_db_tests::contract::secret_provider::SecretFault,
    ) -> impl Future<Output = Result<(), ProbeFailed>> + Send {
        std::future::ready(Ok(()))
    }
    fn rotate(
        &self,
        _: &ConnectionId,
        _: SecretString,
    ) -> impl Future<Output = Result<(), ProbeFailed>> + Send {
        std::future::ready(Ok(()))
    }
    fn wait_limit(&self) -> impl Future<Output = ()> + Send {
        std::future::ready(())
    }
}

impl fandhe_auth_core::host_authorizer::HostAuthorizer for Unit {
    async fn authorize(
        &self,
        _: &fandhe_auth_core::host_authorizer::ActorId,
        _: fandhe_auth_core::host_authorizer::AdminAction,
        _: &fandhe_auth_core::host_authorizer::ResourceId,
    ) -> Result<
        fandhe_auth_core::host_authorizer::Decision,
        fandhe_auth_core::host_authorizer::AuthorizeError,
    > {
        Err(fandhe_auth_core::host_authorizer::AuthorizeError::Failed)
    }
}

impl fandhe_auth_db_tests::contract::host_authorizer::HostAuthorizerProbe for Unit {
    fn scope(&self) -> fandhe_auth_db_tests::contract::host_authorizer::DecisionScope {
        fandhe_auth_db_tests::contract::host_authorizer::DecisionScope {
            action: true,
            resource: true,
        }
    }

    fn inject(
        &self,
        _: &fandhe_auth_core::host_authorizer::ActorId,
        _: fandhe_auth_core::host_authorizer::AdminAction,
        _: &fandhe_auth_core::host_authorizer::ResourceId,
        _: fandhe_auth_db_tests::contract::host_authorizer::AuthorizerOutcome,
    ) -> impl Future<Output = Result<(), ProbeFailed>> + Send {
        std::future::ready(Ok(()))
    }
    fn wait_limit(&self) -> impl Future<Output = ()> + Send {
        std::future::ready(())
    }
}

impl fandhe_auth_core::auth_event_sink::AuthEventSink for Unit {
    async fn record(
        &self,
        _: fandhe_auth_core::auth_event_sink::AuthEvent,
    ) -> Result<(), fandhe_auth_core::auth_event_sink::SinkError> {
        Err(fandhe_auth_core::auth_event_sink::SinkError::Unknown)
    }
}

impl fandhe_auth_db_tests::contract::auth_event_sink::AuthEventSinkProbe for Unit {
    fn inject(
        &self,
        _: fandhe_auth_db_tests::contract::auth_event_sink::SinkOutcome,
    ) -> impl Future<Output = Result<(), ProbeFailed>> + Send {
        std::future::ready(Ok(()))
    }
    fn recorded(
        &self,
    ) -> impl Future<
        Output = Result<
            Vec<fandhe_auth_db_tests::contract::auth_event_sink::RecordedRejection>,
            ProbeFailed,
        >,
    > + Send {
        std::future::ready(Ok(Vec::new()))
    }
    fn wait_limit(&self) -> impl Future<Output = ()> + Send {
        std::future::ready(())
    }
}

impl OutboundHttp for Unit {
    async fn send(
        &self,
        _: OutboundRequest,
    ) -> Result<OutboundResponse, fandhe_auth_core::outbound_http::OutboundError> {
        Err(fandhe_auth_core::outbound_http::OutboundError::Unavailable)
    }
}

impl fandhe_auth_db_tests::contract::outbound_http::OutboundHttpProbe for Unit {
    fn script_resolutions(
        &self,
        _: &str,
        _: Vec<Vec<std::net::IpAddr>>,
    ) -> impl Future<Output = Result<(), ProbeFailed>> + Send {
        std::future::ready(Ok(()))
    }
    fn inject(
        &self,
        _: &str,
        _: fandhe_auth_db_tests::contract::outbound_http::OutboundOutcome,
    ) -> impl Future<Output = Result<(), ProbeFailed>> + Send {
        std::future::ready(Ok(()))
    }
    fn contacts(
        &self,
    ) -> impl Future<Output = Result<Vec<(String, std::net::IpAddr)>, ProbeFailed>> + Send {
        std::future::ready(Ok(Vec::new()))
    }
    fn wait_limit(&self) -> impl Future<Output = ()> + Send {
        std::future::ready(())
    }
}

impl fandhe_auth_db_tests::contract::ledger_settlement::LedgerSettlementReadBack for Unit {
    fn read_ledger_settlements(
        &self,
    ) -> impl std::future::Future<
        Output = Result<
            Vec<fandhe_auth_db_tests::contract::ledger_settlement::LedgerSettlementEntry>,
            StoreError,
        >,
    > + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl fandhe_auth_db_tests::contract::ledger_settlement::LedgerSettlementRecordFailure for Unit {
    fn settle_ledger_gaps_failing_record(
        &self,
        _: &fandhe_auth_core::db_contract::LedgerGapSettlement,
    ) -> impl std::future::Future<
        Output = Result<(), fandhe_auth_core::db_contract::LedgerApplyError>,
    > + Send {
        std::future::ready(Err(
            fandhe_auth_core::db_contract::LedgerApplyError::UnregisteredLedger,
        ))
    }
}

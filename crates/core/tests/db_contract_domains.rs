//! TASK-584 2/8: 14 の領域の trait（と TASK-800 2/6 の `ExternalStore`、TASK-609 3/8 の `PendingAuthzStore`、TASK-751 4/8 の `IdentityLinkStore`、TASK-758 1/6 の `EnrollmentStore`、TASK-707 1/8 の `PairwiseIdStore`、TASK-616 1/8 の `TombstoneLedger`・`LedgerApplicationStore`〔AUDB-68〕、TASK-266 の `PrincipalStateStore`、TASK-558 の `GenerationStore`・`AppliedGenerationStore`〔ORST-1〕）が crate の外から使える（AUDB-1）。

use fandhe_auth_core::db_contract::*;
use fandhe_auth_core::signing_alg::SigningAlg;

struct Unit;
impl PrincipalStore for Unit {
    fn register_principal_contact(
        &self,
        _: Recorded<ContactRegistration>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn assign_principal_role(
        &self,
        _: Recorded<RoleAssignment>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl CredentialStore for Unit {
    fn list_credentials(
        &self,
        _principal: &fandhe_auth_core::db_contract::PrincipalId,
    ) -> impl std::future::Future<
        Output = Result<
            Vec<fandhe_auth_core::db_contract::StoredCredential>,
            fandhe_auth_core::db_contract::StoreError,
        >,
    > + Send {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn update_sign_count(
        &self,
        _principal: &fandhe_auth_core::db_contract::PrincipalId,
        _credential_id: &fandhe_auth_core::db_contract::CredentialId,
        _sign_count: u32,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn find_principal_by_handle(
        &self,
        _handle: &fandhe_auth_core::db_contract::PrincipalHandle,
    ) -> impl std::future::Future<
        Output = Result<
            Option<fandhe_auth_core::db_contract::PrincipalId>,
            fandhe_auth_core::db_contract::StoreError,
        >,
    > + Send {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn rename_credential(
        &self,
        _principal: &fandhe_auth_core::db_contract::PrincipalId,
        _credential_id: &fandhe_auth_core::db_contract::CredentialId,
        _name: &fandhe_auth_core::db_contract::CredentialName,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    async fn register_additional_credential(
        &self,
        _: &fandhe_auth_core::db_contract::CredentialAddition,
    ) -> Result<(), fandhe_auth_core::db_contract::StoreError> {
        Err(fandhe_auth_core::db_contract::StoreError::Unknown)
    }

    fn register_credential(
        &self,
        _credential: &NewCredential,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl PrincipalStateStore for Unit {
    fn principal_state(
        &self,
        _: &PrincipalId,
    ) -> impl std::future::Future<Output = Result<Option<PrincipalStateSnapshot>, StoreError>> + Send
    {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn suspend_principal(
        &self,
        _: Recorded<PrincipalSuspension>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn resume_principal(
        &self,
        _: Recorded<PrincipalResumption>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn delete_principal(
        &self,
        _: Recorded<PrincipalDeletion>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl WebauthnStateStore for Unit {
    fn issue_webauthn_state(
        &self,
        _state: &WebauthnState,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn consume_webauthn_state(
        &self,
        _id: &WebauthnStateId,
        _now_ms: i64,
    ) -> impl std::future::Future<Output = Result<Option<WebauthnState>, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl AuthCodeStore for Unit {
    fn issue_auth_code(
        &self,
        _code: &NewAuthCode,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn exchange_auth_code(
        &self,
        _code: &AuthCodeValue,
        _presented: &AuthCodeBinding,
        _now_ms: i64,
        _issued: Recorded<&IssuedTokenSet>,
    ) -> impl std::future::Future<Output = Result<AuthCodeGrant, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl TokenStore for Unit {
    fn rotate_refresh(
        &self,
        _: Recorded<RefreshRotation>,
    ) -> impl std::future::Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn revoke_refresh_lineage(
        &self,
        _: Recorded<RefreshLineageRevocation>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl SessionStore for Unit {
    fn insert_session(
        &self,
        _record: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::SessionRecord,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn authenticate_session(
        &self,
        _presented: &fandhe_auth_core::db_contract::PresentedSession,
        _now_ms: i64,
    ) -> impl std::future::Future<
        Output = Result<
            Option<fandhe_auth_core::db_contract::AuthenticatedSession>,
            fandhe_auth_core::db_contract::StoreError,
        >,
    > + Send {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn list_principal_sessions(
        &self,
        _: &fandhe_auth_core::db_contract::PrincipalId,
        _: Option<&fandhe_auth_core::db_contract::SessionId>,
        _: i64,
    ) -> impl std::future::Future<
        Output = Result<
            Vec<fandhe_auth_core::db_contract::PrincipalSessionSummary>,
            fandhe_auth_core::db_contract::StoreError,
        >,
    > + Send {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn touch_session(
        &self,
        _id: &SessionId,
        _now_ms: i64,
        _interval: SessionTouchInterval,
    ) -> impl std::future::Future<Output = Result<SessionTouchOutcome, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn revoke_session(
        &self,
        _revocation: Recorded<SessionRevocation>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn revoke_sessions_by_connection(
        &self,
        _revocation: Recorded<SessionOriginRevocation>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn record_session_reauthentication(
        &self,
        _reauthentication: Recorded<fandhe_auth_core::db_contract::SessionReauthentication>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn session_authentication(
        &self,
        _id: &SessionId,
        _now_ms: i64,
    ) -> impl std::future::Future<
        Output = Result<Option<fandhe_auth_core::db_contract::SessionAuthentication>, StoreError>,
    > + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn assign_session_scope(
        &self,
        _assignment: Recorded<fandhe_auth_core::db_contract::SessionScopeAssignment>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl DeviceRequestStore for Unit {
    fn start_device_request(
        &self,
        _request: &NewDeviceRequest,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn insert_unique_user_code(
        &self,
        _: &NewDeviceRequest,
        _: &fandhe_auth_core::db_contract::UserCodeHmac,
        _: i64,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        // 試験専用: この表では流さない。成否不明は失敗として扱う
        std::future::ready(Err(StoreError::Unknown))
    }
    fn approve_device_request(
        &self,
        _id: &DeviceRequestId,
        _now_ms: i64,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn deny_device_request(
        &self,
        _id: &DeviceRequestId,
        _now_ms: i64,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn exchange_device_request(
        &self,
        _id: &DeviceRequestId,
        _now_ms: i64,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn device_request_state(
        &self,
        _id: &DeviceRequestId,
        _now_ms: i64,
    ) -> impl std::future::Future<Output = Result<Option<DeviceRequestState>, StoreError>> + Send
    {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl InvitationStore for Unit {
    fn find_invitation(
        &self,
        _: &fandhe_auth_core::db_contract::PresentedInvitation,
    ) -> impl std::future::Future<
        Output = Result<
            fandhe_auth_core::invitation::InviteRecord,
            fandhe_auth_core::db_contract::StoreError,
        >,
    > + Send {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn record_registration_attempt(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::RegistrationAttempt,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        // 成功と読まれる値は返さない。
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn match_registration_attempt(
        &self,
        _: &fandhe_auth_core::db_contract::RegistrationReplay,
    ) -> impl std::future::Future<
        Output = Result<
            Option<fandhe_auth_core::db_contract::PrincipalId>,
            fandhe_auth_core::db_contract::StoreError,
        >,
    > + Send {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn redeem_reinvitation(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::ReinvitationRedemption,
        >,
        _: i64,
    ) -> impl std::future::Future<
        Output = Result<fandhe_auth_core::db_contract::PrincipalId, StoreError>,
    > + Send {
        // 成功・本人 ID と読まれる値は返さない。
        std::future::ready(Err(StoreError::Unknown))
    }
    fn redeem_invitation(
        &self,
        _: Recorded<InvitationRedemption>,
        _: i64,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl RecoveryCodeStore for Unit {
    fn find_recovery_code_owner(
        &self,
        _id: &fandhe_auth_core::db_contract::RecoveryCodeId,
        _secret: &fandhe_auth_secret::SecretString,
    ) -> impl std::future::Future<
        Output = Result<Option<fandhe_auth_core::db_contract::PrincipalId>, StoreError>,
    > + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn revoke_unused_recovery_codes(
        &self,
        _revocation: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::RecoveryCodeRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn reissue_recovery_codes(
        &self,
        _reissue: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::RecoveryCodeReissue,
        >,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn consume_recovery_code(
        &self,
        _code: &PresentedRecoveryCode,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl SigningKeyStore for Unit {
    fn register_signing_key(
        &self,
        _key: &NewSigningKey,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn switch_active_signing_key(
        &self,
        _key: &NewSigningKey,
        _now_ms: i64,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn active_signing_keys(
        &self,
        _alg: SigningAlg,
    ) -> impl std::future::Future<Output = Result<Vec<SigningKeyId>, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl AuditStore for Unit {
    fn append_audit_entry(
        &self,
        _entry: &fandhe_auth_core::db_contract::NewAuditEntry,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl RevocationStore for Unit {
    fn revoke_principal_sessions_with_notice(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::PrincipalSessionsRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn lease_outbox_notice(
        &self,
        _sender: &OutboxSenderId,
        _now_ms: i64,
        _lease_ms: std::num::NonZeroU32,
    ) -> impl std::future::Future<Output = Result<Option<LeasedOutboxNotice>, StoreError>> + Send
    {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn complete_outbox_notice(
        &self,
        _entry_id: &OutboxEntryId,
        _now_ms: i64,
    ) -> impl std::future::Future<Output = Result<bool, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn revoke_session_with_notice(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::SessionRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn revoke_principal_with_notice(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::PrincipalRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn revoke_credential_with_notice(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::CredentialRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn revoke_agent_registration_with_notice(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::AgentRegistrationRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
}
impl RateLimitStore for Unit {}
impl IssuanceStore for Unit {
    fn issue_with_request_id(
        &self,
        _: &NewIssuance,
    ) -> impl std::future::Future<Output = Result<IssuanceOutcome, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn issuance_exists(
        &self,
        _: &fandhe_auth_core::db_contract::IssuanceRequestId,
    ) -> impl std::future::Future<Output = Result<bool, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn issued_clients_of_principal(
        &self,
        _: &fandhe_auth_core::db_contract::PrincipalId,
    ) -> impl std::future::Future<
        Output = Result<Vec<fandhe_auth_core::db_contract::IssuedClientId>, StoreError>,
    > + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl ExternalStore for Unit {
    fn put_connection_registration(
        &self,
        _: &ExternalRegistration,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn list_connection_registrations(
        &self,
    ) -> impl std::future::Future<Output = Result<Vec<ExternalRegistration>, StoreError>> + Send
    {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl RecoveryFlowStore for Unit {
    fn start_recovery(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<fandhe_auth_core::db_contract::RecoveryStart>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn complete_recovery(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::RecoveryCompletion,
        >,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl EnrollmentStore for Unit {
    fn credential_enrollment(
        &self,
        _: &PrincipalId,
    ) -> impl std::future::Future<Output = Result<Option<CredentialEnrollment>, StoreError>> + Send
    {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl IdentityLinkStore for Unit {
    fn link_external_identity(
        &self,
        _: Recorded<ExternalIdentityLink>,
    ) -> impl std::future::Future<Output = Result<IdentityLinkOutcome, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn find_linked_principal(
        &self,
        _: &ExternalIdentityKey,
    ) -> impl std::future::Future<Output = Result<Option<PrincipalId>, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn list_external_identities(
        &self,
        _: &PrincipalId,
    ) -> impl std::future::Future<Output = Result<Vec<ExternalIdentityKey>, StoreError>> + Send
    {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn list_linked_identity_summaries(
        &self,
        _: &PrincipalId,
    ) -> impl std::future::Future<Output = Result<Vec<LinkedIdentitySummary>, StoreError>> + Send
    {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn unlink_external_identity(
        &self,
        _: Recorded<ExternalIdentityUnlink>,
    ) -> impl std::future::Future<Output = Result<IdentityUnlinkOutcome, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl PendingAuthzStore for Unit {
    fn hold_pending_authz(
        &self,
        _: &NewPendingAuthz,
        _: PendingAuthzCapacity,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn find_pending_authz(
        &self,
        _: &PendingAuthzKey,
        _: i64,
    ) -> impl std::future::Future<Output = Result<Option<HeldPendingAuthz>, StoreError>> + Send
    {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn resume_pending_authz(
        &self,
        _: &PendingAuthzKey,
        _: i64,
    ) -> impl std::future::Future<Output = Result<Option<HeldPendingAuthz>, StoreError>> + Send
    {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn purge_expired_pending_authz(
        &self,
        _: i64,
    ) -> impl std::future::Future<Output = Result<u64, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl PairwiseIdStore for Unit {
    fn obtain_pairwise_sub(
        &self,
        _: &PairwiseSubKey,
        _: &PairwiseSub,
        _: i64,
    ) -> impl std::future::Future<Output = Result<ObtainedSub, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn find_pairwise_sub(
        &self,
        _: &PairwiseSubKey,
    ) -> impl std::future::Future<Output = Result<Option<PairwiseSub>, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn obtain_pairwise_sid(
        &self,
        _: &PairwiseSidKey,
        _: &PairwiseSid,
        _: i64,
    ) -> impl std::future::Future<Output = Result<ObtainedSid, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn find_pairwise_sid(
        &self,
        _: &PairwiseSidKey,
    ) -> impl std::future::Future<Output = Result<Option<PairwiseSid>, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl TombstoneLedger for Unit {
    fn append_ledger_entry(
        &self,
        _: &NewLedgerEntry,
    ) -> impl std::future::Future<Output = Result<LedgerReceipt, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn ledger_head(
        &self,
    ) -> impl std::future::Future<Output = Result<LedgerHead, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn read_ledger_records_after(
        &self,
        _: Option<LedgerSeq>,
        _: std::num::NonZeroU32,
    ) -> impl std::future::Future<Output = Result<LedgerPage, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl LedgerApplicationStore for Unit {
    fn register_ledger_id(
        &self,
        _: LedgerId,
    ) -> impl std::future::Future<Output = Result<LedgerIdRegistration, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn registered_ledger_id(
        &self,
    ) -> impl std::future::Future<Output = Result<Option<LedgerId>, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn settle_ledger_gaps(
        &self,
        _: &LedgerGapSettlement,
    ) -> impl std::future::Future<Output = Result<(), LedgerApplyError>> + Send {
        std::future::ready(Err(LedgerApplyError::Store(StoreError::Unknown)))
    }
    fn confirmed_ledger_seq(
        &self,
    ) -> impl std::future::Future<Output = Result<Option<LedgerSeq>, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn advance_confirmed_ledger_seq(
        &self,
        _: LedgerTip,
    ) -> impl std::future::Future<Output = Result<LedgerSeqMatch, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn apply_ledger_mark(
        &self,
        _: &fandhe_auth_core::db_contract::LedgerRecord,
    ) -> impl std::future::Future<Output = Result<(), LedgerApplyError>> + Send {
        std::future::ready(Err(LedgerApplyError::Store(StoreError::Unknown)))
    }
    fn applied_ledger_seq(
        &self,
    ) -> impl std::future::Future<Output = Result<Option<LedgerSeq>, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn reapply_ledger_records(
        &self,
        _: &LedgerReapplyBatch,
    ) -> impl std::future::Future<Output = Result<LedgerReapplyReport, LedgerApplyError>> + Send
    {
        std::future::ready(Err(LedgerApplyError::Store(StoreError::Unknown)))
    }
}

impl GenerationStore for Unit {
    fn current_generation(
        &self,
    ) -> impl std::future::Future<Output = Result<RestoreGeneration, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn advance_generation(
        &self,
        _: RestoreGeneration,
    ) -> impl std::future::Future<Output = Result<GenerationAdvance, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl AppliedGenerationStore for Unit {
    fn applied_generation(
        &self,
    ) -> impl std::future::Future<Output = Result<Option<RestoreGeneration>, StoreError>> + Send
    {
        std::future::ready(Err(StoreError::Unknown))
    }
}

fn assert_all<
    T: PrincipalStore
        + CredentialStore
        + WebauthnStateStore
        + AuthCodeStore
        + TokenStore
        + SessionStore
        + DeviceRequestStore
        + InvitationStore
        + RecoveryCodeStore
        + SigningKeyStore
        + AuditStore
        + RevocationStore
        + RateLimitStore
        + IssuanceStore
        + ExternalStore
        + PendingAuthzStore
        + IdentityLinkStore
        + EnrollmentStore
        + PairwiseIdStore
        + RecoveryFlowStore
        + TombstoneLedger
        + LedgerApplicationStore
        + PrincipalStateStore
        + GenerationStore
        + AppliedGenerationStore,
>() {
}

#[test]
fn audb_1_all_domain_traits_are_usable_from_outside() {
    assert_all::<Unit>();
}

//! TASK-584 5/8: 14 領域の契約テストの表が契約 trait に結び付く（AUDB-1）。
//!
//! 空の型はストレージを持たず、メモリ実装（TASK-716）でも DB の実装でもない。
//! 表は 0 件で、0 件の実行は実測なし。契約の充足の根拠にならない（AUDB-6）。

use fandhe_auth_core::db_contract::{
    AuditKind, AuditStore, AuthCodeBinding, AuthCodeGrant, AuthCodeStore, AuthCodeValue,
    CredentialEnrollment, CredentialStore, DeviceRequestId, DeviceRequestState, DeviceRequestStore,
    EnrollmentStore, HeldPendingAuthz, InvitationRedemption, InvitationStore, IssuanceStore,
    IssuedTokenSet, LeasedOutboxNotice, NewAuthCode, NewCredential, NewDeviceRequest,
    NewPendingAuthz, NewSigningKey, OutboxEntryId, OutboxJti, OutboxSenderId, PendingAuthzCapacity,
    PendingAuthzKey, PendingAuthzStore, PresentedInvitation, PresentedRecoveryCode, PrincipalId,
    PrincipalStore, RateLimitStore, Recorded, RecoveryCodeStore, RefreshRotation,
    RefreshRotationOutcome, RevocationStore, SessionId, SessionOriginRevocation, SessionRevocation,
    SessionStore, SessionTouchInterval, SessionTouchOutcome, SigningKeyId, SigningKeyStore,
    StoreError, TokenStore, WebauthnState, WebauthnStateId, WebauthnStateStore,
};
use fandhe_auth_core::db_contract::{
    ObtainedSid, ObtainedSub, PairwiseIdStore, PairwiseSid, PairwiseSidKey, PairwiseSub,
    PairwiseSubKey,
};
use fandhe_auth_core::signing_alg::SigningAlg;
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::contract::acting_change::{InterleavedOperation, InterleavedOutcome};
use fandhe_auth_db_tests::contract::audit::{
    AuditBusinessReadBack, AuditBusinessUnit, AuditReadBack, AuditedBusiness, BusinessUnitEnd,
    BusinessUnitOutcome, ReadBackAuditEntry,
};
use fandhe_auth_db_tests::contract::auth_code::{
    AuthCodeIssuedReadBack, AuthCodePausedExchange, ExchangePause, IssuedCounts,
};
use fandhe_auth_db_tests::contract::credential::lifecycle::{
    CredentialLifecycleSeed, CredentialLifecycleWriteWatch,
};
use fandhe_auth_db_tests::contract::enrollment::EnrollmentSeed;
use fandhe_auth_db_tests::contract::invitation::issue::{
    InterleavedWrite, InvitationInterleavedRevocation, InvitationInterruptedIssue,
    InvitationIssueReadBack,
};
use fandhe_auth_db_tests::contract::invitation::issuer::{
    InvitationInterleavedIssuerChange, InvitationIssuerChange, InvitationIssuerSeed,
    InvitationWithoutIssuerSeed, IssuerChange,
};
use fandhe_auth_db_tests::contract::invitation::reinvite::{
    ReinvitationInterleaved, ReinvitationInterruptedIssue, ReinvitationIssueReadBack,
    ReinvitationWithoutIssuerSeed,
};
use fandhe_auth_db_tests::contract::invitation::revoke::{
    InterleavedRevocationRace, InvitationInterleavedInvitationRevocation,
    InvitationInterruptedInvitationRevocation,
};
use fandhe_auth_db_tests::contract::invitation::{
    InvitationContactSeed, InvitationInterruptedRedeem, InvitationReadBack, InvitationSeed,
    RedeemInjection, RedemptionEffects, ReinvitationSeed,
};
use fandhe_auth_db_tests::contract::pairwise_id::PairwiseIdReadBack;
use fandhe_auth_db_tests::contract::pairwise_id::tamper::{
    PairwiseTamperOp, PairwiseTamperOutcome, PairwiseTamperProbe,
};
use fandhe_auth_db_tests::contract::principal::{PrincipalContactProbe, PrincipalSeed};
use fandhe_auth_db_tests::contract::principal_state::PrincipalStateSeed;
use fandhe_auth_db_tests::contract::recovery_code::{RecoveryCodeDelayedConsume, RecoveryCodeSeed};
use fandhe_auth_db_tests::contract::revocation::OutboxNoticeSeed;
use fandhe_auth_db_tests::contract::revocation::notice::{
    NoticeFixture, RevocationEffects, RevocationInterruptedRevoke, RevocationNoticeReadBack,
    RevocationNoticeSeed, RevokeInjection as RevokeAt,
};
use fandhe_auth_db_tests::contract::session::SessionRecoveryScopeSeed;
use fandhe_auth_db_tests::contract::session::{
    SessionExpirySeed, SessionInterruptedRotate, SessionIssuanceReadBack, SessionLineageSeed,
    SessionNoticeTargetSeed, SessionPausedTouch, SessionPresentedSeed, SessionReauthRecordReadBack,
    SessionRevocationEffects, SessionRevocationReadBack, SessionRotateInjection, SessionSeed,
    SessionStateReadBack, SessionStateSnapshot, SessionValueHashSource, TouchPause,
};
use fandhe_auth_db_tests::contract::token::agent_reuse::{
    AgentLineageSeed, AgentReuseEffects, AgentReuseReadBack, agent_reuse_cases,
    injection::{AgentReuseInjection, AgentReuseInterrupted, agent_reuse_injection_cases},
};
use fandhe_auth_db_tests::contract::token::session_validity::SessionOwnedRefreshSeed;
use fandhe_auth_db_tests::contract::token::{
    RefreshInterruptedRotate, RefreshReuseEffects, RefreshReuseReadBack, RefreshSeed,
    RotateInjection,
};
use fandhe_auth_db_tests::runner::{Case, TableRun, run_cases};
use std::cell::Cell;
use std::future::Future;
use std::task::{Context, Poll, Waker};

mod s256;
mod unit_suite;

struct Unit;
impl fandhe_auth_core::db_contract::PrincipalStateStore for Unit {
    fn principal_state(
        &self,
        _: &fandhe_auth_core::db_contract::PrincipalId,
    ) -> impl Future<
        Output = Result<Option<fandhe_auth_core::db_contract::PrincipalStateSnapshot>, StoreError>,
    > + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn suspend_principal(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::PrincipalSuspension,
        >,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn resume_principal(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::PrincipalResumption,
        >,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn delete_principal(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::PrincipalDeletion,
        >,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl PrincipalStateSeed for Unit {
    fn seed_state_suspension(
        &self,
        _: &fandhe_auth_core::db_contract::PrincipalId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn seed_state_principal(
        &self,
        _: &fandhe_auth_core::db_contract::PrincipalId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn seed_state_session(
        &self,
        _: &fandhe_auth_core::db_contract::PrincipalId,
        _: i64,
    ) -> impl Future<
        Output = Result<fandhe_auth_core::db_contract::AuthenticatedSession, StoreError>,
    > + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn read_state_key_revocation(
        &self,
        _: &fandhe_auth_core::db_contract::PrincipalId,
    ) -> impl Future<Output = Result<Option<fandhe_auth_core::db_contract::LedgerSeq>, StoreError>> + Send
    {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn read_state_records(
        &self,
        _: &fandhe_auth_core::db_contract::PrincipalId,
    ) -> impl Future<Output = Result<Vec<fandhe_auth_core::db_contract::ChangeKind>, StoreError>> + Send
    {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl PrincipalStore for Unit {
    fn register_principal_contact(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::ContactRegistration,
        >,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn assign_principal_role(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<fandhe_auth_core::db_contract::RoleAssignment>,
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
impl CredentialLifecycleSeed for Unit {
    fn seed_principal_handle(
        &self,
        _handle: &fandhe_auth_core::db_contract::PrincipalHandle,
        _principal: &PrincipalId,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl CredentialLifecycleWriteWatch for Unit {
    fn begin_write_watch(
        &self,
        _window: fandhe_auth_db_tests::contract::credential::lifecycle::WatchWindow,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn writes_outside_contract(
        &self,
    ) -> impl std::future::Future<Output = Result<u64, StoreError>> + Send {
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
    fn revoke_refresh_lineage(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::RefreshLineageRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn rotate_refresh(
        &self,
        _: Recorded<RefreshRotation>,
    ) -> impl std::future::Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl RefreshInterruptedRotate for Unit {
    fn rotate_refresh_interrupted(
        &self,
        _: Recorded<RefreshRotation>,
        _: RotateInjection,
    ) -> impl std::future::Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl RefreshSeed for Unit {
    fn seed_refresh(
        &self,
        _first: &fandhe_auth_core::db_contract::NewRefresh,
        _: &fandhe_auth_core::db_contract::AuthCodeClientId,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl SessionOwnedRefreshSeed for Unit {
    fn seed_session_refresh(
        &self,
        _: &SessionId,
        _: &fandhe_auth_core::db_contract::NewRefresh,
        _: &fandhe_auth_core::db_contract::AuthCodeClientId,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl RefreshReuseReadBack for Unit {
    fn count_refresh_effects(
        &self,
        _: &[fandhe_auth_core::db_contract::RefreshJti],
        _: i64,
    ) -> impl std::future::Future<Output = Result<RefreshReuseEffects, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl fandhe_auth_db_tests::contract::ledger_backed::lineages::RefreshLineageNoticeReadBack
    for Unit
{
    fn count_lineage_notices(
        &self,
        _: &[fandhe_auth_core::db_contract::RefreshJti],
    ) -> impl std::future::Future<Output = Result<usize, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl fandhe_auth_db_tests::contract::ledger_backed::lineages::SessionRevocationMarkSeed for Unit {
    fn mark_session_revoked(
        &self,
        _: &fandhe_auth_core::db_contract::SessionId,
        _: i64,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl fandhe_auth_db_tests::contract::ledger_backed::lineages::LedgerIdUnreadableSeed for Unit {
    fn make_ledger_id_unreadable(
        &self,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn restore_ledger_id(
        &self,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl fandhe_auth_db_tests::contract::ledger_backed::lineages::AgentRevocationMarkSeed for Unit {
    fn mark_agent_registration_revoked(
        &self,
        _: &fandhe_auth_core::db_contract::AgentRegistrationId,
        _: i64,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl AgentLineageSeed for Unit {
    fn seed_agent(
        &self,
        _: &fandhe_auth_core::db_contract::AgentRegistrationId,
        _: &fandhe_auth_core::db_contract::PrincipalId,
        _: &[u8],
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn seed_agent_lineage(
        &self,
        _: &fandhe_auth_core::db_contract::AgentRegistrationId,
        _: &fandhe_auth_core::db_contract::NewRefresh,
        _: &fandhe_auth_core::db_contract::AuthCodeClientId,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn revoke_lineage_only(
        &self,
        _: &fandhe_auth_core::db_contract::RefreshJti,
        _: i64,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl AgentReuseInterrupted for Unit {
    fn rotate_refresh_reuse_interrupted(
        &self,
        _: Recorded<RefreshRotation>,
        _: AgentReuseInjection,
    ) -> impl std::future::Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl AgentReuseReadBack for Unit {
    fn agent_reuse_effects(
        &self,
        _: &fandhe_auth_core::db_contract::AgentRegistrationId,
        _: &[fandhe_auth_core::db_contract::RefreshJti],
        _: i64,
    ) -> impl std::future::Future<Output = Result<AgentReuseEffects, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl SessionValueHashSource for Unit {
    fn session_value_hash(
        &self,
        _: &fandhe_auth_core::db_contract::PresentedSession,
    ) -> fandhe_auth_core::db_contract::SessionValueHash {
        fandhe_auth_core::db_contract::SessionValueHash::new([0; 32])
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
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn session_authentication(
        &self,
        _id: &SessionId,
        _now_ms: i64,
    ) -> impl Future<
        Output = Result<Option<fandhe_auth_core::db_contract::SessionAuthentication>, StoreError>,
    > + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn assign_session_scope(
        &self,
        _assignment: Recorded<fandhe_auth_core::db_contract::SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl SessionRecoveryScopeSeed for Unit {
    async fn seed_recovery_scope(&self, _session: &SessionId) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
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
impl PrincipalSeed for Unit {
    fn seed_principal(
        &self,
        _: &PrincipalId,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl PrincipalContactProbe for Unit {
    fn stored_contact(
        &self,
        _: &PrincipalId,
    ) -> impl std::future::Future<Output = Result<Option<String>, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn count_contact_holders(
        &self,
        _: &fandhe_auth_core::db_contract::Contact,
        _: &[PrincipalId],
    ) -> impl std::future::Future<Output = Result<usize, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl InvitationSeed for Unit {
    fn seed_invitation(
        &self,
        _: &PresentedInvitation,
        _: i64,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl InvitationContactSeed for Unit {
    fn seed_invitation_with_contact(
        &self,
        _: &PresentedInvitation,
        _: &fandhe_auth_core::db_contract::Contact,
        _: i64,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl ReinvitationSeed for Unit {
    fn seed_reinvitation(
        &self,
        _: &fandhe_auth_core::db_contract::PresentedReinvitation,
        _: &fandhe_auth_core::db_contract::PrincipalId,
        _: i64,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl ReinvitationIssueReadBack for Unit {
    fn count_reinvitation_rows(
        &self,
        _: &fandhe_auth_core::db_contract::PresentedReinvitation,
    ) -> impl std::future::Future<Output = Result<usize, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl ReinvitationInterruptedIssue for Unit {
    fn issue_reinvitation_interrupted(
        &self,
        _: Recorded<fandhe_auth_core::db_contract::ReinvitationIssuance>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl ReinvitationInterleaved for Unit {
    fn issue_reinvitation_with_interleaved_change<'a>(
        &'a self,
        _: Recorded<fandhe_auth_core::db_contract::ReinvitationIssuance>,
        _: InterleavedOperation<'a>,
    ) -> impl std::future::Future<Output = Result<InterleavedOutcome<()>, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn redeem_reinvitation_with_interleaved_change<'a>(
        &'a self,
        _: Recorded<fandhe_auth_core::db_contract::ReinvitationRedemption>,
        _: i64,
        _: InterleavedOperation<'a>,
    ) -> impl std::future::Future<Output = Result<InterleavedOutcome<PrincipalId>, StoreError>> + Send
    {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl ReinvitationWithoutIssuerSeed for Unit {
    fn seed_reinvitation_without_issuer(
        &self,
        _: &fandhe_auth_core::db_contract::PresentedReinvitation,
        _: &PrincipalId,
        _: i64,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl InvitationInterruptedRedeem for Unit {
    fn redeem_invitation_interrupted(
        &self,
        _: Recorded<InvitationRedemption>,
        _: i64,
        _: RedeemInjection,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl InvitationIssueReadBack for Unit {
    fn count_issuer_records(
        &self,
        _: &PrincipalId,
    ) -> impl Future<Output = Result<usize, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn count_invitation_rows(
        &self,
        _: &PresentedInvitation,
    ) -> impl Future<Output = Result<usize, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl InvitationInterruptedIssue for Unit {
    fn issue_invitation_interrupted(
        &self,
        _: Recorded<fandhe_auth_core::db_contract::InvitationIssuance>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl InvitationInterleavedRevocation for Unit {
    fn issue_invitation_with_interleaved_revocation(
        &self,
        _: Recorded<fandhe_auth_core::db_contract::InvitationIssuance>,
    ) -> impl Future<Output = Result<InterleavedWrite, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl InvitationIssuerSeed for Unit {
    fn seed_issuer(&self, _: &PrincipalId) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl InvitationIssuerChange for Unit {
    fn change_issuer(
        &self,
        _: &PrincipalId,
        _: IssuerChange,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl InvitationInterleavedIssuerChange for Unit {
    fn redeem_invitation_with_interleaved_issuer_change(
        &self,
        _: Recorded<fandhe_auth_core::db_contract::InvitationRedemption>,
        _: i64,
        _: &PrincipalId,
        _: IssuerChange,
    ) -> impl Future<Output = Result<InterleavedWrite, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn issue_invitation_with_interleaved_issuer_change(
        &self,
        _: Recorded<fandhe_auth_core::db_contract::InvitationIssuance>,
        _: &PrincipalId,
        _: IssuerChange,
    ) -> impl Future<Output = Result<InterleavedWrite, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl InvitationWithoutIssuerSeed for Unit {
    fn seed_invitation_without_issuer(
        &self,
        _: &fandhe_auth_core::db_contract::PresentedInvitation,
        _: &fandhe_auth_core::db_contract::Contact,
        _: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl InvitationInterruptedInvitationRevocation for Unit {
    fn revoke_invitation_interrupted(
        &self,
        _: Recorded<fandhe_auth_core::db_contract::InvitationRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl InvitationInterleavedInvitationRevocation for Unit {
    fn revoke_invitation_with_interleaved_session_revocation(
        &self,
        _: Recorded<fandhe_auth_core::db_contract::InvitationRevocation>,
    ) -> impl Future<Output = Result<InterleavedWrite, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn revoke_invitation_with_interleaved_operator_change(
        &self,
        _: Recorded<fandhe_auth_core::db_contract::InvitationRevocation>,
        _: &PrincipalId,
        _: fandhe_auth_db_tests::contract::invitation::issuer::IssuerChange,
    ) -> impl Future<Output = Result<InterleavedWrite, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn redeem_invitation_with_interleaved_invitation_revocation(
        &self,
        _: Recorded<fandhe_auth_core::db_contract::InvitationRedemption>,
        _: Recorded<fandhe_auth_core::db_contract::InvitationRevocation>,
        _: i64,
    ) -> impl Future<Output = Result<InterleavedRevocationRace, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn revoke_invitation_with_interleaved_redemption(
        &self,
        _: Recorded<fandhe_auth_core::db_contract::InvitationRevocation>,
        _: Recorded<fandhe_auth_core::db_contract::InvitationRedemption>,
        _: i64,
    ) -> impl Future<Output = Result<InterleavedRevocationRace, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl InvitationReadBack for Unit {
    fn read_redeemed_contact(
        &self,
        _: &PrincipalId,
    ) -> impl std::future::Future<Output = Result<Option<String>, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn count_redemption_effects(
        &self,
        _: &[PrincipalId],
    ) -> impl std::future::Future<Output = Result<RedemptionEffects, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl SessionExpirySeed for Unit {
    fn seed_session_with_expiry(
        &self,
        _id: &SessionId,
        _created_at_ms: i64,
        _auth_time_ms: i64,
        _expires_at_ms: i64,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl SessionPresentedSeed for Unit {
    fn seed_presented_session(
        &self,
        _presented: &fandhe_auth_core::db_contract::PresentedSession,
        _principal: &PrincipalId,
        _created_at_ms: i64,
        _auth_time_ms: i64,
        _expires_at_ms: i64,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl SessionIssuanceReadBack for Unit {
    fn issuance_records(
        &self,
        _at_ms: i64,
    ) -> impl std::future::Future<Output = Result<usize, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl SessionReauthRecordReadBack for Unit {
    fn reauthentication_records(
        &self,
        _: i64,
    ) -> impl std::future::Future<Output = Result<usize, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl SessionStateReadBack for Unit {
    fn session_states(
        &self,
        _principal: &PrincipalId,
    ) -> impl std::future::Future<Output = Result<Vec<SessionStateSnapshot>, StoreError>> + Send
    {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl SessionNoticeTargetSeed for Unit {
    fn seed_notice_target(
        &self,
        _id: &SessionId,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl SessionInterruptedRotate for Unit {
    fn rotate_session_with_notice_interrupted(
        &self,
        _presented: &fandhe_auth_core::db_contract::PresentedSession,
        _record: Recorded<fandhe_auth_core::db_contract::SessionRecord>,
        _at: SessionRotateInjection,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl SessionPausedTouch for Unit {
    fn touch_session_paused(
        &self,
        _id: &SessionId,
        _now_ms: i64,
        _interval: SessionTouchInterval,
        _pause: &TouchPause,
    ) -> impl std::future::Future<Output = Result<SessionTouchOutcome, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl AuthCodePausedExchange for Unit {
    fn exchange_auth_code_paused(
        &self,
        _code: &AuthCodeValue,
        _presented: &AuthCodeBinding,
        _now_ms: i64,
        _issued: Recorded<&IssuedTokenSet>,
        _pause: &ExchangePause,
    ) -> impl std::future::Future<Output = Result<AuthCodeGrant, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl AuthCodeIssuedReadBack for Unit {
    fn count_issued(
        &self,
        _code: &AuthCodeValue,
    ) -> impl std::future::Future<Output = Result<IssuedCounts, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl RecoveryCodeSeed for Unit {
    fn seed_recovery_code(
        &self,
        _code: &PresentedRecoveryCode,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl RecoveryCodeDelayedConsume for Unit {
    fn consume_recovery_code_after_delay(
        &self,
        _code: &PresentedRecoveryCode,
        _delay: std::time::Duration,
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
impl AuditReadBack for Unit {
    fn read_back_audit_entries(
        &self,
        _kind: AuditKind,
    ) -> impl std::future::Future<Output = Result<Vec<ReadBackAuditEntry>, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl AuditBusinessUnit for Unit {
    fn run_audited_business(
        &self,
        _unit: &AuditedBusiness,
        _now_ms: i64,
        _end: BusinessUnitEnd,
    ) -> impl std::future::Future<Output = Result<BusinessUnitOutcome, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl AuditBusinessReadBack for Unit {
    fn count_business_writes(
        &self,
        _key: i64,
    ) -> impl std::future::Future<Output = Result<usize, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl OutboxNoticeSeed for Unit {
    fn seed_outbox_notice(
        &self,
        _entry_id: &OutboxEntryId,
        _jti: &OutboxJti,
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
impl RevocationNoticeSeed for Unit {
    fn seed_notice_fixture(
        &self,
        _: &NoticeFixture,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl RevocationNoticeReadBack for Unit {
    fn count_revocation_effects(
        &self,
        _: &NoticeFixture,
    ) -> impl std::future::Future<Output = Result<RevocationEffects, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl RevocationInterruptedRevoke for Unit {
    fn revoke_session_with_notice_interrupted(
        &self,
        _: Recorded<SessionRevocation>,
        _: RevokeAt,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn revoke_principal_with_notice_interrupted(
        &self,
        _: Recorded<fandhe_auth_core::db_contract::PrincipalRevocation>,
        _: RevokeAt,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn revoke_credential_with_notice_interrupted(
        &self,
        _: Recorded<fandhe_auth_core::db_contract::CredentialRevocation>,
        _: RevokeAt,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn revoke_agent_registration_with_notice_interrupted(
        &self,
        _: Recorded<fandhe_auth_core::db_contract::AgentRegistrationRevocation>,
        _: RevokeAt,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl SessionSeed for Unit {
    fn seed_session(
        &self,
        _id: &SessionId,
        _principal: &PrincipalId,
        _origin: &fandhe_auth_core::db_contract::SessionOrigin,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl SessionRevocationReadBack for Unit {
    fn revocation_effects(
        &self,
        _sessions: &[SessionId],
        _at_ms: i64,
    ) -> impl std::future::Future<Output = Result<SessionRevocationEffects, StoreError>> + Send
    {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl SessionLineageSeed for Unit {
    fn seed_lineage_credential(
        &self,
        _session: &SessionId,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn lineage_credential_revoked(
        &self,
        _session: &SessionId,
    ) -> impl std::future::Future<Output = Result<bool, StoreError>> + Send {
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
impl EnrollmentSeed for Unit {
    fn seed_not_enrolled(
        &self,
        _: &PrincipalId,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl fandhe_auth_db_tests::contract::enrollment::grant::FirstPasskeyGrantReadBack for Unit {
    fn grant_effects(
        &self,
        _: &PrincipalId,
    ) -> impl std::future::Future<
        Output = Result<
            fandhe_auth_db_tests::contract::enrollment::grant::GrantEffects,
            StoreError,
        >,
    > + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl fandhe_auth_db_tests::contract::enrollment::grant::FirstPasskeyGrantConditionSeed for Unit {
    fn mark_identity_unlinked(
        &self,
        _: &fandhe_auth_core::db_contract::ExternalIdentityKey,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn mark_connection_inactive(
        &self,
        _: &fandhe_auth_core::external_assertion::ConnectionId,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn mark_principal_inactive(
        &self,
        _: &PrincipalId,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl fandhe_auth_db_tests::contract::enrollment::grant::FirstPasskeyGrantRestoreRevocation
    for Unit
{
    fn revoke_all_usable_first_passkey_grants(
        &self,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl fandhe_auth_db_tests::contract::enrollment::grant::injection::FirstPasskeyGrantInterrupted
    for Unit
{
    fn issue_first_passkey_grant_interrupted(
        &self,
        _: Recorded<fandhe_auth_core::db_contract::NewFirstPasskeyGrant>,
        _: fandhe_auth_db_tests::contract::enrollment::grant::injection::GrantIssueInjection,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn consume_first_passkey_grant_interrupted(
        &self,
        _: Recorded<fandhe_auth_core::db_contract::FirstPasskeyGrantRedemption>,
        _: i64,
        _: fandhe_auth_db_tests::contract::enrollment::grant::injection::GrantConsumeInjection,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl RateLimitStore for Unit {}
impl IssuanceStore for Unit {
    fn issue_with_request_id(
        &self,
        _: &fandhe_auth_core::db_contract::NewIssuance,
    ) -> impl std::future::Future<
        Output = Result<fandhe_auth_core::db_contract::IssuanceOutcome, StoreError>,
    > + Send {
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

impl PairwiseIdStore for Unit {
    fn obtain_pairwise_sub(
        &self,
        _: &PairwiseSubKey,
        _: &PairwiseSub,
        _: i64,
    ) -> impl Future<Output = Result<ObtainedSub, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn find_pairwise_sub(
        &self,
        _: &PairwiseSubKey,
    ) -> impl Future<Output = Result<Option<PairwiseSub>, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn obtain_pairwise_sid(
        &self,
        _: &PairwiseSidKey,
        _: &PairwiseSid,
        _: i64,
    ) -> impl Future<Output = Result<ObtainedSid, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn find_pairwise_sid(
        &self,
        _: &PairwiseSidKey,
    ) -> impl Future<Output = Result<Option<PairwiseSid>, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl PairwiseIdReadBack for Unit {
    fn count_sub_rows(
        &self,
        _: &PairwiseSubKey,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn count_sid_rows(
        &self,
        _: &PairwiseSidKey,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl PairwiseTamperProbe for Unit {
    fn try_tamper_sub(
        &self,
        _: &PairwiseSubKey,
        _: PairwiseTamperOp,
    ) -> impl Future<Output = PairwiseTamperOutcome> + Send {
        std::future::ready(PairwiseTamperOutcome::Failed)
    }
    fn try_tamper_sid(
        &self,
        _: &PairwiseSidKey,
        _: PairwiseTamperOp,
    ) -> impl Future<Output = PairwiseTamperOutcome> + Send {
        std::future::ready(PairwiseTamperOutcome::Failed)
    }
}

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

fn run(table: Vec<Case<Unit>>) -> (TableRun, usize) {
    run_with(table, || Unit)
}

fn run_with<S>(table: Vec<Case<S>>, make: impl Fn() -> S) -> (TableRun, usize) {
    let calls = Cell::new(0usize);
    let report = block_on(run_cases(
        "unit",
        || {
            calls.set(calls.get() + 1);
            make()
        },
        &table,
    ));
    (report, calls.get())
}

// TODO(TASK-587): 操作が入ったほかの領域から、ケースを流す試験に書き直す（credential は下の別の試験）。
#[test]
fn every_domain_table_is_bound_to_its_trait_and_empty() {
    let all = [
        (("audit", "audit::cases"), run(contract::audit::cases())),
        (
            ("plugin", "plugin::saml::saml_cases"),
            run_with(
                contract::plugin::saml::saml_cases(),
                unit_suite::saml_plugin,
            ),
        ),
        (
            ("rate_limit", "rate_limit::cases"),
            run(contract::rate_limit::cases()),
        ),
        (
            ("revocation", "revocation::cases"),
            run(contract::revocation::cases()),
        ),
        (
            ("session", "session::cases"),
            run(contract::session::cases()),
        ),
        (("token", "token::cases"), run(contract::token::cases())),
    ];
    // 入口が流さない一覧と同じ表で 0 件を確かめる（AUDB-6）。
    assert_eq!(
        all.each_ref().map(|(table, _)| *table),
        *fandhe_auth_db_tests::suite::EMPTY_TABLES
    );
    for ((_, table), (report, calls)) in all {
        assert_eq!(
            (report.executed(), report.failed(), calls),
            (0, 0, 0),
            "{table} has cases: move it from suite::EMPTY_TABLES into contracts!"
        );
    }
}

#[test]
fn principal_table_has_three_cases_and_unknown_is_a_failure() {
    // 準備の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::principal::cases());
    assert_eq!((report.executed(), report.failed(), calls), (3, 3, 3));
}

#[test]
fn principal_profile_table_has_thirteen_cases_and_unknown_is_a_failure() {
    // 準備・操作の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::principal::profile::profile_cases());
    assert_eq!((report.executed(), report.failed(), calls), (13, 13, 13));
}

#[test]
fn session_connection_revocation_table_has_four_cases_and_unknown_is_a_failure() {
    // seed の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::session::connection_revocation_cases());
    assert_eq!((report.executed(), report.failed(), calls), (4, 4, 4));
}

#[test]
fn session_revocation_record_table_has_two_cases_and_unknown_is_a_failure() {
    // seed の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::session::connection_revocation_record_cases());
    assert_eq!((report.executed(), report.failed(), calls), (2, 2, 2));
}

#[test]
fn session_lineage_revocation_table_has_one_case_and_unknown_is_a_failure() {
    // seed の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::session::lineage_revocation_cases());
    assert_eq!((report.executed(), report.failed(), calls), (1, 1, 1));
}

#[test]
fn session_lifetime_table_has_three_cases_and_unknown_is_a_failure() {
    // 準備の成否不明（Unknown）を拒否にも成功にも数えない（AUDB-28）。
    let (report, calls) = run(contract::session::session_lifetime_cases());
    assert_eq!((report.executed(), report.failed(), calls), (3, 3, 3));
}

#[test]
fn token_rotation_table_has_two_cases_and_unknown_is_a_failure() {
    // 準備の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::token::rotation_cases());
    assert_eq!((report.executed(), report.failed(), calls), (2, 2, 2));
}

#[test]
fn token_injection_table_has_two_cases_and_unknown_is_a_failure() {
    // 準備の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::token::injection_cases());
    assert_eq!((report.executed(), report.failed(), calls), (2, 2, 2));
}

#[test]
fn token_reuse_table_has_one_case_and_unknown_is_a_failure() {
    // 準備の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::token::reuse_cases());
    assert_eq!((report.executed(), report.failed(), calls), (1, 1, 1));
}

#[test]
fn token_agent_reuse_table_has_five_cases_and_unknown_is_a_failure() {
    // 準備の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(agent_reuse_cases());
    assert_eq!((report.executed(), report.failed(), calls), (5, 5, 5));
}

#[test]
fn token_agent_reuse_injection_table_has_one_case_and_unknown_is_a_failure() {
    // 準備の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(agent_reuse_injection_cases());
    assert_eq!((report.executed(), report.failed(), calls), (1, 1, 1));
}

#[test]
fn audb_55_suite_is_complete_and_ids_are_unique() {
    // 一式が欠けず、ID が重ならず、0 件の空振りを合格にしない（AUDB-6）。
    let mut ids: Vec<&'static str> = agent_reuse_cases::<Unit>().iter().map(|c| c.id).collect();
    ids.extend(agent_reuse_injection_cases::<Unit>().iter().map(|c| c.id));
    let mut expected = vec![
        "AUDB-55/reuse-registration",
        "AUDB-55/reuse-sibling-lineage",
        "AUDB-55/reuse-idempotent",
        "AUDB-55/reuse-unowned",
        "AUDB-55/reuse-lineage-only-revoked",
        "AUDB-55/reuse-injection",
    ];
    ids.sort_unstable();
    expected.sort_unstable();
    assert_eq!(ids, expected);
    assert!(ids.windows(2).all(|w| w[0] != w[1]));
}

#[test]
fn token_lineage_revocation_table_has_one_case_and_unknown_is_a_failure() {
    // 準備の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::token::lineage_revocation_cases());
    assert_eq!((report.executed(), report.failed(), calls), (1, 1, 1));
}

#[test]
fn token_revoked_reuse_tables_are_complete_and_unknown_is_a_failure() {
    // 準備の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, _) = run(contract::token::revoked_reuse::revoked_reuse_cases());
    assert_eq!((report.executed(), report.failed()), (7, 7));
    let (report, _) = run(contract::token::revoked_reuse::revoked_reuse_connection_cases());
    assert_eq!((report.executed(), report.failed()), (1, 1));
    let (report, _) = run(contract::token::revoked_reuse::revoked_lineage_notice_cases());
    assert_eq!((report.executed(), report.failed()), (3, 3));
    let (report, _) = run(contract::token::revoked_reuse::revoked_lineage_interrupted_cases());
    assert_eq!((report.executed(), report.failed()), (2, 2));
    let (report, _) = run(contract::token::exchange_lineage::code_lineage_notice_cases());
    assert_eq!((report.executed(), report.failed()), (3, 3));
}

#[test]
fn token_client_binding_tables_are_complete_and_unknown_is_a_failure() {
    // 準備の成否不明（Unknown）も未知の値の回転の成否不明も、成功に数えない（AUDB-28）。
    let (report, _) = run(contract::token::client_binding::client_binding_cases());
    assert_eq!((report.executed(), report.failed()), (4, 4));
    let (report, _) = run(contract::token::exchange_lineage::client_binding_exchange_cases());
    assert_eq!((report.executed(), report.failed()), (1, 1));
    let (report, _) = run(contract::token::client_binding::client_binding_agent_cases());
    assert_eq!((report.executed(), report.failed()), (1, 1));
    let (report, _) = run(contract::token::exchange_lineage::notice::exchange_notice_cases());
    assert_eq!((report.executed(), report.failed()), (6, 6));
    let (report, _) = run(contract::token::session_idle::session_idle_exchange_cases());
    assert_eq!((report.executed(), report.failed()), (6, 6));
}

#[test]
fn token_session_validity_table_has_two_cases_and_unknown_is_a_failure() {
    // 準備・回転の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::token::session_validity::session_validity_cases());
    assert_eq!((report.executed(), report.failed(), calls), (2, 2, 2));
}

#[test]
fn token_session_scope_table_has_two_cases_and_unknown_is_a_failure() {
    // 準備・回転の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::token::session_scope::session_scope_cases());
    assert_eq!((report.executed(), report.failed(), calls), (2, 2, 2));
}

#[test]
fn credential_table_has_one_case_and_unknown_is_a_failure() {
    // 成否不明（Unknown）を「登録済み」に数えない（AUDB-28・AUDB-30）。
    let (report, calls) = run(contract::credential::cases());
    assert_eq!((report.executed(), report.failed(), calls), (1, 1, 1));
}

#[test]
fn credential_additional_table_has_eight_cases_and_unknown_is_a_failure() {
    // 準備の成否不明（Unknown）を拒否にも成功にも数えない（AUDB-28）。
    let (report, calls) = run(contract::credential::additional::additional_cases());
    assert_eq!((report.executed(), report.failed(), calls), (8, 8, 8));
}

#[test]
fn credential_lifecycle_table_has_one_case_and_unknown_is_a_failure() {
    // 準備の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::credential::lifecycle::lifecycle_cases());
    assert_eq!((report.executed(), report.failed(), calls), (1, 1, 1));
}

#[test]
fn credential_deleted_login_table_has_one_case_and_unknown_is_a_failure() {
    // 登録の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::credential::deleted_login::deleted_login_cases());
    assert_eq!((report.executed(), report.failed(), calls), (1, 1, 1));
}

#[test]
fn credential_counter_race_table_has_one_case_and_unknown_is_a_failure() {
    // 準備の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::credential::counter_race::counter_race_cases());
    assert_eq!((report.executed(), report.failed(), calls), (1, 1, 1));
}

#[test]
fn issuance_table_has_six_cases_and_unknown_is_a_failure() {
    // 成否不明（Unknown）を発行の成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::issuance::cases());
    assert_eq!((report.executed(), report.failed(), calls), (6, 6, 6));
}

#[test]
fn signing_key_table_has_three_cases_and_unknown_is_a_failure() {
    // 成否不明（Unknown）を「登録済み」に数えない（AUDB-28・AUDB-30）。
    let (report, calls) = run(contract::signing_key::cases());
    assert_eq!((report.executed(), report.failed(), calls), (3, 3, 3));
}

#[test]
fn device_request_table_has_four_cases_and_unknown_is_a_failure() {
    // 成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::device_request::cases());
    assert_eq!((report.executed(), report.failed(), calls), (4, 4, 4));
}

#[test]
fn webauthn_state_table_has_two_cases_and_unknown_is_a_failure() {
    // 保存の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::webauthn_state::cases());
    assert_eq!((report.executed(), report.failed(), calls), (2, 2, 2));
}

#[test]
fn rejection_tables_have_expected_cases_and_unknown_is_a_failure() {
    // 準備の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, _) = run(contract::recovery_code::rejection_cases());
    assert_eq!((report.executed(), report.failed()), (2, 2));
    let (report, _) = run(contract::auth_code::rejection_cases());
    assert_eq!((report.executed(), report.failed()), (7, 7));
    let (report, _) = run(contract::webauthn_state::rejection_cases());
    assert_eq!((report.executed(), report.failed()), (3, 3));
    let (report, _) = run(contract::recovery_flow::rejection_cases());
    assert_eq!((report.executed(), report.failed()), (3, 3));
    let (report, _) = run(contract::recovery_flow::start_race_cases());
    assert_eq!((report.executed(), report.failed()), (5, 5));
    let (report, _) = run(contract::recovery_flow::reissue_revocation_cases());
    assert_eq!((report.executed(), report.failed()), (8, 8));
    let (report, _) = run(contract::recovery_flow::reissue_held_revocation_cases());
    assert_eq!((report.executed(), report.failed()), (3, 3));
}

#[test]
fn pending_authz_table_has_five_cases_and_unknown_is_a_failure() {
    // 保存・取り出しの成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::pending_authz::cases());
    assert_eq!((report.executed(), report.failed(), calls), (5, 5, 5));
}

#[test]
fn session_revocation_race_table_has_three_cases_and_unknown_is_a_failure() {
    // 準備の成否不明（Unknown）を成功に数えない（AUDB-28）。止めの合図を呼ばない実装でもハングしない。
    let (report, calls) = run(contract::session::revocation_race_cases());
    assert_eq!((report.executed(), report.failed(), calls), (3, 3, 3));
}

#[test]
fn auth_code_table_has_three_cases_and_unknown_is_a_failure() {
    // 準備の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::auth_code::cases());
    assert_eq!((report.executed(), report.failed(), calls), (3, 3, 3));
}

#[test]
fn auth_code_session_scope_table_has_two_cases_and_unknown_is_a_failure() {
    // 準備の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::auth_code::session_scope_cases());
    assert_eq!((report.executed(), report.failed(), calls), (2, 2, 2));
}

#[test]
fn auth_code_session_validity_table_has_two_cases_and_unknown_is_a_failure() {
    // 準備の成否不明（Unknown）を成功に数えない（AUDB-28）。止める口が到達しなくてもハングしない。
    let (report, calls) = run(contract::auth_code::session_validity_cases());
    assert_eq!((report.executed(), report.failed(), calls), (2, 2, 2));
}

#[test]
fn auth_code_binding_mismatch_table_has_two_cases_and_unknown_is_a_failure() {
    // 準備の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::auth_code::binding_mismatch_cases());
    assert_eq!((report.executed(), report.failed(), calls), (2, 2, 2));
}

#[test]
fn auth_code_grant_reflection_table_has_one_case_and_unknown_is_a_failure() {
    // 準備の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::auth_code::grant_reflection_cases());
    assert_eq!((report.executed(), report.failed(), calls), (1, 1, 1));
}

#[test]
fn recovery_code_table_has_three_cases_and_unknown_is_a_failure() {
    // 準備の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::recovery_code::cases());
    assert_eq!((report.executed(), report.failed(), calls), (3, 3, 3));
}

#[test]
fn recovery_code_reissue_table_has_four_cases_and_unknown_is_a_failure() {
    // 再発行の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::recovery_code::reissue_cases());
    assert_eq!((report.executed(), report.failed()), (4, 4));
    assert!(calls >= 4);
}

#[test]
fn recovery_code_reissue_condition_table_has_six_cases_and_unknown_is_a_failure() {
    let (report, _) = run(contract::recovery_code::reissue_condition_cases());
    assert_eq!((report.executed(), report.failed()), (6, 6));
}

#[test]
fn outbox_lease_table_has_two_cases_and_unknown_is_a_failure() {
    // 準備の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::revocation::outbox_lease_cases());
    assert_eq!((report.executed(), report.failed(), calls), (2, 2, 2));
}

#[test]
fn audit_append_table_has_two_cases_and_unknown_is_a_failure() {
    // 追記の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::audit::append_cases());
    assert_eq!((report.executed(), report.failed(), calls), (2, 2, 2));
}

#[test]
fn audit_failure_table_has_three_cases_and_unknown_is_a_failure() {
    // 業務の単位の成否不明（Unknown）を成功にも失敗の記録の対象にも数えない（AUDB-28）。
    let (report, calls) = run(contract::audit::failure_cases());
    assert_eq!((report.executed(), report.failed(), calls), (3, 3, 3));
}

#[test]
fn invitation_table_has_seven_cases_and_unknown_is_a_failure() {
    // 準備の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::invitation::cases());
    assert_eq!((report.executed(), report.failed(), calls), (7, 7, 7));
}

#[test]
fn invitation_issue_table_has_twelve_cases_and_unknown_is_a_failure() {
    // 準備の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::invitation::issue::issue_cases());
    assert_eq!((report.executed(), report.failed(), calls), (12, 12, 12));
}

#[test]
fn invitation_issue_contact_table_has_four_cases_and_unknown_is_a_failure() {
    // 準備の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::invitation::issue::issue_contact_cases());
    assert_eq!((report.executed(), report.failed(), calls), (4, 4, 4));
}

#[test]
fn invitation_issue_role_table_has_four_cases_and_unknown_is_a_failure() {
    // 準備の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::invitation::issue::issue_role_cases());
    assert_eq!((report.executed(), report.failed(), calls), (4, 4, 4));
}

#[test]
fn reinvitation_table_has_three_cases_and_unknown_is_a_failure() {
    // 準備の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::invitation::reinvitation_cases());
    assert_eq!((report.executed(), report.failed(), calls), (3, 3, 3));
}

#[test]
fn reinvite_table_has_twelve_cases_and_unknown_is_a_failure() {
    // 準備の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, _) = run(contract::invitation::reinvite::reinvite_cases());
    assert_eq!((report.executed(), report.failed()), (12, 12));
}

#[test]
fn invitation_replay_table_has_four_cases_and_unknown_is_a_failure() {
    // 準備の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::invitation::replay::replay_cases());
    assert_eq!((report.executed(), report.failed(), calls), (4, 4, 4));
}

#[test]
fn invitation_lookup_table_has_five_cases_and_unknown_is_a_failure() {
    // 準備の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::invitation::lookup::lookup_cases());
    assert_eq!((report.executed(), report.failed(), calls), (5, 5, 5));
}

#[test]
fn session_reauthentication_table_has_seven_cases_and_unknown_is_a_failure() {
    // 準備の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::session::reauthentication_cases());
    assert_eq!((report.executed(), report.failed(), calls), (7, 7, 7));
}

#[test]
fn session_revoked_authentication_table_has_three_cases_and_unknown_is_a_failure() {
    // 準備の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::session::revoked_authentication_cases());
    assert_eq!((report.executed(), report.failed(), calls), (3, 3, 3));
}

#[test]
fn session_times_table_has_three_cases_and_unknown_is_a_failure() {
    // 準備の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::session::session_times_cases());
    assert_eq!((report.executed(), report.failed(), calls), (3, 3, 3));
}

#[test]
fn session_idle_table_has_five_cases_and_unknown_is_a_failure() {
    // 準備の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::session::session_idle_cases());
    assert_eq!((report.executed(), report.failed(), calls), (5, 5, 5));
}

#[test]
fn session_touch_table_has_six_cases_and_unknown_is_a_failure() {
    // 準備の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::session::session_touch_cases());
    assert_eq!((report.executed(), report.failed(), calls), (6, 6, 6));
}

#[test]
fn session_list_table_has_six_cases_and_unknown_is_a_failure() {
    // 準備の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::session::session_list_cases());
    assert_eq!((report.executed(), report.failed(), calls), (6, 6, 6));
}

#[test]
fn own_session_revocation_table_has_twelve_cases_and_unknown_is_a_failure() {
    // 未対応・成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::session::own_session_revocation_cases());
    assert_eq!((report.executed(), report.failed(), calls), (12, 12, 12));
}

#[test]
fn own_session_revocation_effect_table_has_three_cases_and_unknown_is_a_failure() {
    // 準備の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::session::own_session_revocation_effect_cases());
    assert_eq!((report.executed(), report.failed(), calls), (3, 3, 3));
}

#[test]
fn session_rotation_table_has_seven_cases_and_unknown_is_a_failure() {
    // 準備と操作の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::session::session_rotation_cases());
    assert_eq!((report.executed(), report.failed(), calls), (7, 7, 7));
}

#[test]
fn session_renewal_table_has_six_cases_and_unknown_is_a_failure() {
    // 準備の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::session::session_renewal_cases());
    assert_eq!((report.executed(), report.failed(), calls), (6, 6, 6));
}

#[test]
fn session_renewal_notice_table_has_two_cases_and_unknown_is_a_failure() {
    // 準備の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::session::session_renewal_notice_cases());
    assert_eq!((report.executed(), report.failed(), calls), (2, 2, 2));
}

#[test]
fn session_renewal_record_table_has_two_cases_and_unknown_is_a_failure() {
    let (report, calls) = run(contract::session::session_renewal_record_cases());
    assert_eq!((report.executed(), report.failed(), calls), (2, 2, 2));
}

#[test]
fn session_write_record_table_has_four_cases_and_unknown_is_a_failure() {
    let (report, calls) = run(contract::session::session_write_record_cases());
    assert_eq!((report.executed(), report.failed(), calls), (4, 4, 4));
}

#[test]
fn recovery_session_condition_table_has_two_cases_and_unknown_is_a_failure() {
    let (report, calls) = run(contract::recovery_flow::session_condition_cases());
    assert_eq!((report.executed(), report.failed(), calls), (2, 2, 2));
}

#[test]
fn recovery_unscoped_session_table_has_one_case_and_unknown_is_a_failure() {
    let (report, calls) = run(contract::recovery_flow::unscoped_session_cases());
    assert_eq!((report.executed(), report.failed(), calls), (1, 1, 1));
}

#[test]
fn session_renewal_count_table_has_two_cases_and_unknown_is_a_failure() {
    // 準備の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::session::session_renewal_count_cases());
    assert_eq!((report.executed(), report.failed(), calls), (2, 2, 2));
}

#[test]
fn session_renewal_token_table_has_three_cases_and_unknown_is_a_failure() {
    // 準備の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::token::session_renewal::session_renewal_token_cases());
    assert_eq!((report.executed(), report.failed(), calls), (3, 3, 3));
}

#[test]
fn session_revoked_token_table_has_three_cases_and_unknown_is_a_failure() {
    // 準備の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) =
        run(contract::token::session_revoked_tokens::session_revoked_token_cases());
    assert_eq!((report.executed(), report.failed(), calls), (3, 3, 3));
}

#[test]
fn revocation_notice_table_has_two_cases_and_unknown_is_a_failure() {
    // 準備の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::revocation::notice::notice_cases());
    assert_eq!((report.executed(), report.failed(), calls), (2, 2, 2));
}

#[test]
fn enrollment_table_has_four_cases_and_unknown_is_a_failure() {
    // 準備・読み取りの成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::enrollment::cases());
    assert_eq!((report.executed(), report.failed(), calls), (4, 4, 4));
}

#[test]
fn grant_tables_have_12_and_2_cases_and_unknown_is_a_failure() {
    // 準備・読み取り・操作の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::enrollment::grant::grant_cases());
    assert_eq!((report.executed(), report.failed(), calls), (12, 12, 12));
    let (report, calls) = run(contract::enrollment::grant::injection::grant_injection_cases());
    assert_eq!((report.executed(), report.failed(), calls), (2, 2, 2));
}

#[test]
fn grant_suite_covers_exactly_the_five_tables() {
    // TASK-609 8/8: 5 つの表の ID の和集合が対応表と過不足なく一致し、重複が無い（AUDB-48・AUDB-6）。
    let mut ids: Vec<&str> = Vec::new();
    ids.extend(
        contract::auth_code::binding_mismatch_cases::<Unit>()
            .iter()
            .map(|c| c.id),
    );
    ids.extend(
        contract::auth_code::grant_reflection_cases::<Unit>()
            .iter()
            .map(|c| c.id),
    );
    ids.extend(
        contract::token::lineage_revocation_cases::<Unit>()
            .iter()
            .map(|c| c.id),
    );
    ids.extend(
        contract::token::session_validity::session_validity_cases::<Unit>()
            .iter()
            .map(|c| c.id),
    );
    ids.extend(
        contract::pending_authz::cases::<Unit>()
            .iter()
            .map(|c| c.id),
    );
    ids.sort_unstable();
    let mut want: Vec<&str> = contract::grant_suite::SUITE
        .iter()
        .map(|(id, _, _)| *id)
        .collect();
    want.sort_unstable();
    assert_eq!(ids, want);
    assert!(ids.windows(2).all(|w| w[0] != w[1]), "duplicate case id");
    for table in contract::grant_suite::TABLES {
        assert!(!contract::grant_suite::ids_of(table).is_empty(), "{table}");
    }
}

#[test]
fn pairwise_id_tables_have_five_cases_and_unknown_is_a_failure() {
    // 保存の成否不明（Unknown）を成功に数えない（AUDB-28）。
    for (table, n) in [
        (contract::pairwise_id::cases(), 3),
        (contract::pairwise_id::use_order::use_order_cases(), 1),
        (contract::pairwise_id::tamper::tamper_cases(), 1),
    ] {
        let (report, calls) = run(table);
        assert_eq!((report.executed(), report.failed(), calls), (n, n, n));
    }
}

#[test]
fn principal_state_table_has_47_cases_and_unknown_is_a_failure() {
    let (report, calls) = run(contract::principal_state::cases());
    assert_eq!((report.executed(), report.failed(), calls), (47, 47, 47));
}

#[test]
fn ledger_tables_have_5_21_13_7_25_6_5_3_and_3_cases_and_unknown_is_a_failure() {
    // 読み取りの成否不明（Unknown）を成功に数えない（AUDB-28）。
    let (report, calls) = run(contract::tombstone_ledger::cases());
    assert_eq!((report.executed(), report.failed(), calls), (5, 5, 5));
    let (report, calls) = run(contract::ledger_application::cases());
    assert_eq!((report.executed(), report.failed(), calls), (21, 21, 21));
    let (report, calls) = run(contract::ledger_backed::cases());
    assert_eq!((report.executed(), report.failed(), calls), (13, 13, 13));
    let (report, calls) = run(contract::ledger_backed::effects::effect_cases());
    assert_eq!((report.executed(), report.failed(), calls), (7, 7, 7));
    let (report, calls) = run(contract::ledger_backed::lineages::lineage_cases());
    assert_eq!((report.executed(), report.failed(), calls), (25, 25, 25));
    let (report, calls) = run(contract::ledger_effects::cases());
    assert_eq!((report.executed(), report.failed(), calls), (6, 6, 6));
    let (report, calls) = run(contract::ledger_invitations::cases());
    assert_eq!((report.executed(), report.failed(), calls), (5, 5, 5));
    let (report, calls) = run(contract::ledger_settlement::cases());
    assert_eq!((report.executed(), report.failed(), calls), (3, 3, 3));
    let (report, calls) = run(contract::ledger_raw_records::cases());
    assert_eq!((report.executed(), report.failed(), calls), (3, 3, 3));
}

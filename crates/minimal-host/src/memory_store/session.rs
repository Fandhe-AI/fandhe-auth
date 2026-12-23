//! セッション・トークン・失効・発行の領域。中身があるのは refresh の回転と冪等な発行で、
//! ほかの必須の操作は `Err(StoreError::Unknown)`。

use std::num::NonZeroU32;

use fandhe_auth_core::db_contract::{
    AgentRegistrationRevocation, AuthenticatedSession, CredentialRevocation, IssuanceOutcome,
    IssuanceRequestId, IssuanceStore, IssuedClientId, LeasedOutboxNotice, NewIssuance,
    OutboxEntryId, OutboxSenderId, PresentedSession, PrincipalId, PrincipalRevocation,
    PrincipalSessionSummary, PrincipalSessionsRevocation, Recorded, RefreshLineageRevocation,
    RefreshRotation, RefreshRotationOutcome, RevocationStore, SessionAuthentication, SessionId,
    SessionOriginRevocation, SessionReauthentication, SessionRevocation, SessionScopeAssignment,
    SessionStore, StoreError, TokenStore,
};

use super::MemoryStore;

// TODO(#5207): 認証・延長・失効と、失効の即時の可視性を入れる。
// TODO(#5201): 再認証とスコープの記録（状態と記録の同じ単位）を入れる。担当の段は未定。
impl SessionStore for MemoryStore {
    async fn authenticate_session(
        &self,
        _: &PresentedSession,
        _: i64,
    ) -> Result<Option<AuthenticatedSession>, StoreError> {
        Err(StoreError::Unknown)
    }

    async fn touch_session(&self, _: &SessionId, _: i64) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }

    async fn revoke_session(&self, _: Recorded<SessionRevocation>) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }

    async fn revoke_sessions_by_connection(
        &self,
        _: Recorded<SessionOriginRevocation>,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }

    async fn record_session_reauthentication(
        &self,
        _: Recorded<SessionReauthentication>,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }

    async fn session_authentication(
        &self,
        _: &SessionId,
        _: i64,
    ) -> Result<Option<SessionAuthentication>, StoreError> {
        Err(StoreError::Unknown)
    }

    async fn assign_session_scope(
        &self,
        _: Recorded<SessionScopeAssignment>,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }

    async fn list_principal_sessions(
        &self,
        _: &PrincipalId,
        _: Option<&SessionId>,
        _: i64,
    ) -> Result<Vec<PrincipalSessionSummary>, StoreError> {
        Err(StoreError::Unknown)
    }
}

// TODO(#5207): 系列 1 本の失効を入れる。
impl TokenStore for MemoryStore {
    async fn rotate_refresh(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> Result<RefreshRotationOutcome, StoreError> {
        self.rotate(rotation, None)
    }

    async fn revoke_refresh_lineage(
        &self,
        _: Recorded<RefreshLineageRevocation>,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }
}

// TODO(#5207): 失効と通知・outbox の貸出を入れる。
impl RevocationStore for MemoryStore {
    async fn lease_outbox_notice(
        &self,
        _: &OutboxSenderId,
        _: i64,
        _: NonZeroU32,
    ) -> Result<Option<LeasedOutboxNotice>, StoreError> {
        Err(StoreError::Unknown)
    }

    async fn complete_outbox_notice(&self, _: &OutboxEntryId, _: i64) -> Result<bool, StoreError> {
        Err(StoreError::Unknown)
    }

    async fn revoke_session_with_notice(
        &self,
        _: Recorded<SessionRevocation>,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }

    async fn revoke_principal_with_notice(
        &self,
        _: Recorded<PrincipalRevocation>,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }

    async fn revoke_principal_sessions_with_notice(
        &self,
        _: Recorded<PrincipalSessionsRevocation>,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }

    async fn revoke_credential_with_notice(
        &self,
        _: Recorded<CredentialRevocation>,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }

    async fn revoke_agent_registration_with_notice(
        &self,
        _: Recorded<AgentRegistrationRevocation>,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }
}

impl IssuanceStore for MemoryStore {
    async fn issue_with_request_id(
        &self,
        issuance: &NewIssuance,
    ) -> Result<IssuanceOutcome, StoreError> {
        self.put_issuance(issuance, None)
    }

    async fn issuance_exists(&self, id: &IssuanceRequestId) -> Result<bool, StoreError> {
        self.has_issuance(id)
    }

    async fn issued_clients_of_principal(
        &self,
        principal: &PrincipalId,
    ) -> Result<Vec<IssuedClientId>, StoreError> {
        self.clients_of(principal)
    }
}

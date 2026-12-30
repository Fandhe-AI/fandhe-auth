//! `suite::session` の入口をメモリの保存先に流す（`LIB-6`・`LIB-11`）。
//!
//! 再認証の表はスコープ未保存のセッションを前提にする（`suite` の冒頭）ので、準備の口だけを差し替えた包みで流す。
//! 期待は緩めない（`AUDB-6`）。同じプロセスの中の〔モック〕の結果で、確定に数えない（`ACPT-7`）。

use std::num::NonZeroU32;

use fandhe_auth_core::db_contract::{
    AgentRegistrationRevocation, AuthenticatedSession, CredentialRevocation, LeasedOutboxNotice,
    OutboxEntryId, OutboxSenderId, OwnSessionRevocation, OwnSessionRevoked, PresentedSession,
    PrincipalId, PrincipalRevocation, PrincipalSessionSummary, PrincipalSessionsRevocation,
    Recorded, RevocationStore, SessionAuthentication, SessionId, SessionOrigin,
    SessionOriginRevocation, SessionReauthentication, SessionRecord, SessionRenewal,
    SessionRevocation, SessionScopeAssignment, SessionStore, SessionTouchInterval,
    SessionTouchOutcome, SessionValueHash, StoreError,
};
use fandhe_auth_db_tests::contract::session;
use fandhe_auth_db_tests::suite;

use super::MemoryStore;
use super::contract_tests::{block_on, run_table_with};
use super::session::SessionRow;
use fandhe_auth_db_tests::contract::acting_change::{InterleavedOperation, InterleavedOutcome};

/// 再認証の表の前提を満たす包み。差し替えるのは、スコープを保存せずに行を置く `SessionExpirySeed` だけで、
/// ほかの操作は全て [`MemoryStore`] へそのまま渡す。
struct Unscoped(MemoryStore);

impl session::SessionExpirySeed for Unscoped {
    async fn seed_session_with_expiry(
        &self,
        id: &SessionId,
        created_at_ms: i64,
        auth_time_ms: i64,
        expires_at_ms: i64,
    ) -> Result<(), StoreError> {
        let row = SessionRow {
            auth_time_ms: Some(auth_time_ms),
            ..SessionRow::seeded(None, created_at_ms, expires_at_ms)
        };
        self.0.put_row(id, row)
    }
}

impl session::SessionRecoveryScopeSeed for Unscoped {
    async fn seed_recovery_scope(&self, id: &SessionId) -> Result<(), StoreError> {
        self.0.seed_recovery_scope(id).await
    }
}

impl SessionStore for Unscoped {
    async fn insert_session(&self, record: Recorded<SessionRecord>) -> Result<(), StoreError> {
        self.0.insert_session(record).await
    }

    async fn rotate_session_with_notice(
        &self,
        presented: &PresentedSession,
        record: Recorded<SessionRecord>,
    ) -> Result<(), StoreError> {
        SessionStore::rotate_session_with_notice(&self.0, presented, record).await
    }

    async fn renew_session_value(
        &self,
        presented: &PresentedSession,
        renewal: Recorded<SessionRenewal>,
    ) -> Result<(), StoreError> {
        SessionStore::renew_session_value(&self.0, presented, renewal).await
    }

    async fn authenticate_session(
        &self,
        presented: &PresentedSession,
        now_ms: i64,
    ) -> Result<Option<AuthenticatedSession>, StoreError> {
        self.0.authenticate_session(presented, now_ms).await
    }

    async fn touch_session(
        &self,
        id: &SessionId,
        now_ms: i64,
        interval: SessionTouchInterval,
    ) -> Result<SessionTouchOutcome, StoreError> {
        self.0.touch_session(id, now_ms, interval).await
    }

    async fn revoke_session(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> Result<(), StoreError> {
        self.0.revoke_session(revocation).await
    }

    async fn revoke_sessions_by_connection(
        &self,
        revocation: Recorded<SessionOriginRevocation>,
    ) -> Result<(), StoreError> {
        self.0.revoke_sessions_by_connection(revocation).await
    }

    async fn record_session_reauthentication(
        &self,
        reauthentication: Recorded<SessionReauthentication>,
    ) -> Result<(), StoreError> {
        self.0
            .record_session_reauthentication(reauthentication)
            .await
    }

    async fn session_authentication(
        &self,
        id: &SessionId,
        now_ms: i64,
    ) -> Result<Option<SessionAuthentication>, StoreError> {
        self.0.session_authentication(id, now_ms).await
    }

    async fn assign_session_scope(
        &self,
        assignment: Recorded<SessionScopeAssignment>,
    ) -> Result<(), StoreError> {
        self.0.assign_session_scope(assignment).await
    }

    async fn list_principal_sessions(
        &self,
        principal: &PrincipalId,
        current: Option<&SessionId>,
        now_ms: i64,
    ) -> Result<Vec<PrincipalSessionSummary>, StoreError> {
        self.0
            .list_principal_sessions(principal, current, now_ms)
            .await
    }
}

impl RevocationStore for Unscoped {
    async fn lease_outbox_notice(
        &self,
        sender: &OutboxSenderId,
        now_ms: i64,
        lease_ms: NonZeroU32,
    ) -> Result<Option<LeasedOutboxNotice>, StoreError> {
        RevocationStore::lease_outbox_notice(&self.0, sender, now_ms, lease_ms).await
    }

    async fn complete_outbox_notice(
        &self,
        entry_id: &OutboxEntryId,
        now_ms: i64,
    ) -> Result<bool, StoreError> {
        RevocationStore::complete_outbox_notice(&self.0, entry_id, now_ms).await
    }

    async fn revoke_session_with_notice(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> Result<(), StoreError> {
        RevocationStore::revoke_session_with_notice(&self.0, revocation).await
    }

    async fn revoke_principal_with_notice(
        &self,
        revocation: Recorded<PrincipalRevocation>,
    ) -> Result<(), StoreError> {
        RevocationStore::revoke_principal_with_notice(&self.0, revocation).await
    }

    async fn revoke_principal_sessions_with_notice(
        &self,
        revocation: Recorded<PrincipalSessionsRevocation>,
    ) -> Result<(), StoreError> {
        RevocationStore::revoke_principal_sessions_with_notice(&self.0, revocation).await
    }

    async fn revoke_own_session_with_notice(
        &self,
        revocation: Recorded<OwnSessionRevocation>,
    ) -> Result<OwnSessionRevoked, StoreError> {
        RevocationStore::revoke_own_session_with_notice(&self.0, revocation).await
    }

    async fn revoke_credential_with_notice(
        &self,
        revocation: Recorded<CredentialRevocation>,
    ) -> Result<(), StoreError> {
        RevocationStore::revoke_credential_with_notice(&self.0, revocation).await
    }

    async fn revoke_agent_registration_with_notice(
        &self,
        revocation: Recorded<AgentRegistrationRevocation>,
    ) -> Result<(), StoreError> {
        RevocationStore::revoke_agent_registration_with_notice(&self.0, revocation).await
    }
}

impl session::OwnRevocationInterleavedChange for Unscoped {
    async fn revoke_own_session_with_interleaved_change<'a>(
        &'a self,
        revocation: Recorded<OwnSessionRevocation>,
        change: InterleavedOperation<'a>,
    ) -> Result<InterleavedOutcome<OwnSessionRevoked>, StoreError> {
        self.0
            .revoke_own_session_with_interleaved_change(revocation, change)
            .await
    }
}

impl session::SessionSeed for Unscoped {
    async fn seed_session(
        &self,
        id: &SessionId,
        principal: &PrincipalId,
        origin: &SessionOrigin,
    ) -> Result<(), StoreError> {
        session::SessionSeed::seed_session(&self.0, id, principal, origin).await
    }
}

impl session::SessionLineageSeed for Unscoped {
    async fn seed_lineage_credential(&self, session: &SessionId) -> Result<(), StoreError> {
        session::SessionLineageSeed::seed_lineage_credential(&self.0, session).await
    }

    async fn lineage_credential_revoked(&self, session: &SessionId) -> Result<bool, StoreError> {
        session::SessionLineageSeed::lineage_credential_revoked(&self.0, session).await
    }
}

impl session::SessionPresentedSeed for Unscoped {
    async fn seed_presented_session(
        &self,
        presented: &PresentedSession,
        principal: &PrincipalId,
        created_at_ms: i64,
        auth_time_ms: i64,
        expires_at_ms: i64,
    ) -> Result<(), StoreError> {
        session::SessionPresentedSeed::seed_presented_session(
            &self.0,
            presented,
            principal,
            created_at_ms,
            auth_time_ms,
            expires_at_ms,
        )
        .await
    }
}

impl session::SessionPausedTouch for Unscoped {
    async fn touch_session_paused(
        &self,
        id: &SessionId,
        now_ms: i64,
        interval: SessionTouchInterval,
        pause: &session::TouchPause,
    ) -> Result<SessionTouchOutcome, StoreError> {
        session::SessionPausedTouch::touch_session_paused(&self.0, id, now_ms, interval, pause)
            .await
    }
}

impl session::SessionValueHashSource for Unscoped {
    fn session_value_hash(&self, presented: &PresentedSession) -> SessionValueHash {
        session::SessionValueHashSource::session_value_hash(&self.0, presented)
    }
}

impl session::SessionStateReadBack for Unscoped {
    async fn session_states(
        &self,
        principal: &PrincipalId,
    ) -> Result<Vec<session::SessionStateSnapshot>, StoreError> {
        session::SessionStateReadBack::session_states(&self.0, principal).await
    }
}

impl session::SessionNoticeTargetSeed for Unscoped {
    async fn seed_notice_target(&self, session: &SessionId) -> Result<(), StoreError> {
        session::SessionNoticeTargetSeed::seed_notice_target(&self.0, session).await
    }
}

impl session::SessionRevocationReadBack for Unscoped {
    async fn revocation_effects(
        &self,
        sessions: &[SessionId],
        at_ms: i64,
    ) -> Result<session::SessionRevocationEffects, StoreError> {
        session::SessionRevocationReadBack::revocation_effects(&self.0, sessions, at_ms).await
    }
}

impl session::SessionReauthRecordReadBack for Unscoped {
    async fn reauthentication_records(&self, at_ms: i64) -> Result<usize, StoreError> {
        session::SessionReauthRecordReadBack::reauthentication_records(&self.0, at_ms).await
    }
}

impl session::SessionIssuanceReadBack for Unscoped {
    async fn issuance_records(&self, at_ms: i64) -> Result<usize, StoreError> {
        session::SessionIssuanceReadBack::issuance_records(&self.0, at_ms).await
    }
}

impl session::SessionRecordFailure for Unscoped {
    async fn insert_session_failing_record(
        &self,
        record: Recorded<SessionRecord>,
    ) -> Result<(), StoreError> {
        session::SessionRecordFailure::insert_session_failing_record(&self.0, record).await
    }

    async fn assign_session_scope_failing_record(
        &self,
        assignment: Recorded<SessionScopeAssignment>,
    ) -> Result<(), StoreError> {
        session::SessionRecordFailure::assign_session_scope_failing_record(&self.0, assignment)
            .await
    }
}

impl session::SessionInterruptedRotate for Unscoped {
    async fn rotate_session_with_notice_interrupted(
        &self,
        presented: &PresentedSession,
        record: Recorded<SessionRecord>,
        at: session::SessionRotateInjection,
    ) -> Result<(), StoreError> {
        session::SessionInterruptedRotate::rotate_session_with_notice_interrupted(
            &self.0, presented, record, at,
        )
        .await
    }
}

#[test]
fn session() {
    block_on(suite::session("memory", || Unscoped(MemoryStore::new())));
}

#[test]
fn audb_49_reauthentication() {
    run_table_with(
        || Unscoped(MemoryStore::new()),
        session::reauthentication_cases(),
    );
}

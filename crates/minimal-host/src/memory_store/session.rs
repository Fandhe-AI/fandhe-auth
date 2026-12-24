//! セッション・トークン・失効・発行の領域の契約の口。失効の本体は revocation.rs。
//!
//! - 参照は毎回 1 回のロックで状態を読み、結果を持ち越さない（`SESS-9`）。
//! - 識別子は提示値の SHA-256 の 16 進で、値との関係は仮置き（未定。`TASK-213`・`TASK-504`）。
//! - 再認証の記録は未実装で `Err(StoreError::Unknown)`。
//! - トークンの持ち主になれるのは、スコープに通常を保存したセッションだけ（`SESS-40`・`LIFE-29`）。

use std::num::NonZeroU32;

use fandhe_auth_core::db_contract::{
    AgentRegistrationRevocation, AuthenticatedSession, ChangeKind, CredentialRevocation,
    IssuanceOutcome, IssuanceRequestId, IssuanceStore, IssuedClientId, LeasedOutboxNotice,
    NewIssuance, OutboxEntryId, OutboxSenderId, PresentedSession, PrincipalId, PrincipalRevocation,
    PrincipalSessionSummary, PrincipalSessionsRevocation, Recorded, RefreshLineageRevocation,
    RefreshRotation, RefreshRotationOutcome, Rejection, RevocationStore, SessionAuthentication,
    SessionId, SessionOrigin, SessionOriginRevocation, SessionReauthentication, SessionRecord,
    SessionRevocation, SessionScope, SessionScopeAssignment, SessionStore, StoreError, TokenStore,
};

use super::digest::{Digest, session_id_of, sha256, sha256_session, sha256_value_hash};
use super::records::{Target, check_kinds};
use super::revocation::record_change;
use super::{MemoryStore, rejected};

/// 認証セッションの行。復旧セッションもスコープで区別して同じ表に置き、失効を同じく受ける。
#[derive(Clone)]
pub(super) struct SessionRow {
    /// 本人を持たない行は試験の準備で置いたもの。認証では引けない。
    pub(super) principal: Option<PrincipalId>,
    pub(super) lineage_id: Option<Vec<u8>>,
    pub(super) origin: SessionOrigin,
    pub(super) scope: Option<SessionScope>,
    pub(super) created_at_ms: i64,
    pub(super) auth_time_ms: i64,
    pub(super) last_active_at_ms: i64,
    pub(super) expires_at_ms: i64,
    pub(super) revoked_at_ms: Option<i64>,
    /// トークンを交換したクライアント（失効の通知の宛先）。
    pub(super) clients: Vec<Vec<u8>>,
}

impl SessionRow {
    /// ログイン直後の行。
    pub(super) fn new(principal: Option<PrincipalId>, at_ms: i64, expires_at_ms: i64) -> Self {
        Self {
            principal,
            lineage_id: None,
            origin: SessionOrigin::OtherMethod,
            scope: None,
            created_at_ms: at_ms,
            auth_time_ms: at_ms,
            last_active_at_ms: at_ms,
            expires_at_ms,
            revoked_at_ms: None,
            clients: Vec::new(),
        }
    }

    /// 未失効かつ期限内（`now_ms == expires_at` は期限切れ。`AUDB-16`）。
    pub(super) fn valid(&self, now_ms: i64) -> bool {
        self.revoked_at_ms.is_none() && now_ms < self.expires_at_ms
    }

    /// トークンの持ち主になれるか。通常のスコープを保存した行だけがなる。
    ///
    /// 復旧セッションと、スコープ未保存の行はならない（`LIFE-29`。未保存を制限なしと読まない）。
    pub(super) fn serves_tokens(&self, now_ms: i64) -> bool {
        self.valid(now_ms) && self.scope == Some(SessionScope::Standard)
    }

    /// 失効の印を立てる。最初の時刻を保つ。
    pub(super) fn end(&mut self, at_ms: i64) {
        self.revoked_at_ms.get_or_insert(at_ms);
    }
}

impl MemoryStore {
    /// 行と記録を同じ単位で保存する。値のハッシュか系譜 ID の重複は `AlreadyRegistered`。
    fn put_session(&self, record: Recorded<SessionRecord>) -> Result<(), StoreError> {
        let (record, records) = record.into_parts();
        let kinds = check_kinds(&records, &[ChangeKind::Issuance])?;
        let key = sha256_value_hash(record.value_hash())?;
        let lineage = record.lineage().as_bytes();
        let row = SessionRow {
            lineage_id: Some(lineage.to_vec()),
            auth_time_ms: record.auth_time_ms(),
            last_active_at_ms: record.last_active_at_ms(),
            revoked_at_ms: record.revoked_at_ms(),
            ..SessionRow::new(
                Some(record.principal().clone()),
                record.created_at_ms(),
                record.expires_at_ms(),
            )
        };
        self.atomically(|s| {
            let taken = s.sessions.contains_key(&key)
                || s.sessions
                    .values()
                    .any(|r| r.lineage_id.as_deref() == Some(lineage));
            if taken {
                return Err(rejected(Rejection::AlreadyRegistered));
            }
            s.sessions.insert(key, row);
            record_change(s, &Target::Session(key), &kinds, record.created_at_ms());
            Ok(())
        })
    }

    /// 未保存の有効な行にだけスコープと記録を同じ単位で書く。上書きしない（`LIFE-29`）。
    fn put_session_scope(
        &self,
        assignment: Recorded<SessionScopeAssignment>,
    ) -> Result<(), StoreError> {
        let (assignment, records) = assignment.into_parts();
        let kinds = check_kinds(&records, &[ChangeKind::Issuance])?;
        let key = sha256_session(assignment.id());
        self.atomically(|s| {
            let row = s
                .sessions
                .get_mut(&key)
                .filter(|r| r.valid(assignment.at_ms()))
                .ok_or_else(|| rejected(Rejection::Expired))?;
            if row.scope.is_some() {
                return Err(rejected(Rejection::AlreadyRegistered));
            }
            row.scope = Some(assignment.scope());
            record_change(s, &Target::Session(key), &kinds, assignment.at_ms());
            Ok(())
        })
    }

    /// 提示値の識別子と行の鍵。
    fn presented_key(presented: &PresentedSession) -> Result<(SessionId, Digest), StoreError> {
        let id = session_id_of(sha256(presented.secret())).ok_or(StoreError::Unknown)?;
        let key = sha256_session(&id);
        Ok((id, key))
    }
}

impl SessionStore for MemoryStore {
    async fn insert_session(&self, record: Recorded<SessionRecord>) -> Result<(), StoreError> {
        self.put_session(record)
    }

    async fn authenticate_session(
        &self,
        presented: &PresentedSession,
        now_ms: i64,
    ) -> Result<Option<AuthenticatedSession>, StoreError> {
        let (id, key) = Self::presented_key(presented)?;
        let principal = self
            .lock()?
            .sessions
            .get(&key)
            .filter(|r| r.valid(now_ms))
            .and_then(|r| r.principal.clone());
        Ok(principal.map(|p| AuthenticatedSession::new(id, p)))
    }

    /// 条件の確認と更新を同じロックで行い、`last_active_at` だけを書く（`AUDB-21`）。
    async fn touch_session(&self, id: &SessionId, now_ms: i64) -> Result<(), StoreError> {
        let key = sha256_session(id);
        let mut state = self.lock()?;
        let row = state
            .sessions
            .get_mut(&key)
            .filter(|r| r.valid(now_ms))
            .ok_or_else(|| rejected(Rejection::Expired))?;
        row.last_active_at_ms = row.last_active_at_ms.max(now_ms);
        Ok(())
    }

    async fn revoke_session(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> Result<(), StoreError> {
        self.end_session(revocation, false, None)
    }

    async fn revoke_sessions_by_connection(
        &self,
        revocation: Recorded<SessionOriginRevocation>,
    ) -> Result<(), StoreError> {
        self.end_connection_sessions(revocation)
    }

    // TODO(#5201): 再認証の記録（状態と記録の同じ単位）を入れる。担当の段は未定。
    async fn record_session_reauthentication(
        &self,
        _: Recorded<SessionReauthentication>,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }

    async fn session_authentication(
        &self,
        id: &SessionId,
        now_ms: i64,
    ) -> Result<Option<SessionAuthentication>, StoreError> {
        let key = sha256_session(id);
        Ok(self
            .lock()?
            .sessions
            .get(&key)
            .filter(|r| r.valid(now_ms))
            .map(|r| SessionAuthentication::new(r.auth_time_ms, r.scope)))
    }

    async fn assign_session_scope(
        &self,
        assignment: Recorded<SessionScopeAssignment>,
    ) -> Result<(), StoreError> {
        self.put_session_scope(assignment)
    }

    async fn list_principal_sessions(
        &self,
        principal: &PrincipalId,
        current: Option<&SessionId>,
        now_ms: i64,
    ) -> Result<Vec<PrincipalSessionSummary>, StoreError> {
        let current = current.map(sha256_session);
        let state = self.lock()?;
        Ok(state
            .sessions
            .iter()
            .filter(|(_, r)| r.principal.as_ref() == Some(principal) && r.valid(now_ms))
            .map(|(key, r)| {
                PrincipalSessionSummary::new(
                    r.created_at_ms,
                    r.auth_time_ms,
                    r.last_active_at_ms,
                    r.expires_at_ms,
                    current == Some(*key),
                )
            })
            .collect())
    }
}

impl TokenStore for MemoryStore {
    async fn rotate_refresh(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> Result<RefreshRotationOutcome, StoreError> {
        self.rotate(rotation, None)
    }

    async fn revoke_refresh_lineage(
        &self,
        revocation: Recorded<RefreshLineageRevocation>,
    ) -> Result<(), StoreError> {
        self.end_presented_lineage(revocation)
    }
}

impl RevocationStore for MemoryStore {
    async fn lease_outbox_notice(
        &self,
        sender: &OutboxSenderId,
        now_ms: i64,
        lease_ms: NonZeroU32,
    ) -> Result<Option<LeasedOutboxNotice>, StoreError> {
        self.lease_notice(sender, now_ms, lease_ms)
    }

    async fn complete_outbox_notice(
        &self,
        entry_id: &OutboxEntryId,
        now_ms: i64,
    ) -> Result<bool, StoreError> {
        self.finish_notice(entry_id, now_ms)
    }

    async fn revoke_session_with_notice(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> Result<(), StoreError> {
        self.end_session(revocation, true, None)
    }

    async fn revoke_principal_with_notice(
        &self,
        revocation: Recorded<PrincipalRevocation>,
    ) -> Result<(), StoreError> {
        self.end_principal(revocation, None)
    }

    async fn revoke_principal_sessions_with_notice(
        &self,
        revocation: Recorded<PrincipalSessionsRevocation>,
    ) -> Result<(), StoreError> {
        self.end_principal_sessions(revocation, None)
    }

    async fn revoke_credential_with_notice(
        &self,
        revocation: Recorded<CredentialRevocation>,
    ) -> Result<(), StoreError> {
        self.end_credential(revocation, None)
    }

    async fn revoke_agent_registration_with_notice(
        &self,
        revocation: Recorded<AgentRegistrationRevocation>,
    ) -> Result<(), StoreError> {
        self.end_agent(revocation, None)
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

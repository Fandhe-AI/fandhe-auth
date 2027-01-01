//! 失効の 5 口と送信 outbox の契約テスト（`AUDB-22`・`AUDB-47`・`AUDB-62`）。

use fandhe_auth_core::db_contract::{
    ActingSessionAfter, ActingSessionCondition, AgentRegistrationRevocation, AuthenticatedSession,
    ChangeKind, CredentialId, CredentialRevocation, LedgerActor, LedgerChange, LedgerId,
    LedgerRecord, LedgerSeq, OutboxEntryId, OutboxJti, PrincipalId, PrincipalRevocation,
    PrincipalSessionsRevocation, Recorded, RevocationStore, SessionId, SessionRevocation,
    SessionScope, StoreError,
};
use fandhe_auth_db_tests::contract::revocation::{
    self, credential_delete, notice, principal_injection, principal_notice, principal_scope,
};
use fandhe_auth_db_tests::contract::session::ActingSessionSeed;
use fandhe_auth_db_tests::suite;

use super::contract_identity_tests::seed_enrolled;
use super::contract_session_tests::is_operation;
use super::contract_tests::block_on;
use super::credential::add_credential;
use super::digest::{sha256, sha256_session};
use super::outbox::{NoticeRow, NoticeTarget};
use super::refresh::{LineageOwner, add_lineage};
use super::revocation::{AgentRow, RevocationInjection};
use super::session::SessionRow;
use super::{MemoryStore, State};

/// 試験の系列の発行先。
fn client() -> fandhe_auth_core::db_contract::AuthCodeClientId {
    fandhe_auth_core::db_contract::AuthCodeClientId::new(b"host-client".to_vec()).unwrap()
}

impl revocation::OutboxNoticeSeed for MemoryStore {
    async fn seed_outbox_notice(
        &self,
        entry_id: &OutboxEntryId,
        jti: &OutboxJti,
    ) -> Result<(), StoreError> {
        // 件数が多いので、状態を写さずにその場で足す。
        self.lock()?.notices.push(NoticeRow {
            entry_id: entry_id.clone(),
            jti: jti.clone(),
            target: None,
            lease: None,
            completed_at_ms: None,
        });
        Ok(())
    }
}

fn notices_to(state: &State, wanted: impl Fn(&NoticeTarget) -> bool) -> usize {
    state
        .notices
        .iter()
        .filter(|n| n.target.as_ref().is_some_and(&wanted))
        .count()
}

impl notice::RevocationNoticeSeed for MemoryStore {
    async fn seed_notice_fixture(&self, fx: &notice::NoticeFixture) -> Result<(), StoreError> {
        self.atomically(|s| {
            for (session, client) in fx.sessions().iter().zip(fx.client_ids()) {
                let row = SessionRow {
                    clients: vec![client.clone()],
                    scope: Some(SessionScope::Standard),
                    ..SessionRow::seeded(Some(fx.principal().clone()), fx.at_ms(), i64::MAX)
                };
                s.sessions.insert(sha256_session(session), row);
            }
            seed_enrolled(s, fx.principal(), fx.credential())?;
            let agent = AgentRow {
                principal: fx.principal().clone(),
                revoked_at_ms: None,
            };
            s.agents.insert(fx.agent().clone(), agent);
            Ok(())
        })
    }
}

fn point(at: notice::RevokeInjection) -> RevocationInjection {
    match at {
        notice::RevokeInjection::AfterRevoke => RevocationInjection::AfterLineageRecords,
        notice::RevokeInjection::AfterNotice => RevocationInjection::AfterNotice,
        notice::RevokeInjection::BeforeCommit => RevocationInjection::BeforeCommit,
    }
}

impl notice::RevocationInterruptedRevoke for MemoryStore {
    async fn revoke_session_with_notice_interrupted(
        &self,
        revocation: Recorded<SessionRevocation>,
        at: notice::RevokeInjection,
    ) -> Result<(), StoreError> {
        self.end_session(revocation, true, Some(point(at)))
    }

    async fn revoke_principal_with_notice_interrupted(
        &self,
        revocation: Recorded<PrincipalRevocation>,
        at: notice::RevokeInjection,
    ) -> Result<(), StoreError> {
        self.end_principal(revocation, Some(point(at)))
    }

    async fn revoke_credential_with_notice_interrupted(
        &self,
        revocation: Recorded<CredentialRevocation>,
        at: notice::RevokeInjection,
    ) -> Result<(), StoreError> {
        self.end_credential(revocation, Some(point(at)))
    }

    async fn revoke_agent_registration_with_notice_interrupted(
        &self,
        revocation: Recorded<AgentRegistrationRevocation>,
        at: notice::RevokeInjection,
    ) -> Result<(), StoreError> {
        self.end_agent(revocation, Some(point(at)))
    }
}

impl notice::RevocationNoticeReadBack for MemoryStore {
    async fn count_revocation_effects(
        &self,
        fx: &notice::NoticeFixture,
    ) -> Result<notice::RevocationEffects, StoreError> {
        let keys: Vec<_> = fx.sessions().iter().map(sha256_session).collect();
        let state = self.lock()?;
        let credentials_revoked = state
            .credentials
            .iter()
            .filter(|c| c.principal == *fx.principal() && c.revoked_at_ms.is_some())
            .count();
        let related = |t: &super::records::Target| {
            use super::records::Target as T;
            match t {
                T::Session(k) => keys.contains(k),
                T::Principal(p) => p == fx.principal(),
                T::Credential(c) => c == fx.credential(),
                T::Agent(a) => a == fx.agent(),
                _ => false,
            }
        };
        Ok(notice::RevocationEffects {
            sessions_revoked: keys
                .iter()
                .filter(|k| {
                    state
                        .sessions
                        .get(k)
                        .is_some_and(|r| r.revoked_at_ms.is_some())
                })
                .count(),
            credentials_revoked,
            agents_revoked: usize::from(
                state
                    .agents
                    .get(fx.agent())
                    .is_some_and(|a| a.revoked_at_ms.is_some()),
            ),
            notices: notices_to(&state, |t| match t {
                NoticeTarget::SessionClient(k, _) => keys.contains(k),
                NoticeTarget::Agent(a) => a == fx.agent(),
                _ => false,
            }),
            records: state
                .changes
                .iter()
                .filter(|c| c.kind == ChangeKind::Revocation && related(&c.target))
                .count(),
        })
    }
}

impl principal_scope::PrincipalScopeSeed for MemoryStore {
    async fn seed_principal_scope(
        &self,
        fx: &principal_scope::PrincipalScopeFixture,
    ) -> Result<(), StoreError> {
        self.atomically(|s| {
            for who in 0..2 {
                let principal = fx.principal(who);
                seed_enrolled(s, principal, fx.credential(who))?;
                let agent = AgentRow {
                    principal: principal.clone(),
                    revoked_at_ms: None,
                };
                s.agents.insert(fx.agent(who).clone(), agent);
                let mut owners = Vec::new();
                for session in fx.sessions(who) {
                    let key = sha256_session(session);
                    let row = SessionRow {
                        scope: Some(SessionScope::Standard),
                        // 他の端末の失効は残す行の無操作の期限を見るので、操作の時刻の直前に作る。
                        ..SessionRow::new(Some(principal.clone()), fx.at_ms() - 60_000, i64::MAX)
                    };
                    s.sessions.insert(key, row);
                    owners.push(LineageOwner::Session(key));
                }
                owners.push(LineageOwner::Agent(fx.agent(who).clone()));
                for (slot, owner) in owners.into_iter().enumerate() {
                    let first = fx.new_refresh(who, slot).ok_or(StoreError::Unknown)?;
                    add_lineage(s, owner, client(), &first)?;
                }
            }
            Ok(())
        })
    }

    async fn revoke_session_mark_only(
        &self,
        fx: &principal_scope::PrincipalScopeFixture,
        who: usize,
        slot: usize,
        at_ms: i64,
    ) -> Result<(), StoreError> {
        let key = sha256_session(&fx.sessions(who)[slot]);
        self.atomically(|s| {
            s.sessions
                .get_mut(&key)
                .ok_or(StoreError::Unknown)?
                .end(at_ms);
            Ok(())
        })
    }
}

/// 本人の系列 `slot` の番号。系列そのものを引き、持ち主の状態からは導かない。
fn lineage_of(
    state: &State,
    fx: &principal_scope::PrincipalScopeFixture,
    who: usize,
    slot: usize,
) -> Result<u64, StoreError> {
    let first = fx.new_refresh(who, slot).ok_or(StoreError::Unknown)?;
    state
        .refreshes
        .get(&sha256(first.secret()))
        .map(|r| r.lineage)
        .ok_or(StoreError::Unknown)
}

impl principal_scope::PrincipalScopeReadBack for MemoryStore {
    async fn read_principal_scope(
        &self,
        fx: &principal_scope::PrincipalScopeFixture,
    ) -> Result<principal_scope::PrincipalScopeState, StoreError> {
        let state = self.lock()?;
        let mut out = principal_scope::PrincipalScopeState::default();
        for (who, marks) in out.who.iter_mut().enumerate() {
            let lineage_revoked = |slot| {
                let id = lineage_of(&state, fx, who, slot)?;
                state
                    .lineages
                    .get(&id)
                    .map(|l| l.revoked)
                    .ok_or(StoreError::Unknown)
            };
            for (slot, session) in fx.sessions(who).iter().enumerate() {
                marks.sessions[slot] = state
                    .sessions
                    .get(&sha256_session(session))
                    .ok_or(StoreError::Unknown)?
                    .revoked_at_ms
                    .is_some();
                marks.session_lineages[slot] = lineage_revoked(slot)?;
            }
            marks.agent = state
                .agents
                .get(fx.agent(who))
                .ok_or(StoreError::Unknown)?
                .revoked_at_ms
                .is_some();
            marks.agent_lineage = lineage_revoked(2)?;
        }
        Ok(out)
    }
}

impl principal_notice::PrincipalNoticeSeed for MemoryStore {
    async fn seed_session_clients(
        &self,
        fx: &principal_scope::PrincipalScopeFixture,
    ) -> Result<(), StoreError> {
        self.atomically(|s| {
            for who in 0..2 {
                for (slot, session) in fx.sessions(who).iter().enumerate() {
                    s.sessions
                        .get_mut(&sha256_session(session))
                        .ok_or(StoreError::Unknown)?
                        .clients
                        .push(fx.session_client_id(who, slot).to_vec());
                }
            }
            Ok(())
        })
    }
}

impl principal_notice::PrincipalNoticeReadBack for MemoryStore {
    async fn count_principal_notices(
        &self,
        fx: &principal_scope::PrincipalScopeFixture,
        op_at_ms: i64,
    ) -> Result<principal_notice::PrincipalNoticeCounts, StoreError> {
        let state = self.lock()?;
        let mut out = principal_notice::PrincipalNoticeCounts::default();
        for (who, marks) in out.who.iter_mut().enumerate() {
            let lineage_notices = |slot| {
                let id = lineage_of(&state, fx, who, slot)?;
                Ok::<_, StoreError>(notices_to(&state, |t| *t == NoticeTarget::Lineage(id)))
            };
            for (slot, session) in fx.sessions(who).iter().enumerate() {
                let key = sha256_session(session);
                marks.sessions[slot] = notices_to(
                    &state,
                    |t| matches!(t, NoticeTarget::SessionClient(k, _) if *k == key),
                );
                marks.session_lineages[slot] = lineage_notices(slot)?;
            }
            let agent = NoticeTarget::Agent(fx.agent(who).clone());
            marks.agent = notices_to(&state, |t| *t == agent);
            marks.agent_lineage = lineage_notices(2)?;
        }
        out.records = state
            .changes
            .iter()
            .filter(|c| c.kind == ChangeKind::Revocation && c.at_ms == op_at_ms)
            .filter(|c| is_operation(&c.target))
            .count();
        Ok(out)
    }
}

impl credential_delete::CredentialDeleteReadBack for MemoryStore {
    async fn read_credential_marks(
        &self,
        fx: &principal_scope::PrincipalScopeFixture,
    ) -> Result<[bool; 2], StoreError> {
        let state = self.lock()?;
        let mut out = [false; 2];
        for (who, mark) in out.iter_mut().enumerate() {
            *mark = state
                .credentials
                .iter()
                .find(|c| c.principal == *fx.principal(who) && c.id == *fx.credential(who))
                .ok_or(StoreError::Unknown)?
                .revoked_at_ms
                .is_some();
        }
        Ok(out)
    }
}

impl credential_delete::CredentialDeleteSessionTimesReadBack for MemoryStore {
    async fn read_session_times(
        &self,
        session: &SessionId,
    ) -> Result<credential_delete::CredentialDeleteSessionTimes, StoreError> {
        let state = self.lock()?;
        let row = state
            .sessions
            .get(&sha256_session(session))
            .ok_or(StoreError::Unknown)?;
        Ok(credential_delete::CredentialDeleteSessionTimes {
            created_at_ms: row.created_at_ms,
            expires_at_ms: row.expires_at_ms,
        })
    }
}

impl principal_injection::PrincipalInterruptedRevoke for MemoryStore {
    async fn revoke_principal_interrupted(
        &self,
        revocation: Recorded<PrincipalRevocation>,
        at: principal_injection::PrincipalRevokeInjection,
    ) -> Result<(), StoreError> {
        self.end_principal(revocation, Some(scope_point(at)))
    }

    async fn revoke_principal_sessions_interrupted(
        &self,
        revocation: Recorded<PrincipalSessionsRevocation>,
        at: principal_injection::PrincipalRevokeInjection,
    ) -> Result<(), StoreError> {
        self.end_principal_sessions(revocation, Some(scope_point(at)))
    }

    async fn revoke_credential_interrupted(
        &self,
        revocation: Recorded<CredentialRevocation>,
        at: principal_injection::PrincipalRevokeInjection,
    ) -> Result<(), StoreError> {
        self.end_credential(revocation, Some(scope_point(at)))
    }
}

fn scope_point(at: principal_injection::PrincipalRevokeInjection) -> RevocationInjection {
    use RevocationInjection as R;
    use principal_injection::PrincipalRevokeInjection as P;
    match at {
        P::AfterCredentialMark => R::AfterCredentialMark,
        P::AfterSessions => R::AfterSessions,
        P::AfterAgents => R::AfterAgents,
        P::AfterLineages => R::AfterLineages,
        P::AfterLineageRecords => R::AfterLineageRecords,
        P::AfterRecord => R::AfterRecord,
        P::AfterNotice => R::AfterNotice,
        P::BeforeCommit => R::BeforeCommit,
    }
}

#[test]
fn every_revocation_table_passes() {
    block_on(suite::revocation("memory", MemoryStore::new));
}

// AUDB-68・ORST-16: 適用済みの番号を持たないので、台帳の記録を伴う失効は何も変えず Unknown を返す。
#[test]
fn audb68_revocation_with_a_ledger_record_changes_nothing() {
    let store = MemoryStore::new();
    let owner = PrincipalId::new(vec![1]).unwrap();
    let id = CredentialId::new(vec![2]).unwrap();
    add_credential(&mut store.lock().unwrap(), &owner, &id).unwrap();
    let session = block_on(store.seed_acting_session(&owner, 1)).expect("session");
    let current = AuthenticatedSession::new(session, owner.clone());
    let acting = ActingSessionCondition::new(current, 1);
    let change = || CredentialRevocation::new(acting.clone(), id.clone(), ActingSessionAfter::Keep);
    // 準備のセッションが積んだ記録の分を除いて比べる。
    let written = || {
        let state = store.lock().unwrap();
        (state.changes.len(), state.notices.len())
    };
    let before = written();
    let record = LedgerRecord::new(
        LedgerId::new([1; 16]),
        LedgerSeq::new(1).unwrap(),
        LedgerChange::credential_removal(id.clone()),
        Some(LedgerActor::Principal(owner.clone())),
        1,
        None,
    );
    let with_record = change().with_ledger_entry(record).expect("accepted record");
    let recorded = Recorded::new(with_record, ChangeKind::Revocation);
    assert_eq!(
        block_on(store.revoke_credential_with_notice(recorded)),
        Err(StoreError::Unknown)
    );
    {
        let state = store.lock().unwrap();
        assert!(state.credentials.iter().all(|c| c.revoked_at_ms.is_none()));
    }
    assert_eq!(written(), before);
    // 陽性対照: 同じ状態で記録を付けなければ成功する。
    let recorded = Recorded::new(change(), ChangeKind::Revocation);
    assert_eq!(
        block_on(store.revoke_credential_with_notice(recorded)),
        Ok(())
    );
}

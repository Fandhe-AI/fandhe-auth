//! refresh の回転・再利用・系列の失効の契約テスト（`AUDB-18`・`AUDB-48`・`AUDB-55`）。

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};

use fandhe_auth_core::db_contract::{
    ActingSessionCondition, AgentRegistrationId, AuthCodeClientId, AuthenticatedSession,
    ChangeKind, NewRecoveryCode, NewRefresh, PresentedRecoveryCode, PresentedRefresh, PrincipalId,
    Recorded, RecoveryCodeId, RecoveryCodeReissue, RecoveryCodeStore, RecoveryFlowStore,
    RecoveryStart, RefreshJti, RefreshRotation, RefreshRotationOutcome, Rejection, SessionId,
    SessionScopeAssignment, SessionStore, StoreError, TokenStore,
};
use fandhe_auth_db_tests::contract::ledger_backed::lineages::RefreshLineageNoticeReadBack;
use fandhe_auth_db_tests::contract::token;
use fandhe_auth_db_tests::contract::token::agent_reuse::{self, injection};
use fandhe_auth_db_tests::contract::token::session_validity::{self, SessionOwnedRefreshSeed};
use fandhe_auth_secret::SecretString;

use super::MemoryStore;
use super::contract_tests::{block_on, run_table};
use super::digest::sha256_session;
use super::outbox::NoticeTarget;
use super::refresh::{LineageOwner, RotateInjection, add_lineage};
use super::revocation::record_jtis;
use super::session::SessionRow;

impl token::RefreshSeed for MemoryStore {
    async fn seed_refresh(
        &self,
        first: &NewRefresh,
        client: &AuthCodeClientId,
    ) -> Result<(), StoreError> {
        MemoryStore::seed_refresh(self, first, client).await
    }
}

impl token::RefreshInterruptedRotate for MemoryStore {
    async fn rotate_refresh_interrupted(
        &self,
        rotation: Recorded<RefreshRotation>,
        at: token::RotateInjection,
    ) -> Result<RefreshRotationOutcome, StoreError> {
        let at = match at {
            token::RotateInjection::AfterConsume => RotateInjection::AfterConsume,
            token::RotateInjection::AfterIssue => RotateInjection::AfterIssue,
            token::RotateInjection::BeforeCommit => RotateInjection::BeforeCommit,
        };
        self.rotate(rotation, Some(at))
    }
}

impl token::RefreshReuseReadBack for MemoryStore {
    async fn count_refresh_effects(
        &self,
        jtis: &[RefreshJti],
        now_ms: i64,
    ) -> Result<token::RefreshReuseEffects, StoreError> {
        let counts = MemoryStore::count_refresh_effects(self, jtis, now_ms).await?;
        Ok(token::RefreshReuseEffects {
            stored: counts.stored,
            active: counts.active,
            revoked_records: counts.revoked_records,
        })
    }
}

impl RefreshLineageNoticeReadBack for MemoryStore {
    async fn count_lineage_notices(&self, jtis: &[RefreshJti]) -> Result<usize, StoreError> {
        Ok(MemoryStore::count_refresh_effects(self, jtis, 0)
            .await?
            .notices)
    }
}

impl session_validity::SessionOwnedRefreshSeed for MemoryStore {
    async fn seed_session_refresh(
        &self,
        session: &SessionId,
        first: &NewRefresh,
        client: &AuthCodeClientId,
    ) -> Result<(), StoreError> {
        let owner = LineageOwner::Session(sha256_session(session));
        self.atomically(|s| add_lineage(s, owner, client.clone(), first))
    }
}

impl agent_reuse::AgentLineageSeed for MemoryStore {
    async fn seed_agent(
        &self,
        registration: &AgentRegistrationId,
        principal: &PrincipalId,
        _client_id: &[u8],
    ) -> Result<(), StoreError> {
        MemoryStore::seed_agent(self, registration, principal).await
    }

    async fn seed_agent_lineage(
        &self,
        registration: &AgentRegistrationId,
        first: &NewRefresh,
        client: &AuthCodeClientId,
    ) -> Result<(), StoreError> {
        self.seed_agent_refresh(registration, first, client).await
    }

    async fn revoke_lineage_only(&self, jti: &RefreshJti, at_ms: i64) -> Result<(), StoreError> {
        self.atomically(|s| {
            let lineage = s
                .refreshes
                .values()
                .find(|r| r.jti == *jti)
                .map(|r| r.lineage)
                .ok_or(StoreError::Unknown)?;
            s.lineages
                .get_mut(&lineage)
                .ok_or(StoreError::Unknown)?
                .revoked = true;
            record_jtis(s, &[lineage], at_ms);
            Ok(())
        })
    }
}

impl agent_reuse::AgentReuseReadBack for MemoryStore {
    async fn agent_reuse_effects(
        &self,
        registration: &AgentRegistrationId,
        jtis: &[RefreshJti],
        now_ms: i64,
    ) -> Result<agent_reuse::AgentReuseEffects, StoreError> {
        let counts = MemoryStore::count_refresh_effects(self, jtis, now_ms).await?;
        let state = self.lock()?;
        let agent = state.agents.get(registration).ok_or(StoreError::Unknown)?;
        Ok(agent_reuse::AgentReuseEffects {
            registration_revoked: agent.revoked_at_ms.is_some(),
            active: counts.active,
            registration_notices: state
                .notices
                .iter()
                .filter(
                    |n| matches!(&n.target, Some(NoticeTarget::Agent(id)) if id == registration),
                )
                .count(),
            lineage_notices: counts.notices,
        })
    }
}

impl injection::AgentReuseInterrupted for MemoryStore {
    async fn rotate_refresh_reuse_interrupted(
        &self,
        rotation: Recorded<RefreshRotation>,
        at: injection::AgentReuseInjection,
    ) -> Result<RefreshRotationOutcome, StoreError> {
        use RotateInjection as R;
        use injection::AgentReuseInjection as A;
        let at = match at {
            A::AfterLineageRevoke => R::AfterLineageRevoke,
            A::AfterJtiRecords => R::AfterRevocationRecords,
            A::AfterLineageNotice => R::AfterLineageNotice,
            A::AfterRegistrationRevoke => R::AfterRegistrationRevoke,
            A::AfterSiblingLineages => R::AfterSiblingLineages,
            A::AfterSiblingRecords => R::AfterSiblingRecords,
            A::AfterChangeRecord => R::AfterChangeRecord,
            A::AfterRegistrationNotice => R::AfterRegistrationNotice,
            A::BeforeCommit => R::BeforeReuseCommit,
        };
        self.rotate(rotation, Some(at))
    }
}

#[test]
fn audb_17_rotation() {
    run_table(token::rotation_cases());
}

#[test]
fn audb_2_rotation_injection() {
    run_table(token::injection_cases());
}

#[test]
fn audb_18_reuse() {
    run_table(token::reuse_cases());
}

#[test]
fn audb_48_lineage_revocation() {
    run_table(token::lineage_revocation_cases());
}

#[test]
fn oprv_53_client_binding() {
    run_table(token::client_binding::client_binding_cases());
}

#[test]
fn oprv_53_client_binding_agent() {
    run_table(token::client_binding::client_binding_agent_cases());
}

#[test]
fn audb_48_session_validity() {
    run_table(session_validity::session_validity_cases());
}

#[test]
fn audb_47_lineage_notices_of_single_revocations() {
    run_table(token::revoked_reuse::revoked_lineage_notice_cases());
}

#[test]
fn audb_18_interrupted_revocations_keep_lineages() {
    run_table(token::revoked_reuse::revoked_lineage_interrupted_cases());
}

#[test]
fn audb_18_exchange_lineage_notices() {
    run_table(fandhe_auth_db_tests::contract::token::exchange_lineage::code_lineage_notice_cases());
}

#[test]
fn audb_18_reuse_after_revocation() {
    run_table(token::revoked_reuse::revoked_reuse_cases());
}

#[test]
fn audb_18_reuse_after_connection_revocation() {
    run_table(token::revoked_reuse::revoked_reuse_connection_cases());
}

#[test]
fn audb_55_agent_reuse() {
    run_table(agent_reuse::agent_reuse_cases());
}

#[test]
fn audb_55_agent_reuse_injection() {
    run_table(injection::agent_reuse_injection_cases());
}

/// 呼ぶたびに違う値の文字列（秘密値を固定で置かない。`SECR-26`）。
fn plain() -> String {
    let part = || RandomState::new().build_hasher().finish();
    format!("{:016x}{:016x}", part(), part())
}

/// 試験の系列の発行先。
fn client() -> AuthCodeClientId {
    AuthCodeClientId::new(b"host-client".to_vec()).unwrap()
}

/// `session` が持ち主の系列を置いて 1 回だけ回転する。
fn rotate_owned_by(
    store: &MemoryStore,
    session: &SessionId,
    now_ms: i64,
) -> Result<RefreshRotationOutcome, StoreError> {
    let jti = || RefreshJti::new(plain().into_bytes()).unwrap();
    let first = plain();
    let new = NewRefresh::new(jti(), SecretString::new(&first), i64::MAX).unwrap();
    block_on(store.seed_session_refresh(session, &new, &client())).unwrap();
    let next = NewRefresh::new(jti(), SecretString::new(plain()), i64::MAX).unwrap();
    let presented = PresentedRefresh::new(SecretString::new(&first)).unwrap();
    let change = RefreshRotation::new(presented, client(), next, now_ms).unwrap();
    let change = Recorded::new(change, ChangeKind::Issuance).with_kind(ChangeKind::Revocation);
    block_on(store.rotate_refresh(change))
}

#[test]
fn life_29_recovery_session_owned_lineage_does_not_rotate() {
    const NOW: i64 = 1_000;
    const EXP: i64 = 2_000;
    let store = MemoryStore::new();
    let principal = PrincipalId::new(vec![1]).unwrap();
    let code_id = RecoveryCodeId::new(vec![1]).unwrap();
    let code = plain();
    let new = NewRecoveryCode::new(code_id.clone(), SecretString::new(&code)).unwrap();
    let current = SessionId::new(plain()).unwrap();
    block_on(store.seed_session_with_expiry(&current, NOW, NOW, EXP)).unwrap();
    // 再発行の条件は本人と通常のスコープの行。
    let owned = store.atomically(|s| {
        let row = s.sessions.get_mut(&sha256_session(&current));
        row.ok_or(StoreError::Unknown)?.principal = Some(principal.clone());
        Ok(())
    });
    owned.unwrap();
    let current = AuthenticatedSession::new(current, principal.clone());
    let acting = ActingSessionCondition::new(current, NOW);
    let reissue = RecoveryCodeReissue::new(acting, vec![new]).unwrap();
    let reissue = Recorded::new(reissue, ChangeKind::Revocation).with_kind(ChangeKind::Issuance);
    block_on(store.reissue_recovery_codes(reissue)).unwrap();
    let presented =
        PresentedRecoveryCode::new(principal, code_id, SecretString::new(&code)).unwrap();
    let recovery = SessionId::new(plain()).unwrap();
    let start = RecoveryStart::new(presented, recovery.clone(), EXP, NOW).unwrap();
    block_on(store.start_recovery(Recorded::new(start, ChangeKind::Issuance))).unwrap();

    let normal = SessionId::new(plain()).unwrap();
    block_on(store.seed_session_with_expiry(&normal, NOW, NOW, EXP)).unwrap();
    assert_eq!(
        rotate_owned_by(&store, &normal, NOW),
        Ok(RefreshRotationOutcome::Rotated)
    );
    assert_eq!(
        rotate_owned_by(&store, &recovery, NOW),
        Err(StoreError::Rejected(Rejection::Expired))
    );
}

// SESS-40・LIFE-29: スコープ未保存のセッションの系列は回転せず、refresh を消費しない。
#[test]
fn life_29_unscoped_session_owned_lineage_does_not_rotate_until_assigned() {
    let store = MemoryStore::new();
    let session = SessionId::new(plain()).unwrap();
    let principal = PrincipalId::new(vec![1]).unwrap();
    let row = SessionRow::new(Some(principal), 0, i64::MAX);
    store.put_row(&session, row).unwrap();
    let jti = || RefreshJti::new(plain().into_bytes()).unwrap();
    let (first, next) = (plain(), plain());
    let new = NewRefresh::new(jti(), SecretString::new(&first), i64::MAX).unwrap();
    block_on(store.seed_session_refresh(&session, &new, &client())).unwrap();
    let next_jti = jti();
    let rotate = || {
        let next = NewRefresh::new(next_jti.clone(), SecretString::new(&next), i64::MAX).unwrap();
        let presented = PresentedRefresh::new(SecretString::new(&first)).unwrap();
        let change = RefreshRotation::new(presented, client(), next, 0).unwrap();
        let change = Recorded::new(change, ChangeKind::Issuance).with_kind(ChangeKind::Revocation);
        block_on(store.rotate_refresh(change))
    };
    assert_eq!(rotate(), Err(StoreError::Rejected(Rejection::Expired)));
    let scope = SessionScopeAssignment::standard(session, 0);
    block_on(store.assign_session_scope(Recorded::new(scope, ChangeKind::Issuance))).unwrap();
    assert_eq!(rotate(), Ok(RefreshRotationOutcome::Rotated));
}

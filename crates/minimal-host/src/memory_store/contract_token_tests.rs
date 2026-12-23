//! refresh の回転・再利用・系列の失効の契約テスト（`AUDB-18`・`AUDB-48`・`AUDB-55`）。

use fandhe_auth_core::db_contract::{
    AgentRegistrationId, NewRefresh, PrincipalId, Recorded, RefreshJti, RefreshRotation,
    RefreshRotationOutcome, SessionId, StoreError,
};
use fandhe_auth_db_tests::contract::token;
use fandhe_auth_db_tests::contract::token::agent_reuse::{self, injection};
use fandhe_auth_db_tests::contract::token::session_validity;

use super::MemoryStore;
use super::contract_tests::run_table;
use super::digest::sha256_session;
use super::outbox::NoticeTarget;
use super::refresh::{LineageOwner, RotateInjection, add_lineage};
use super::revocation::record_jtis;

impl token::RefreshSeed for MemoryStore {
    async fn seed_refresh(&self, first: &NewRefresh) -> Result<(), StoreError> {
        MemoryStore::seed_refresh(self, first).await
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

impl session_validity::SessionOwnedRefreshSeed for MemoryStore {
    async fn seed_session_refresh(
        &self,
        session: &SessionId,
        first: &NewRefresh,
    ) -> Result<(), StoreError> {
        let owner = LineageOwner::Session(sha256_session(session));
        self.atomically(|s| add_lineage(s, owner, first))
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
    ) -> Result<(), StoreError> {
        self.seed_agent_refresh(registration, first).await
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
fn audb_48_session_validity() {
    run_table(session_validity::session_validity_cases());
}

#[test]
fn audb_55_agent_reuse() {
    run_table(agent_reuse::agent_reuse_cases());
}

#[test]
fn audb_55_agent_reuse_injection() {
    run_table(injection::agent_reuse_injection_cases());
}

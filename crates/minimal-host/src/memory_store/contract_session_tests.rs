//! 認証セッションとコード交換の契約テスト（`AUDB-21`・`AUDB-47`・`AUDB-59`・`AUDB-78`・`SESS-9`）。

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};

use fandhe_auth_core::auth_config::AuthConfig;
use fandhe_auth_core::db_contract::{
    AuthCodeBinding, AuthCodeGrant, AuthCodeValue, ChangeKind, IssuedTokenSet, NewRefresh,
    PresentedSession, PrincipalId, Recorded, RefreshJti, Rejection, SessionId, SessionOrigin,
    SessionOriginRevocation, SessionScope, SessionStore, SessionTouchInterval, SessionTouchOutcome,
    SessionValueHash, StoreError,
};
use fandhe_auth_core::external_login::ConnectionId;
use fandhe_auth_db_tests::contract::auth_code::{self, ExchangePause};
use fandhe_auth_db_tests::contract::session::{self, TouchPause};
use fandhe_auth_secret::SecretString;

use super::contract_tests::{block_on, run_table};
use super::digest::{session_id_of, sha256, sha256_session, value_hash_of};
use super::outbox::NoticeTarget;
use super::records::Target;
use super::refresh::{LineageOwner, add_lineage};
use super::session::{SessionRow, add_row};
use super::session_failure::{SessionOperation, SessionStoreFailure};
use super::{MemoryStore, rejected};

/// 試験の系列の発行先。
fn client() -> fandhe_auth_core::db_contract::AuthCodeClientId {
    fandhe_auth_core::db_contract::AuthCodeClientId::new(b"host-client".to_vec()).unwrap()
}

/// 記録のうち操作の記録（`jti` の記録・コードの記録を除く）か。
pub(super) fn is_operation(target: &Target) -> bool {
    matches!(
        target,
        Target::Session(_)
            | Target::Principal(_)
            | Target::Credential(_)
            | Target::Agent(_)
            | Target::Connection(_)
    )
}

impl MemoryStore {
    /// 同じ ID があれば `AlreadyRegistered`。
    pub(super) fn put_row(&self, id: &SessionId, row: SessionRow) -> Result<(), StoreError> {
        let key = sha256_session(id);
        self.atomically(|s| {
            if s.sessions.contains_key(&key) {
                return Err(rejected(Rejection::AlreadyRegistered));
            }
            s.sessions.insert(key, row);
            Ok(())
        })
    }
}

impl session::SessionSeed for MemoryStore {
    async fn seed_session(
        &self,
        id: &SessionId,
        principal: &PrincipalId,
        origin: &SessionOrigin,
    ) -> Result<(), StoreError> {
        let row = SessionRow {
            origin: origin.clone(),
            scope: Some(SessionScope::Standard),
            ..SessionRow::new(Some(principal.clone()), 0, i64::MAX)
        };
        self.put_row(id, row)
    }
}

impl session::SessionLineageSeed for MemoryStore {
    async fn seed_lineage_credential(&self, id: &SessionId) -> Result<(), StoreError> {
        let owner = LineageOwner::Session(sha256_session(id));
        self.atomically(|s| {
            // jti は系列の件数から作って試験の中だけで一意にし、値は実行時に作る（`SECR-26`）。
            let n = s.lineages.len();
            let value = RandomState::new().build_hasher().finish();
            let first = RefreshJti::new(format!("lineage-jti-{n}").into_bytes())
                .and_then(|jti| {
                    let secret = SecretString::new(format!("{value:016x}-{n}"));
                    NewRefresh::new(jti, secret, i64::MAX)
                })
                .ok_or(StoreError::Unknown)?;
            add_lineage(s, owner, client(), &first)
        })
    }

    async fn lineage_credential_revoked(&self, id: &SessionId) -> Result<bool, StoreError> {
        let owner = LineageOwner::Session(sha256_session(id));
        self.lock()?
            .lineages
            .values()
            .find(|l| l.owner == owner)
            .map(|l| l.revoked)
            .ok_or(StoreError::Unknown)
    }
}

// 通常のスコープで置く（回転・交換の表の前提）。未保存を前提にする再認証の表は contract_session_suite_tests.rs の包みで流す。
impl session::SessionExpirySeed for MemoryStore {
    async fn seed_session_with_expiry(
        &self,
        id: &SessionId,
        created_at_ms: i64,
        auth_time_ms: i64,
        expires_at_ms: i64,
    ) -> Result<(), StoreError> {
        MemoryStore::seed_session_with_expiry(self, id, created_at_ms, auth_time_ms, expires_at_ms)
            .await
    }
}

impl session::SessionRecoveryScopeSeed for MemoryStore {
    async fn seed_recovery_scope(&self, id: &SessionId) -> Result<(), StoreError> {
        let key = sha256_session(id);
        self.atomically(|s| {
            let row = s
                .sessions
                .get_mut(&key)
                .filter(|r| r.revoked_at_ms.is_none() && r.scope.is_none())
                .ok_or(StoreError::Unknown)?;
            row.scope = Some(SessionScope::RecoveryPasskeyRegistration);
            Ok(())
        })
    }
}

impl session::SessionPresentedSeed for MemoryStore {
    async fn seed_presented_session(
        &self,
        presented: &PresentedSession,
        principal: &PrincipalId,
        created_at_ms: i64,
        auth_time_ms: i64,
        expires_at_ms: i64,
    ) -> Result<(), StoreError> {
        let id = session_id_of(sha256(presented.secret())).ok_or(StoreError::Unknown)?;
        let row = SessionRow {
            auth_time_ms: Some(auth_time_ms),
            scope: Some(SessionScope::Standard),
            ..SessionRow::seeded(Some(principal.clone()), created_at_ms, expires_at_ms)
        };
        // 保存の操作と同じ `add_row` を通し、期限の検査を掛ける。
        let key = sha256_session(&id);
        self.atomically(|s| add_row(s, key, row))
    }
}

impl session::SessionValueHashSource for MemoryStore {
    fn session_value_hash(&self, presented: &PresentedSession) -> SessionValueHash {
        value_hash_of(sha256(presented.secret()))
    }
}

impl session::SessionPausedTouch for MemoryStore {
    async fn touch_session_paused(
        &self,
        id: &SessionId,
        now_ms: i64,
        interval: SessionTouchInterval,
        pause: &TouchPause,
    ) -> Result<SessionTouchOutcome, StoreError> {
        pause.arrive();
        pause.released().await;
        self.touch_session(id, now_ms, interval).await
    }
}

impl session::SessionRevocationReadBack for MemoryStore {
    async fn revocation_effects(
        &self,
        sessions: &[SessionId],
        at_ms: i64,
    ) -> Result<session::SessionRevocationEffects, StoreError> {
        let keys: Vec<_> = sessions.iter().map(sha256_session).collect();
        let state = self.lock()?;
        Ok(session::SessionRevocationEffects {
            records: state
                .changes
                .iter()
                .filter(|c| c.kind == ChangeKind::Revocation && c.at_ms == at_ms)
                .filter(|c| is_operation(&c.target))
                .count(),
            notices: state
                .notices
                .iter()
                .filter(
                    |n| matches!(&n.target, Some(NoticeTarget::SessionClient(k, _)) if keys.contains(k)),
                )
                .count(),
            revoked_at: keys
                .iter()
                .map(|k| state.sessions.get(k).and_then(|r| r.revoked_at_ms))
                .collect(),
        })
    }
}

impl auth_code::AuthCodeIssuedReadBack for MemoryStore {
    async fn count_issued(
        &self,
        code: &AuthCodeValue,
    ) -> Result<auth_code::IssuedCounts, StoreError> {
        let counts = MemoryStore::count_issued(self, code).await?;
        Ok(auth_code::IssuedCounts {
            stored: counts.stored,
            live_refresh: counts.live_refresh,
            live_access_jti: counts.live_access_jti,
        })
    }
}

impl auth_code::AuthCodePausedExchange for MemoryStore {
    async fn exchange_auth_code_paused(
        &self,
        code: &AuthCodeValue,
        presented: &AuthCodeBinding,
        now_ms: i64,
        issued: Recorded<&IssuedTokenSet>,
        pause: &ExchangePause,
    ) -> Result<AuthCodeGrant, StoreError> {
        pause.arrive();
        pause.released().await;
        self.redeem_auth_code(code, presented, now_ms, issued, None)
    }
}

#[test]
fn audb_21_insertion() {
    run_table(session::insertion_cases());
}

#[test]
fn sess_18_session_lifetime() {
    run_table(session::session_lifetime_cases());
}

#[test]
fn sess_37_session_list() {
    run_table(session::session_list_cases());
}

#[test]
fn sess_29_own_session_revocation() {
    run_table(session::own_session_revocation_cases());
}

#[test]
fn sess_29_own_session_revocation_effects() {
    run_table(session::own_session_revocation_effect_cases());
}

#[test]
fn audb_59_revoked_authentication() {
    run_table(session::revoked_authentication_cases());
}

#[test]
fn audb_21_revocation_race() {
    run_table(session::revocation_race_cases());
}

#[test]
fn audb_78_connection_revocation() {
    run_table(session::connection_revocation_cases());
}

#[test]
fn audb_78_lineage_revocation() {
    run_table(session::lineage_revocation_cases());
}

#[test]
fn audb_78_connection_revocation_record() {
    run_table(session::connection_revocation_record_cases());
}

#[test]
fn adb_3_session_validity_of_code_exchange() {
    run_table(auth_code::session_validity_cases());
}

/// 接続の失効は、対象がある準備でも失敗を成功にせず、書くのは応答だけ失う形のときに限る。
#[test]
fn lib7_audb28_connection_revocation_failure_with_a_target() {
    let origin = SessionOrigin::ExternalLogin(ConnectionId::new("conn").unwrap());
    for (failure, expected, revoked) in [
        (SessionStoreFailure::Retryable, StoreError::Retryable, false),
        (SessionStoreFailure::Unknown, StoreError::Unknown, false),
        (
            SessionStoreFailure::UnknownAfterCommit,
            StoreError::Unknown,
            true,
        ),
    ] {
        let store = MemoryStore::new();
        let value = RandomState::new().build_hasher().finish();
        let id = session_id_of(sha256(&SecretString::new(format!("{value:016x}")))).unwrap();
        let principal = PrincipalId::new(vec![1]).unwrap();
        block_on(session::SessionSeed::seed_session(
            &store, &id, &principal, &origin,
        ))
        .unwrap();
        let alive = || {
            block_on(store.session_authentication(&id, 1))
                .unwrap()
                .is_some()
        };
        assert!(alive(), "control: {failure:?}");

        store.fail_session_operation(SessionOperation::RevokeSessionsByConnection, failure);
        let change = SessionOriginRevocation::new(origin.clone(), None, 1).unwrap();
        let change = Recorded::new(change, ChangeKind::Revocation);
        let result = block_on(store.revoke_sessions_by_connection(change));
        assert_eq!(result, Err(expected), "{failure:?}");
        store.clear_session_failures();
        assert_eq!(!alive(), revoked, "{failure:?}");
    }
}

/// 延長の間引きの間隔との和だけを表せない行は、成功にせず、何も書かない（`SESS-20`）。
#[test]
fn sess_20_unrepresentable_touch_interval_is_not_success() {
    let store = MemoryStore::new();
    let value = RandomState::new().build_hasher().finish();
    let id = session_id_of(sha256(&SecretString::new(format!("{value:016x}")))).unwrap();
    let at = i64::MAX - 2;
    let row = SessionRow {
        idle_timeout_ms: 1,
        ..SessionRow::new(PrincipalId::new(vec![0x14]), at, i64::MAX)
    };
    store.put_row(&id, row).unwrap();
    let interval = SessionTouchInterval::from_config(&AuthConfig::new()).unwrap();
    assert_eq!(
        block_on(store.touch_session(&id, at, interval)),
        Err(rejected(Rejection::Expired))
    );
    let key = sha256_session(&id);
    assert_eq!(store.lock().unwrap().sessions[&key].last_active_at_ms, at);
}

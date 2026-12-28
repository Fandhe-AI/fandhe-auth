//! 復旧コードの再発行の条件に使うセッション（試験専用。`SESS-38`・`AUDB-49`）。

use super::{rand_secret, sha256};
use fandhe_auth_adapter_pg::PgSessionStore;
use fandhe_auth_core::db_contract::{
    AuthenticatedSession, ChangeKind, PresentedSession, PrincipalId, Recorded, SessionLineageId,
    SessionRecord, SessionScopeAssignment, SessionStore, SessionValueHash,
};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;

/// 参照実装の `authenticate_session` が引ける保存の形（値の SHA-256）。
pub fn value_hash(presented: &PresentedSession) -> SessionValueHash {
    // SECR-16: expose はハッシュ化の直前だけ。
    let digest = sha256(presented.secret().expose());
    SessionValueHash::new(digest.try_into().expect("sha256 length"))
}

/// 本人の通常のスコープのセッションを 1 件保存する。期限は作成（時刻 0）から上限の 24 時間後で、試験の時刻より先。表は呼び出し側が作る。
pub async fn standard_session(pool: &PgPool, principal: &PrincipalId) -> AuthenticatedSession {
    standard_session_with_value(pool, principal).await.1
}

/// [`standard_session`] に、提示値も返す。
pub async fn standard_session_with_value(
    pool: &PgPool,
    principal: &PrincipalId,
) -> (PresentedSession, AuthenticatedSession) {
    let store = PgSessionStore::new(pool.clone());
    let value = PresentedSession::new(SecretString::new(rand_secret())).expect("value");
    let record = SessionRecord::at_login(
        SessionLineageId::new(rand_secret().into_bytes()).expect("lineage"),
        principal.clone(),
        value_hash(&value),
        0,
        86_400_000,
        fandhe_auth_core::auth_config::AuthConfig::new().session_idle_timeout(),
        0,
    )
    .expect("record");
    store
        .insert_session(Recorded::new(record, ChangeKind::Issuance))
        .await
        .expect("insert session");
    let found = store
        .authenticate_session(&value, 0)
        .await
        .expect("authenticate")
        .expect("some");
    let scope = SessionScopeAssignment::standard(found.session().clone(), 0);
    store
        .assign_session_scope(Recorded::new(scope, ChangeKind::Issuance))
        .await
        .expect("scope");
    (value, found)
}

/// `$ty` の `SessionStore` と `SessionValueHashSource` を、`$pool` の欄の参照実装へ委譲する。
#[allow(unused_macros)] // 使う統合試験だけが展開する。
macro_rules! delegate_session_store {
    ($ty:ty, $($pool:tt)+) => {
        impl fandhe_auth_db_tests::contract::session::SessionValueHashSource for $ty {
            fn session_value_hash(
                &self,
                presented: &fandhe_auth_core::db_contract::PresentedSession,
            ) -> fandhe_auth_core::db_contract::SessionValueHash {
                common::recovery_acting::value_hash(presented)
            }
        }

        impl fandhe_auth_db_tests::contract::session::SessionRecoveryScopeSeed for $ty {
            async fn seed_recovery_scope(
                &self,
                session: &fandhe_auth_core::db_contract::SessionId,
            ) -> Result<(), StoreError> {
                common::recovery_scope::seed_recovery_scope(&self.$($pool)+, session).await
            }
        }
        impl fandhe_auth_core::db_contract::SessionStore for $ty {
            async fn insert_session(
                &self,
                record: Recorded<fandhe_auth_core::db_contract::SessionRecord>,
            ) -> Result<(), StoreError> {
                let store = fandhe_auth_adapter_pg::PgSessionStore::new(self.$($pool)+.clone());
                store.insert_session(record).await
            }
            async fn renew_session_value(
                &self,
                presented: &fandhe_auth_core::db_contract::PresentedSession,
                renewal: Recorded<fandhe_auth_core::db_contract::SessionRenewal>,
            ) -> Result<(), StoreError> {
                let store = fandhe_auth_adapter_pg::PgSessionStore::new(self.$($pool)+.clone());
                store.renew_session_value(presented, renewal).await
            }
            async fn authenticate_session(
                &self,
                presented: &fandhe_auth_core::db_contract::PresentedSession,
                now_ms: i64,
            ) -> Result<Option<fandhe_auth_core::db_contract::AuthenticatedSession>, StoreError>
            {
                let store = fandhe_auth_adapter_pg::PgSessionStore::new(self.$($pool)+.clone());
                store.authenticate_session(presented, now_ms).await
            }
            async fn touch_session(&self, id: &fandhe_auth_core::db_contract::SessionId, now_ms: i64, interval: fandhe_auth_core::db_contract::SessionTouchInterval) -> Result<fandhe_auth_core::db_contract::SessionTouchOutcome, StoreError> {
                let store = fandhe_auth_adapter_pg::PgSessionStore::new(self.$($pool)+.clone());
                store.touch_session(id, now_ms, interval).await
            }
            async fn revoke_session(
                &self,
                revocation: Recorded<fandhe_auth_core::db_contract::SessionRevocation>,
            ) -> Result<(), StoreError> {
                let store = fandhe_auth_adapter_pg::PgSessionStore::new(self.$($pool)+.clone());
                store.revoke_session(revocation).await
            }
            async fn revoke_sessions_by_connection(
                &self,
                revocation: Recorded<fandhe_auth_core::db_contract::SessionOriginRevocation>,
            ) -> Result<(), StoreError> {
                let store = fandhe_auth_adapter_pg::PgSessionStore::new(self.$($pool)+.clone());
                store.revoke_sessions_by_connection(revocation).await
            }
            async fn record_session_reauthentication(
                &self,
                reauthentication: Recorded<fandhe_auth_core::db_contract::SessionReauthentication>,
            ) -> Result<(), StoreError> {
                let store = fandhe_auth_adapter_pg::PgSessionStore::new(self.$($pool)+.clone());
                store.record_session_reauthentication(reauthentication).await
            }
            async fn session_authentication(
                &self,
                id: &fandhe_auth_core::db_contract::SessionId,
                now_ms: i64,
            ) -> Result<Option<fandhe_auth_core::db_contract::SessionAuthentication>, StoreError>
            {
                let store = fandhe_auth_adapter_pg::PgSessionStore::new(self.$($pool)+.clone());
                store.session_authentication(id, now_ms).await
            }
            async fn assign_session_scope(
                &self,
                assignment: Recorded<fandhe_auth_core::db_contract::SessionScopeAssignment>,
            ) -> Result<(), StoreError> {
                let store = fandhe_auth_adapter_pg::PgSessionStore::new(self.$($pool)+.clone());
                store.assign_session_scope(assignment).await
            }
            async fn list_principal_sessions(
                &self,
                principal: &fandhe_auth_core::db_contract::PrincipalId,
                current: Option<&fandhe_auth_core::db_contract::SessionId>,
                now_ms: i64,
            ) -> Result<Vec<fandhe_auth_core::db_contract::PrincipalSessionSummary>, StoreError>
            {
                let store = fandhe_auth_adapter_pg::PgSessionStore::new(self.$($pool)+.clone());
                store.list_principal_sessions(principal, current, now_ms).await
            }
        }
    };
}
#[allow(unused_imports)]
pub(crate) use delegate_session_store;

//! 認証の結果を差し込める試験専用の `SessionStore`（関門と、関門を使う流れの試験が使う）。

use std::sync::atomic::{AtomicUsize, Ordering};

use fandhe_auth_secret::SecretString;

use crate::db_contract::{
    AuthenticatedSession, PresentedSession, PrincipalId, PrincipalSessionSummary, Recorded,
    SessionAuthentication, SessionId, SessionOriginRevocation, SessionReauthentication,
    SessionRevocation, SessionScope, SessionScopeAssignment, SessionStore, StoreError,
};

pub(crate) fn principal(n: u8) -> PrincipalId {
    PrincipalId::new(vec![n]).unwrap()
}

pub(crate) fn presented() -> PresentedSession {
    PresentedSession::new(SecretString::new("tst-session")).unwrap()
}

/// `session_authentication` が返す（認証時刻, スコープ）の差し込み。
pub(crate) type FakeInfo = Result<Option<(Option<i64>, Option<SessionScope>)>, StoreError>;

/// 認証の結果を差し込める試験専用の `SessionStore`。使わない操作は成否不明の誤りで、呼ばれた回数を数える。
pub(crate) struct FakeSessions {
    pub(crate) auth: Result<Option<PrincipalId>, StoreError>,
    pub(crate) info: FakeInfo,
    pub(crate) used: AtomicUsize,
    pub(crate) unused: AtomicUsize,
}

impl FakeSessions {
    pub(crate) fn ok(who: u8, auth_time_ms: i64) -> Self {
        Self {
            auth: Ok(Some(principal(who))),
            info: Ok(Some((Some(auth_time_ms), Some(SessionScope::Standard)))),
            used: AtomicUsize::new(0),
            unused: AtomicUsize::new(0),
        }
    }

    fn unused(&self) -> Result<(), StoreError> {
        self.unused.fetch_add(1, Ordering::SeqCst);
        Err(StoreError::Unknown)
    }
}

#[cfg(test)]
impl SessionStore for FakeSessions {
    fn insert_session(
        &self,
        _record: crate::db_contract::Recorded<crate::db_contract::SessionRecord>,
    ) -> impl std::future::Future<Output = Result<(), crate::db_contract::StoreError>> + Send {
        std::future::ready(Err(crate::db_contract::StoreError::Unknown))
    }
    async fn authenticate_session(
        &self,
        _: &PresentedSession,
        _: i64,
    ) -> Result<Option<AuthenticatedSession>, StoreError> {
        self.used.fetch_add(1, Ordering::SeqCst);
        self.auth
            .clone()
            .map(|p| p.map(|p| AuthenticatedSession::new(SessionId::new("tst-id").unwrap(), p)))
    }

    async fn touch_session(&self, _: &SessionId, _: i64) -> Result<(), StoreError> {
        self.unused()
    }

    async fn revoke_session(&self, _: Recorded<SessionRevocation>) -> Result<(), StoreError> {
        self.unused()
    }

    async fn revoke_sessions_by_connection(
        &self,
        _: Recorded<SessionOriginRevocation>,
    ) -> Result<(), StoreError> {
        self.unused()
    }

    async fn record_session_reauthentication(
        &self,
        _: Recorded<SessionReauthentication>,
    ) -> Result<(), StoreError> {
        self.unused()
    }

    async fn session_authentication(
        &self,
        _: &SessionId,
        _: i64,
    ) -> Result<Option<SessionAuthentication>, StoreError> {
        self.used.fetch_add(1, Ordering::SeqCst);
        self.info
            .map(|i| i.map(|(t, s)| SessionAuthentication::new(t, s)))
    }

    async fn assign_session_scope(
        &self,
        _: Recorded<SessionScopeAssignment>,
    ) -> Result<(), StoreError> {
        self.unused()
    }

    async fn list_principal_sessions(
        &self,
        _: &PrincipalId,
        _: Option<&SessionId>,
        _: i64,
    ) -> Result<Vec<PrincipalSessionSummary>, StoreError> {
        self.unused().map(|()| vec![])
    }
}

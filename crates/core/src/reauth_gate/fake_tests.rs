//! 認証の結果を差し込める試験専用の `SessionStore`（関門と、関門を使う流れの試験が使う）。

use std::sync::atomic::{AtomicUsize, Ordering};

use fandhe_auth_secret::SecretString;

use crate::db_contract::{
    AuthenticatedSession, PresentedSession, PrincipalId, PrincipalSessionSummary, Recorded,
    SessionAuthentication, SessionId, SessionOriginRevocation, SessionReauthentication,
    SessionRevocation, SessionScope, SessionScopeAssignment, SessionStore, SessionTouchInterval,
    SessionTouchOutcome, StoreError,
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
    /// 2 回目以降の `session_authentication` が `info` の代わりに返す値（途中の失効の差し込み）。
    pub(crate) later_info: Option<FakeInfo>,
    pub(crate) info_reads: AtomicUsize,
    pub(crate) used: AtomicUsize,
    pub(crate) unused: AtomicUsize,
}

impl FakeSessions {
    pub(crate) fn ok(who: u8, auth_time_ms: i64) -> Self {
        Self {
            auth: Ok(Some(principal(who))),
            info: Ok(Some((Some(auth_time_ms), Some(SessionScope::Standard)))),
            later_info: None,
            info_reads: AtomicUsize::new(0),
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
        std::future::ready(self.unused())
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

    async fn touch_session(
        &self,
        _: &SessionId,
        _: i64,
        _: SessionTouchInterval,
    ) -> Result<SessionTouchOutcome, StoreError> {
        self.unused().map(|()| SessionTouchOutcome::Thinned)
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
        let earlier = self.info_reads.fetch_add(1, Ordering::SeqCst);
        self.later_info
            .filter(|_| earlier > 0)
            .unwrap_or(self.info)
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

/// 入口の試験が使う認証の時刻と窓（試験の値で、要件の値ではない）。
pub(crate) const AUTH_AT: i64 = 100;
pub(crate) const WINDOW: Option<std::time::Duration> =
    Some(std::time::Duration::from_millis(1_000));
/// 窓の内の最後の時刻。
pub(crate) const FRESH: i64 = AUTH_AT + 999;

#[cfg(test)]
/// 関門が拒否する入力の 1 件。
pub(crate) struct Refusal {
    pub(crate) label: &'static str,
    pub(crate) sessions: FakeSessions,
    pub(crate) now_ms: i64,
    pub(crate) window: Option<std::time::Duration>,
    pub(crate) want: super::ReauthGateRefusal,
}

#[cfg(test)]
/// 窓の端・起点・スコープ・照会の失敗・窓の設定の拒否の一覧。本人は `who`。
pub(crate) fn refusals(who: u8) -> Vec<Refusal> {
    use super::ReauthGateRefusal::{
        ReauthRequired, RecoverySession, SessionInvalid, SessionStore, WindowInvalid,
    };
    let case = |label, sessions, now_ms, window, want| Refusal {
        label,
        sessions,
        now_ms,
        window,
        want,
    };
    let ok = || FakeSessions::ok(who, AUTH_AT);
    let with_info = |info| FakeSessions { info, ..ok() };
    let standard = Some(SessionScope::Standard);
    let recovery = Some(SessionScope::RecoveryPasskeyRegistration);
    let mut cases = vec![
        case("edge", ok(), FRESH + 1, WINDOW, ReauthRequired),
        case("past", ok(), FRESH + 2, WINDOW, ReauthRequired),
        case("future", ok(), AUTH_AT - 1, WINDOW, ReauthRequired),
        case(
            "no auth time",
            with_info(Ok(Some((None, standard)))),
            FRESH,
            WINDOW,
            ReauthRequired,
        ),
        case(
            "recovery",
            with_info(Ok(Some((Some(AUTH_AT), recovery)))),
            FRESH,
            WINDOW,
            RecoverySession,
        ),
        case(
            "unassigned",
            with_info(Ok(Some((Some(AUTH_AT), None)))),
            FRESH,
            WINDOW,
            SessionInvalid,
        ),
        case(
            "no info",
            with_info(Ok(None)),
            FRESH,
            WINDOW,
            SessionInvalid,
        ),
        case(
            "unknown session",
            FakeSessions {
                auth: Ok(None),
                ..ok()
            },
            FRESH,
            WINDOW,
            SessionInvalid,
        ),
        case("unset window", ok(), FRESH, None, WindowInvalid),
        case(
            "zero window",
            ok(),
            FRESH,
            Some(std::time::Duration::ZERO),
            WindowInvalid,
        ),
        case(
            "huge window",
            ok(),
            FRESH,
            Some(std::time::Duration::MAX),
            WindowInvalid,
        ),
        case(
            "window over the limit",
            ok(),
            FRESH,
            Some(crate::auth_config::DEFAULT_REAUTH_WINDOW + std::time::Duration::from_nanos(1)),
            WindowInvalid,
        ),
    ];
    for error in [StoreError::Retryable, StoreError::Unknown] {
        cases.push(case(
            "lookup failed",
            FakeSessions {
                auth: Err(error),
                ..ok()
            },
            FRESH,
            WINDOW,
            SessionStore(error),
        ));
        cases.push(case(
            "info lookup failed",
            with_info(Err(error)),
            FRESH,
            WINDOW,
            SessionStore(error),
        ));
    }
    cases
}

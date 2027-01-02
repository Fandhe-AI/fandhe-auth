//! `session_list_display` の試験（`UISF-9`・`SESS-37`・`AUDB-47`・`LIFE-29`）。
//! 模擬の store は〔モック〕で、契約の充足の根拠にしない（契約の確かめは `db-tests`）。

use std::future::Future;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use super::{
    SessionListDisplay, SessionListRow, SessionListView, decide, require_standard_scope,
    session_list_display,
};
use crate::db_contract::{
    AuthenticatedSession, PresentedSession, PrincipalId, PrincipalSessionSummary, Recorded,
    Rejection, SessionAuthentication, SessionHandle, SessionId, SessionOriginRevocation,
    SessionReauthentication, SessionRevocation, SessionScope, SessionScopeAssignment, SessionStore,
    SessionTouchInterval, SessionTouchOutcome, StoreError,
};
use crate::reauth_gate::rejection::ReauthGateRejection;

pub(super) type Listed = Result<Vec<PrincipalSessionSummary>, StoreError>;
type Decide = fn(Listed, i64) -> SessionListDisplay;
pub(super) type Scope = Result<Option<SessionAuthentication>, StoreError>;
type Gate = fn(Scope) -> Result<(), SessionListDisplay>;

pub(super) const NOW: i64 = 1_000;

pub(super) fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = std::pin::pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

pub(super) fn principal(n: u8) -> PrincipalId {
    PrincipalId::new(vec![n]).expect("principal id")
}

pub(super) fn session(id: &str) -> SessionId {
    SessionId::new(id).expect("session id")
}

pub(super) fn viewer(id: &str, p: u8) -> AuthenticatedSession {
    AuthenticatedSession::new(session(id), principal(p))
}

pub(super) fn summary(created: i64, expires: i64, current: bool) -> PrincipalSessionSummary {
    PrincipalSessionSummary::new(created, Some(created + 1), created + 2, expires, current)
}

struct Row {
    id: &'static str,
    principal: u8,
    created_at_ms: i64,
    expires_at_ms: i64,
    revoked: bool,
}

const fn row(id: &'static str, principal: u8, created: i64, expires: i64, revoked: bool) -> Row {
    Row {
        id,
        principal,
        created_at_ms: created,
        expires_at_ms: expires,
        revoked,
    }
}

/// 本人 1 は有効 2・失効済み 1・期限切れ 1、本人 2 は有効 1。作成時刻で行を見分ける。
const ROWS: [Row; 5] = [
    row("p1-a", 1, 10, 2_000, false),
    row("p1-b", 1, 20, 2_000, false),
    row("p1-revoked", 1, 30, 2_000, true),
    row("p1-expired", 1, 40, NOW, false),
    row("p2-a", 2, 50, 2_000, false),
];

pub(super) struct Call {
    pub(super) principal: PrincipalId,
    /// 渡されたセッションが期待どおりか。値は持たない。
    pub(super) current_is_expected: bool,
    pub(super) now_ms: i64,
}

#[derive(Default)]
pub(super) struct Fake {
    pub(super) calls: Mutex<Vec<Call>>,
    /// スコープの読み出しごとの（渡されたセッションが期待どおりか, 時刻）。
    pub(super) scope_calls: Mutex<Vec<(bool, i64)>>,
    /// 2 つの照会で期待するセッション ID。
    pub(super) expected_current: &'static str,
    /// スコープの読み出しの結果。`None` は通常のスコープ。
    pub(super) scope: Option<Scope>,
    /// 一覧の照会の結果の差し替え。`None` は `ROWS` から返す。
    pub(super) listed: Option<Listed>,
}

impl Fake {
    fn list(&self, who: &PrincipalId, current: Option<&SessionId>, now_ms: i64) -> Listed {
        self.calls.lock().unwrap().push(Call {
            principal: who.clone(),
            current_is_expected: current.is_some_and(|c| c.expose() == self.expected_current),
            now_ms,
        });
        if let Some(listed) = &self.listed {
            return listed.clone();
        }
        Ok(ROWS
            .iter()
            .filter(|r| principal(r.principal) == *who)
            .filter(|r| !r.revoked && now_ms < r.expires_at_ms)
            .map(|r| {
                let is_current = current.is_some_and(|c| c.expose() == r.id);
                summary(r.created_at_ms, r.expires_at_ms, is_current)
            })
            .collect())
    }
}

#[cfg(test)]
impl SessionStore for Fake {
    fn list_principal_sessions(
        &self,
        principal: &PrincipalId,
        current: Option<&SessionId>,
        now_ms: i64,
    ) -> impl Future<Output = Listed> + Send {
        std::future::ready(self.list(principal, current, now_ms))
    }

    fn authenticate_session(
        &self,
        _presented: &PresentedSession,
        _now_ms: i64,
    ) -> impl Future<Output = Result<Option<AuthenticatedSession>, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn touch_session(
        &self,
        _id: &SessionId,
        _now_ms: i64,
        _interval: SessionTouchInterval,
    ) -> impl Future<Output = Result<SessionTouchOutcome, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn revoke_session(
        &self,
        _revocation: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn revoke_sessions_by_connection(
        &self,
        _revocation: Recorded<SessionOriginRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn record_session_reauthentication(
        &self,
        _r: Recorded<SessionReauthentication>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn session_authentication(
        &self,
        id: &SessionId,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<SessionAuthentication>, StoreError>> + Send {
        self.scope_calls
            .lock()
            .unwrap()
            .push((id.expose() == self.expected_current, now_ms));
        let standard = SessionAuthentication::new(Some(0), Some(SessionScope::Standard));
        std::future::ready(self.scope.unwrap_or(Ok(Some(standard))))
    }

    fn assign_session_scope(
        &self,
        _a: Recorded<SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

pub(super) fn shown(result: SessionListDisplay) -> SessionListView {
    match result {
        SessionListDisplay::Shown(view) => view,
        other => panic!("not shown: {other:?}"),
    }
}

fn created(view: &SessionListView) -> Vec<i64> {
    let mut all: Vec<i64> = view.rows().iter().map(|r| r.created_at_ms()).collect();
    all.sort_unstable();
    all
}

// UISF-9・SESS-37: 本人の有効な行だけが出て、操作中の印は 1 件。
#[test]
fn shows_only_valid_rows_of_the_viewer() {
    let store = Fake::default();
    let view = shown(block_on(session_list_display(
        &store,
        &viewer("p1-b", 1),
        NOW,
    )));
    assert!(created(&view) == [10, 20], "own valid rows only");
    let current: Vec<i64> = view
        .rows()
        .iter()
        .filter(|r| r.is_current())
        .map(|r| r.created_at_ms())
        .collect();
    assert!(current == [20], "exactly the current session");
}

#[test]
fn queries_once_with_the_viewer_and_the_given_time() {
    let store = Fake {
        expected_current: "p1-a",
        ..Fake::default()
    };
    let _ = block_on(session_list_display(&store, &viewer("p1-a", 1), 77));
    let scope_calls = store.scope_calls.lock().unwrap();
    assert!(*scope_calls == [(true, 77)], "one scope read as given");
    let calls = store.calls.lock().unwrap();
    assert!(calls.len() == 1, "one call");
    assert!(calls[0].principal == principal(1), "viewer principal");
    assert!(calls[0].current_is_expected, "viewer session");
    assert!(calls[0].now_ms == 77, "time as given");
}

#[test]
fn session_of_another_principal_shows_nothing() {
    let store = Fake::default();
    let got = block_on(session_list_display(&store, &viewer("p2-a", 1), NOW));
    assert!(got == SessionListDisplay::Invalid, "mismatched pair");
}

/// 表の行: 名前・スコープの読み出しの結果・期待。
fn scope_cases() -> Vec<(&'static str, Scope, Result<(), SessionListDisplay>)> {
    use SessionListDisplay::{Invalid, RecoverySession, Unavailable};
    let with = |scope| Ok(Some(SessionAuthentication::new(Some(0), scope)));
    vec![
        ("standard", with(Some(SessionScope::Standard)), Ok(())),
        (
            "recovery",
            with(Some(SessionScope::RecoveryPasskeyRegistration)),
            Err(RecoverySession),
        ),
        ("unsaved scope", with(None), Err(Invalid)),
        ("no session", Ok(None), Err(Invalid)),
        ("retryable", Err(StoreError::Retryable), Err(Unavailable)),
        ("unknown", Err(StoreError::Unknown), Err(Unavailable)),
        (
            "rejected",
            Err(StoreError::Rejected(Rejection::Expired)),
            Err(Unavailable),
        ),
    ]
}

fn scope_violations(f: Gate) -> Vec<&'static str> {
    scope_cases()
        .into_iter()
        .filter_map(|(name, scope, expected)| (f(scope) != expected).then_some(name))
        .collect()
}

// LIFE-29: 通常のスコープでなければ一覧を照会せず、行を出さない。
#[test]
fn only_standard_scope_reaches_the_list() {
    for (name, scope, expected) in scope_cases() {
        let store = Fake {
            scope: Some(scope),
            ..Fake::default()
        };
        let got = block_on(session_list_display(&store, &viewer("p1-a", 1), NOW));
        let calls = store.calls.lock().unwrap().len();
        assert!(store.scope_calls.lock().unwrap().len() == 1, "{name}");
        match expected {
            Ok(()) => {
                assert!(matches!(got, SessionListDisplay::Shown(_)), "{name}");
                assert!(calls == 1, "{name}");
            }
            Err(refused) => {
                assert!(got == refused, "{name}");
                assert!(calls == 0, "{name}");
            }
        }
    }
}

#[test]
fn scope_table_holds() {
    assert_eq!(scope_violations(require_standard_scope), [""; 0]);
}

// 陰性対照: 緩めたスコープの判定を表の検査が違反にする。
#[test]
fn loosened_scope_gates_are_detected() {
    fn ignores_scope(_scope: Scope) -> Result<(), SessionListDisplay> {
        Ok(())
    }
    fn unsaved_as_standard(scope: Scope) -> Result<(), SessionListDisplay> {
        match scope {
            Ok(Some(a)) if a.scope().is_none() => Ok(()),
            other => require_standard_scope(other),
        }
    }
    fn failure_passes(scope: Scope) -> Result<(), SessionListDisplay> {
        match scope {
            Err(_) => Ok(()),
            other => require_standard_scope(other),
        }
    }
    fn recovery_as_invalid(scope: Scope) -> Result<(), SessionListDisplay> {
        require_standard_scope(scope).map_err(|refused| match refused {
            SessionListDisplay::RecoverySession => SessionListDisplay::Invalid,
            other => other,
        })
    }
    fn unsaved_as_recovery(scope: Scope) -> Result<(), SessionListDisplay> {
        match scope {
            Ok(Some(a)) if a.scope().is_none() => Err(SessionListDisplay::RecoverySession),
            other => require_standard_scope(other),
        }
    }
    assert!(scope_violations(recovery_as_invalid).contains(&"recovery"));
    assert!(scope_violations(unsaved_as_recovery).contains(&"unsaved scope"));
    assert!(scope_violations(ignores_scope).contains(&"recovery"));
    assert!(scope_violations(unsaved_as_standard).contains(&"unsaved scope"));
    assert!(scope_violations(failure_passes).contains(&"unknown"));
}

/// 表示する行の作成時刻か、表示しない結果。
type Expected = Result<Vec<i64>, SessionListDisplay>;

/// 表の行: 名前・照会の結果・期待。
fn cases() -> Vec<(&'static str, Listed, Expected)> {
    use SessionListDisplay::{Invalid, Unavailable};
    let live = |c, current| summary(c, NOW + 1, current);
    let dead = |c, current| summary(c, NOW, current);
    vec![
        ("one current", Ok(vec![live(1, true)]), Ok(vec![1])),
        (
            "expired rows are dropped",
            Ok(vec![
                live(1, true),
                dead(2, false),
                summary(3, NOW - 1, false),
            ]),
            Ok(vec![1]),
        ),
        (
            "expired current does not count twice",
            Ok(vec![live(1, true), dead(2, true)]),
            Ok(vec![1]),
        ),
        (
            "current row expired",
            Ok(vec![dead(1, true), live(2, false)]),
            Err(Invalid),
        ),
        ("empty", Ok(vec![]), Err(Invalid)),
        ("no current", Ok(vec![live(1, false)]), Err(Invalid)),
        (
            "two current",
            Ok(vec![live(1, true), live(2, true)]),
            Err(Unavailable),
        ),
        ("retryable", Err(StoreError::Retryable), Err(Unavailable)),
        ("unknown", Err(StoreError::Unknown), Err(Unavailable)),
        (
            "rejected",
            Err(StoreError::Rejected(Rejection::Expired)),
            Err(Unavailable),
        ),
    ]
}

/// 表と食い違う行の名前を返す。
fn violations(f: Decide) -> Vec<&'static str> {
    cases()
        .into_iter()
        .filter_map(|(name, listed, expected)| {
            let got = match f(listed, NOW) {
                SessionListDisplay::Shown(view) => Ok(created(&view)),
                other => Err(other),
            };
            (got != expected).then_some(name)
        })
        .collect()
}

#[test]
fn decision_table_holds() {
    assert_eq!(violations(decide), [""; 0]);
}

// 陰性対照: 緩めた実装を表の検査が違反にする。
#[test]
fn loosened_implementations_are_detected() {
    fn keeps_expired(listed: Listed, _now_ms: i64) -> SessionListDisplay {
        decide(listed, i64::MIN)
    }
    fn failure_as_empty(listed: Listed, now_ms: i64) -> SessionListDisplay {
        match listed {
            Ok(rows) => decide(Ok(rows), now_ms),
            Err(_) => SessionListDisplay::Shown(SessionListView { rows: Vec::new() }),
        }
    }
    fn ignores_current_count(listed: Listed, now_ms: i64) -> SessionListDisplay {
        let Ok(listed) = listed else {
            return SessionListDisplay::Unavailable;
        };
        let rows = listed
            .iter()
            .filter(|s| now_ms < s.expires_at_ms())
            .map(|s| SessionListRow {
                created_at_ms: s.created_at_ms(),
                last_active_at_ms: s.last_active_at_ms(),
                is_current: s.is_current(),
                handle: s.handle().cloned(),
            })
            .collect();
        SessionListDisplay::Shown(SessionListView { rows })
    }
    assert!(violations(keeps_expired).contains(&"expired rows are dropped"));
    assert!(violations(failure_as_empty).contains(&"unknown"));
    assert!(violations(ignores_current_count).contains(&"two current"));
}

// UISF-9: いま持つ行の欄を固定する（ブラウザと OS・国は未決の残り）。欄を足すとこの分解がコンパイルできなくなる。
#[test]
fn row_carries_only_the_listed_items() {
    let view = shown(decide(Ok(vec![summary(5, NOW + 1, true)]), NOW));
    let [row] = view.rows() else {
        panic!("one row");
    };
    let SessionListRow {
        created_at_ms,
        last_active_at_ms,
        is_current,
        handle,
    } = row;
    let (created_at_ms, last_active_at_ms, is_current) =
        (*created_at_ms, *last_active_at_ms, *is_current);
    assert!(
        handle.is_none() && row.handle().is_none(),
        "no made-up handle"
    );
    assert!(created_at_ms == 5 && last_active_at_ms == 7 && is_current);
    assert!(row.created_at_ms() == 5 && row.last_active_at_ms() == 7 && row.is_current());
}

// SESS-29・SESS-37: 行は store が返した識別子をそのまま持ち、無い行は `None` のままで、`Debug` に出ない。
#[test]
fn row_keeps_the_listed_handle_without_showing_it() {
    let text = format!("{}A", "h".repeat(21));
    let handle = SessionHandle::new(text.clone()).expect("canonical");
    let listed = vec![
        summary(5, NOW + 1, true).with_handle(handle),
        summary(6, NOW + 1, false),
    ];
    let display = decide(Ok(listed), NOW);
    let shown_text = format!("{display:?}{display:#?}");
    assert!(!shown_text.contains(&text), "handle leaked");
    let view = shown(display);
    let [with, without] = view.rows() else {
        panic!("two rows");
    };
    assert!(with.handle().is_some_and(|h| h.as_str() == text), "kept");
    assert!(without.handle().is_none(), "no made-up handle");
}

// LIFE-29・IRUI-15: 有効な復旧セッションは 403 の種類で、無効と分ける。`None` は成功の意味ではない。
#[test]
fn only_session_refusals_carry_an_outward_kind() {
    let invalid = SessionListDisplay::Invalid.session_rejection();
    assert!(invalid == Some(ReauthGateRejection::SessionInvalid));
    let recovery = SessionListDisplay::RecoverySession.session_rejection();
    let Some(ReauthGateRejection::RecoverySession(kind)) = recovery else {
        panic!("recovery kind");
    };
    assert!(kind.status() == 403);
    let shown = decide(Ok(vec![summary(1, NOW + 1, true)]), NOW);
    assert!(shown.session_rejection().is_none());
    assert!(
        SessionListDisplay::Unavailable
            .session_rejection()
            .is_none()
    );
}

// SECR-23: 結果の `Debug` にセッション ID と本人 ID が出ない。
#[test]
fn debug_has_no_identifier() {
    let marker = ["marker", "session"].join("-");
    let who = PrincipalId::new(vec![201, 202, 203]).expect("principal id");
    let unknown = AuthenticatedSession::new(session(&marker), who);
    let store = Fake::default();
    let empty = block_on(session_list_display(&store, &unknown, NOW));
    let own = block_on(session_list_display(&store, &viewer("p1-b", 1), NOW));
    assert!(matches!(own, SessionListDisplay::Shown(_)), "shown case");
    let text = format!("{empty:?}{empty:#?}{own:?}{own:#?}");
    assert!(!text.contains(&marker), "no session id");
    assert!(!text.contains("p1-b"), "no session id of a shown row");
    assert!(!text.contains("201"), "no principal id");
}

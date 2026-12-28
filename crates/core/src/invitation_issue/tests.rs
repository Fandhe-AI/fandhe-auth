//! 招待の発行の入口の試験（`SESS-38`・`SESS-45`・`HOST-13`・`HOST-15`）。組込み先の認可・監査の送り先・状態を変える側は
//! 〔モック〕で、充足や確定の根拠にしない（`ACPT-7`）。

use core::future::Future;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::{
    InvitationIssueEffect, InvitationIssueError, InvitationIssueRequest,
    issue_invitation_with_session,
};
use crate::auth_event_sink::SinkError;
use crate::auth_event_sink::fake::{FakeAuthEventSink, Injected as SinkInjected};
use crate::db_contract::{ActingSessionCondition, PrincipalRole};
use crate::host_authorizer::audit::AdminAuditDeps;
use crate::host_authorizer::fake::{ALL_FAILURES, FakeHostAuthorizer, Injected};
use crate::host_authorizer::{AdminAction, Decision, HostAuthorized, ResourceId, principal_ref};
use crate::ports::Clock;
use crate::reauth_gate::ReauthGateRefusal;
use crate::reauth_gate::fake_tests::{
    AUTH_AT, FRESH, FakeSessions, WINDOW, presented, principal, refusals,
};
use crate::session_value::completion_tests::block_on;

const WHO: u8 = 1;
const ALLOW: Injected = Injected::Respond(Decision::Allow);

struct FixedClock;

impl Clock for FixedClock {
    fn now(&self) -> i64 {
        FRESH
    }
}

/// 呼ばれた回数と、受けた条件。
struct IssueCounting<'a>(&'a AtomicUsize, &'a Mutex<Vec<ActingSessionCondition>>);

impl InvitationIssueEffect for IssueCounting<'_> {
    type Output = u8;

    fn apply(
        self,
        _: &HostAuthorized<'_>,
        acting: ActingSessionCondition,
        role: PrincipalRole,
    ) -> impl Future<Output = u8> + Send {
        assert!(role == PrincipalRole::Member);
        self.0.fetch_add(1, Ordering::SeqCst);
        self.1.lock().unwrap().push(acting);
        async { 7 }
    }
}

struct IssueRun {
    got: Result<u8, InvitationIssueError>,
    host: FakeHostAuthorizer,
    sink: FakeAuthEventSink,
    effects: usize,
    conditions: Vec<ActingSessionCondition>,
}

fn run(
    sessions: &FakeSessions,
    host: Injected,
    sink: SinkInjected,
    human_confirmed: bool,
    now_ms: i64,
    window: Option<std::time::Duration>,
) -> IssueRun {
    let host = FakeHostAuthorizer::always(host);
    let sink = FakeAuthEventSink::always(sink);
    let effects = AtomicUsize::new(0);
    let conditions = Mutex::default();
    let presented = presented();
    let resource = ResourceId::new("tst-resource").expect("resource");
    let request = InvitationIssueRequest {
        presented: &presented,
        resource: &resource,
        role: PrincipalRole::Member,
        human_confirmed,
        now_ms,
        window,
    };
    let deps = AdminAuditDeps {
        host: &host,
        sink: &sink,
        clock: &FixedClock,
    };
    let got = block_on(issue_invitation_with_session(
        sessions,
        &deps,
        request,
        IssueCounting(&effects, &conditions),
    ));
    IssueRun {
        got,
        host,
        sink,
        effects: effects.load(Ordering::SeqCst),
        conditions: conditions.into_inner().unwrap(),
    }
}

// SESS-38: 窓の内では認可の後に 1 回だけ呼び、操作者はセッションの本人。成功の監査はここで作らない。
#[test]
fn a_recent_authentication_issues_once() {
    let sessions = FakeSessions::ok(WHO, AUTH_AT);
    let r = run(&sessions, ALLOW, SinkInjected::Accept, true, FRESH, WINDOW);
    assert!(matches!(r.got, Ok(7)));
    assert!(r.effects == 1 && r.sink.calls() == 0);
    let requests = r.host.requests();
    assert!(requests.len() == 1);
    let (actor, action, _) = &requests[0];
    assert!(actor.as_str() == principal_ref(&principal(WHO)));
    assert!(*action == AdminAction::Invite);
    // 条件の本人は認可に問うた操作者と同じで、セッションと時刻は照会のもの。
    assert!(r.conditions.len() == 1);
    let acting = &r.conditions[0];
    assert!(actor.as_str() == principal_ref(acting.principal()));
    assert!(acting.session().expose() == "tst-id");
    assert!(acting.at_ms() == FRESH);
}

// SESS-38・SESS-45・HOST-15: 関門の拒否は effect を呼ばない。認可の前の拒否は監査が無く、後の拒否は 1 件。
#[test]
fn a_gate_refusal_issues_nothing() {
    for case in refusals(WHO) {
        let r = run(
            &case.sessions,
            ALLOW,
            SinkInjected::Accept,
            true,
            case.now_ms,
            case.window,
        );
        let label = case.label;
        let error = r.got.expect_err(label);
        assert!(error.gate_refusal() == Some(case.want), "{label}");
        assert!(r.effects == 0, "{label}: no effect");
        let asked = usize::from(case.want == ReauthGateRefusal::ReauthRequired);
        assert!(r.host.calls() == asked, "{label}: host calls");
        assert!(r.sink.calls() == asked, "{label}: audit");
        assert!(case.sessions.unused.load(Ordering::SeqCst) == 0);
    }
}

// HOST-15・SESS-45: 認可の拒否と窓切れが重なっても、再認証を促さない。
#[test]
fn a_denied_operator_is_never_asked_to_reauthenticate() {
    for deny in ALL_FAILURES {
        for now_ms in [FRESH, FRESH + 1] {
            let sessions = FakeSessions::ok(WHO, AUTH_AT);
            let r = run(&sessions, deny, SinkInjected::Accept, true, now_ms, WINDOW);
            let error = r.got.expect_err("denied");
            assert!(error.gate_refusal().is_none());
            assert!(r.effects == 0 && r.sink.calls() == 1);
        }
    }
}

#[test]
fn an_unconfirmed_request_is_refused_without_a_dedicated_error() {
    let sessions = FakeSessions::ok(WHO, AUTH_AT);
    let r = run(&sessions, ALLOW, SinkInjected::Accept, false, FRESH, WINDOW);
    assert!(r.got.expect_err("refused").gate_refusal().is_none());
    assert!(r.effects == 0 && r.sink.calls() == 1);
}

// HOST-12: 監査の記録の失敗は拒否を変えず、成否を一緒に返す。
#[test]
fn a_failed_audit_record_keeps_the_refusal() {
    let sessions = FakeSessions::ok(WHO, AUTH_AT);
    let sink = SinkInjected::Fail(SinkError::Unknown);
    let r = run(&sessions, ALLOW, sink, true, FRESH + 1, WINDOW);
    let Err(InvitationIssueError::Refused {
        reauth,
        refused,
        recorded,
    }) = r.got
    else {
        panic!("not refused after authorization");
    };
    assert!(reauth == Some(ReauthGateRefusal::ReauthRequired));
    assert!(refused.to_string() == "admin operation not permitted");
    assert!(recorded == Err(SinkError::Unknown));
    assert!(r.effects == 0);
}

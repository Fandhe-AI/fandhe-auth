//! 再招待の発行の入口の骨組みの試験（`SESS-38`・`SESS-45`・`HOST-13`・`HOST-15`）。組込み先の認可・監査の送り先・
//! 発行する側は〔モック〕で、充足や確定の根拠にしない（`ACPT-7`）。

use core::future::Future;
use std::sync::Mutex;
use std::sync::atomic::Ordering;
use std::time::Duration;

use super::{ReinviteIssueEffect, ReinviteIssueRequest, issue_reinvite_with_session};
use crate::auth_event_sink::SinkError;
use crate::auth_event_sink::fake::{FakeAuthEventSink, Injected as SinkInjected};
use crate::db_contract::{ActingSessionCondition, PrincipalId};
use crate::host_authorizer::audit::AdminAuditDeps;
use crate::host_authorizer::fake::{ALL_FAILURES, FakeHostAuthorizer, Injected};
use crate::host_authorizer::human_approval::HumanConfirmationMethod;
use crate::host_authorizer::reinvite_entry::{
    AdminReinviteBody, ReinviteConfirmation, accept_admin_body,
};
use crate::host_authorizer::{AdminAction, Decision, HostAuthorized, principal_ref};
use crate::invitation_issue::InvitationIssueError;
use crate::ports::Clock;
use crate::reauth_gate::ReauthGateRefusal;
use crate::reauth_gate::fake_tests::{
    AUTH_AT, FRESH, FakeSessions, WINDOW, presented, principal, refusals,
};
use crate::session_value::completion_tests::block_on;

const WHO: u8 = 1;
const TARGET: u8 = 2;
const ALLOW: Injected = Injected::Respond(Decision::Allow);
const METHODS: [HumanConfirmationMethod; 3] = [
    HumanConfirmationMethod::InPerson,
    HumanConfirmationMethod::Phone,
    HumanConfirmationMethod::VideoCall,
];

struct FixedClock;

impl Clock for FixedClock {
    fn now(&self) -> i64 {
        FRESH
    }
}

type Received = (ActingSessionCondition, PrincipalId, ReinviteConfirmation);

/// 受けた引数を呼ばれた順に残す。
struct Recording<'a>(&'a Mutex<Vec<Received>>);

impl ReinviteIssueEffect for Recording<'_> {
    type Output = u8;

    fn apply(
        self,
        _: &HostAuthorized<'_>,
        acting: ActingSessionCondition,
        target: PrincipalId,
        confirmation: ReinviteConfirmation,
    ) -> impl Future<Output = u8> + Send {
        self.0.lock().unwrap().push((acting, target, confirmation));
        async { 7 }
    }
}

struct Run {
    got: Result<u8, InvitationIssueError>,
    host: FakeHostAuthorizer,
    sink: FakeAuthEventSink,
    received: Vec<Received>,
}

fn run(
    sessions: &FakeSessions,
    host: Injected,
    sink: SinkInjected,
    method: HumanConfirmationMethod,
    now_ms: i64,
    window: Option<Duration>,
) -> Run {
    let host = FakeHostAuthorizer::always(host);
    let sink = FakeAuthEventSink::always(sink);
    let received = Mutex::default();
    let presented = presented();
    let confirmation = accept_admin_body(AdminReinviteBody {
        human_confirmed: Some(true),
        method: Some(method),
        attestation_id: Some("tst-attestation"),
    })
    .expect("confirmation");
    let request = ReinviteIssueRequest {
        presented: &presented,
        target: principal(TARGET),
        confirmation,
        now_ms,
        window,
    };
    let deps = AdminAuditDeps {
        host: &host,
        sink: &sink,
        clock: &FixedClock,
    };
    let got = block_on(issue_reinvite_with_session(
        sessions,
        &deps,
        request,
        Recording(&received),
    ));
    Run {
        got,
        host,
        sink,
        received: received.into_inner().unwrap(),
    }
}

// LIFE-40・SESS-38・HOST-13: 窓の内では 1 回だけ呼ぶ。操作者はセッションの本人、対象と確認は要求のもの。
#[test]
fn a_recent_authentication_issues_once_for_the_authorized_target() {
    for method in METHODS {
        let sessions = FakeSessions::ok(WHO, AUTH_AT);
        let r = run(
            &sessions,
            ALLOW,
            SinkInjected::Accept,
            method,
            FRESH,
            WINDOW,
        );
        assert!(matches!(r.got, Ok(7)));
        assert!(r.sink.calls() == 0);
        let requests = r.host.requests();
        assert!(requests.len() == 1);
        let (actor, action, resource) = &requests[0];
        assert!(actor.as_str() == principal_ref(&principal(WHO)));
        assert!(*action == AdminAction::Reinvite);
        assert!(resource.as_str() == principal_ref(&principal(TARGET)));
        assert!(r.received.len() == 1);
        let (acting, target, confirmation) = &r.received[0];
        assert!(*acting.principal() == principal(WHO));
        assert!(acting.session().expose() == "tst-id");
        assert!(acting.at_ms() == FRESH);
        assert!(*target == principal(TARGET));
        assert!(confirmation.human_confirmed());
        assert!(confirmation.attestation().method() == method);
        assert!(confirmation.attestation().id().as_str() == "tst-attestation");
    }
}

// SESS-38・SESS-45・HOST-15: 関門の拒否は発行しない。認可の前の拒否は監査が無く、後の拒否は 1 件。
#[test]
fn a_gate_refusal_issues_nothing() {
    for case in refusals(WHO) {
        let r = run(
            &case.sessions,
            ALLOW,
            SinkInjected::Accept,
            HumanConfirmationMethod::InPerson,
            case.now_ms,
            case.window,
        );
        let label = case.label;
        let error = r.got.expect_err(label);
        assert!(error.gate_refusal() == Some(case.want), "{label}");
        assert!(r.received.is_empty(), "{label}: no effect");
        let asked = usize::from(case.want == ReauthGateRefusal::ReauthRequired);
        assert!(r.host.calls() == asked, "{label}: host calls");
        assert!(r.sink.calls() == asked, "{label}: audit");
        assert!(case.sessions.unused.load(Ordering::SeqCst) == 0);
    }
}

// HOST-15・SESS-45: 認可の拒否と失敗は発行せず、窓切れが重なっても再認証を促さない。
#[test]
fn a_denied_operator_is_refused_without_a_reauth_prompt() {
    for deny in ALL_FAILURES {
        for now_ms in [FRESH, FRESH + 1] {
            let sessions = FakeSessions::ok(WHO, AUTH_AT);
            let method = HumanConfirmationMethod::Phone;
            let r = run(
                &sessions,
                deny,
                SinkInjected::Accept,
                method,
                now_ms,
                WINDOW,
            );
            let error = r.got.expect_err("denied");
            assert!(error.gate_refusal().is_none());
            assert!(r.received.is_empty() && r.sink.calls() == 1);
        }
    }
}

// HOST-12: 監査の記録の失敗は拒否を変えず、成否を一緒に返す。
#[test]
fn a_failed_audit_record_keeps_the_refusal() {
    let sessions = FakeSessions::ok(WHO, AUTH_AT);
    let sink = SinkInjected::Fail(SinkError::Unknown);
    let method = HumanConfirmationMethod::VideoCall;
    let r = run(&sessions, ALLOW, sink, method, FRESH + 1, WINDOW);
    let Err(InvitationIssueError::Refused {
        reauth, recorded, ..
    }) = r.got
    else {
        panic!("not refused after authorization");
    };
    assert!(reauth == Some(ReauthGateRefusal::ReauthRequired));
    assert!(recorded == Err(SinkError::Unknown));
    assert!(r.received.is_empty());
}

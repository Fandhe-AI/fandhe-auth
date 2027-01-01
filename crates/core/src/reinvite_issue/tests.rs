//! 再招待の発行の入口の試験（`SESS-38`・`SESS-45`・`HOST-13`・`HOST-15`・`LIFE-40`・`HAPR-8`・`HAPR-10`）。
//! 組込み先の認可・監査の送り先・発行する側は〔モック〕で、充足や確定の根拠にしない（`ACPT-7`）。

use core::future::Future;
use std::sync::Mutex;
use std::sync::atomic::Ordering;
use std::time::Duration;

use super::{
    ReinviteIssueEffect, ReinviteIssueError, ReinviteIssueRequest, issue_reinvite_with_session,
};
use crate::auth_event_sink::SinkError;
use crate::auth_event_sink::fake::{FakeAuthEventSink, Injected as SinkInjected};
use crate::db_contract::{ActingSessionCondition, PrincipalId};
use crate::host_authorizer::audit::AdminAuditDeps;
use crate::host_authorizer::fake::{ALL_FAILURES, FakeHostAuthorizer, Injected};
use crate::host_authorizer::human_approval::HumanConfirmationMethod;
use crate::host_authorizer::reinvite_entry::ReinviteEntryRejected;
use crate::host_authorizer::reinvite_entry::{AdminReinviteBody, ReinviteConfirmation};
use crate::host_authorizer::{AdminAction, Decision, HostAuthorized, principal_ref};
use crate::invitation_issue::InvitationIssueError;
use crate::ports::Clock;
use crate::reauth_gate::ReauthGateRefusal;
use crate::reauth_gate::fake_tests::{
    AUTH_AT, FRESH, FakeSessions, WINDOW, presented, principal, refusals,
};
use crate::reauth_gate::rejection::ReauthGateRejection;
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
    got: Result<u8, ReinviteIssueError>,
    host: FakeHostAuthorizer,
    sink: FakeAuthEventSink,
    received: Vec<Received>,
}

/// 本文を組み立てる唯一の箇所。
fn body(
    human_confirmed: Option<bool>,
    method: Option<HumanConfirmationMethod>,
    attestation_id: Option<&str>,
) -> AdminReinviteBody<'_> {
    AdminReinviteBody {
        human_confirmed,
        method,
        attestation_id,
    }
}

/// 関門・認可の拒否を取り出す。本文の拒否なら失敗させる。
fn refused(got: Result<u8, ReinviteIssueError>) -> InvitationIssueError {
    match got {
        Err(ReinviteIssueError::Refused(error)) => error,
        _ => panic!("not refused by the gate or the authorization"),
    }
}

fn run(
    sessions: &FakeSessions,
    host: Injected,
    sink: SinkInjected,
    method: HumanConfirmationMethod,
    now_ms: i64,
    window: Option<Duration>,
) -> Run {
    let body = body(Some(true), Some(method), Some("tst-attestation"));
    let target = principal(TARGET);
    run_body(sessions, host, sink, body, target, now_ms, window)
}

fn run_body(
    sessions: &FakeSessions,
    host: Injected,
    sink: SinkInjected,
    body: AdminReinviteBody<'_>,
    target: PrincipalId,
    now_ms: i64,
    window: Option<Duration>,
) -> Run {
    let host = FakeHostAuthorizer::always(host);
    let sink = FakeAuthEventSink::always(sink);
    let received = Mutex::default();
    let presented = presented();
    let request = ReinviteIssueRequest {
        presented: &presented,
        target,
        body,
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

/// 再認証を促す専用のエラーに畳まれるか（`SESS-45`）。状態コードとコードは仮の値（`TODO(TASK-34)`）。
fn is_dedicated(refusal: ReauthGateRefusal) -> bool {
    matches!(refusal.fold(), ReauthGateRejection::ReauthRequired(e)
        if e.status() == 403 && e.code() == "reauth_required")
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
        let error = refused(r.got);
        assert!(error.gate_refusal() == Some(case.want), "{label}");
        assert!(
            error.gate_refusal().is_some_and(is_dedicated)
                == (case.want == ReauthGateRefusal::ReauthRequired),
            "{label}: dedicated error"
        );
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
            let error = refused(r.got);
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
    let InvitationIssueError::Refused {
        reauth, recorded, ..
    } = refused(r.got)
    else {
        panic!("not refused after authorization");
    };
    assert!(reauth == Some(ReauthGateRefusal::ReauthRequired));
    assert!(recorded == Err(SinkError::Unknown));
    assert!(r.received.is_empty());
}

/// 欠陥を 1 種類だけ持つ本文。`i` で方法を巡回する。
type Defect = (
    &'static str,
    fn(HumanConfirmationMethod) -> AdminReinviteBody<'static>,
);

/// 65 文字。
const TOO_LONG: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0";

const DEFECTS: [Defect; 9] = [
    ("no flag", |m| body(None, Some(m), Some("tst-attestation"))),
    ("no note", |_| body(Some(true), None, None)),
    ("false flag", |m| {
        body(Some(false), Some(m), Some("tst-attestation"))
    }),
    ("empty id", |m| body(Some(true), Some(m), Some(""))),
    ("no method", |_| {
        body(Some(true), None, Some("tst-attestation"))
    }),
    ("no id", |m| body(Some(true), Some(m), None)),
    ("bad character", |m| {
        body(Some(true), Some(m), Some("tst attestation"))
    }),
    ("control character", |m| {
        body(Some(true), Some(m), Some("tst-attestation\n"))
    }),
    ("too long", |m| body(Some(true), Some(m), Some(TOO_LONG))),
];

/// 分類ごとの件数。
const PER_DEFECT: u8 = 100;

/// `i` 件目の対象。件ごとに違い、操作者とは重ならない。
fn target_of(i: u8) -> PrincipalId {
    principal(TARGET + i)
}

fn is_entry_rejection(got: &Result<u8, ReinviteIssueError>) -> bool {
    matches!(got, Err(ReinviteIssueError::Entry(ReinviteEntryRejected)))
}

fn assert_nothing_asked(r: &Run, sessions: &FakeSessions, label: &str) {
    assert!(is_entry_rejection(&r.got), "{label}");
    assert!(r.received.is_empty(), "{label}: no effect");
    assert!(r.host.calls() == 0 && r.sink.calls() == 0, "{label}");
    assert!(sessions.used.load(Ordering::SeqCst) == 0, "{label}");
    assert!(sessions.unused.load(Ordering::SeqCst) == 0, "{label}");
}

// LIFE-40・HAPR-8・HAPR-10: 確認の明示か注記を欠く要求は、他が全部そろっていても 1 件も発行しない。
#[test]
fn a_missing_confirmation_or_note_issues_nothing() {
    for (label, make) in DEFECTS {
        let mut rejected = 0;
        let mut issued = 0;
        for i in 0..PER_DEFECT {
            let sessions = FakeSessions::ok(WHO, AUTH_AT);
            let body = make(METHODS[usize::from(i) % METHODS.len()]);
            let r = run_body(
                &sessions,
                ALLOW,
                SinkInjected::Accept,
                body,
                target_of(i),
                FRESH,
                WINDOW,
            );
            assert_nothing_asked(&r, &sessions, label);
            rejected += usize::from(is_entry_rejection(&r.got));
            issued += r.received.len();
        }
        assert!(rejected == usize::from(PER_DEFECT), "{label}");
        assert!(issued == 0, "{label}");
    }
}

// 陽性の対照: 欠陥の無い本文なら、同じ件数の要求が 1 件につき 1 回発行する。
#[test]
fn the_repaired_requests_each_issue_once() {
    let mut issued = 0;
    for (label, _) in DEFECTS {
        for i in 0..PER_DEFECT {
            let sessions = FakeSessions::ok(WHO, AUTH_AT);
            let method = METHODS[usize::from(i) % METHODS.len()];
            let body = body(Some(true), Some(method), Some("tst-attestation"));
            let r = run_body(
                &sessions,
                ALLOW,
                SinkInjected::Accept,
                body,
                target_of(i),
                FRESH,
                WINDOW,
            );
            assert!(matches!(r.got, Ok(7)), "{label}");
            assert!(r.received.len() == 1, "{label}");
            assert!(r.received[0].1 == target_of(i), "{label}");
            issued += r.received.len();
        }
    }
    assert!(issued == DEFECTS.len() * usize::from(PER_DEFECT));
}

// HAPR-9・HAPR-10: 本文の拒否は、セッション・認可の状態によらず同じで、どの口にも問わない。
#[test]
fn an_entry_rejection_does_not_depend_on_the_session_or_the_authorization() {
    for (label, make) in DEFECTS {
        for case in refusals(WHO) {
            let r = run_body(
                &case.sessions,
                ALLOW,
                SinkInjected::Accept,
                make(HumanConfirmationMethod::Phone),
                principal(TARGET),
                case.now_ms,
                case.window,
            );
            assert_nothing_asked(&r, &case.sessions, label);
        }
        for deny in ALL_FAILURES {
            let sessions = FakeSessions::ok(WHO, AUTH_AT);
            let r = run_body(
                &sessions,
                deny,
                SinkInjected::Accept,
                make(HumanConfirmationMethod::Phone),
                principal(TARGET),
                FRESH,
                WINDOW,
            );
            assert_nothing_asked(&r, &sessions, label);
        }
    }
}

// SECR-23: 拒否の `Debug` に注記の ID が出ない。
#[test]
fn an_entry_rejection_does_not_print_the_note_id() {
    let sessions = FakeSessions::ok(WHO, AUTH_AT);
    let body = body(None, None, Some("tst-marker-id"));
    let r = run_body(
        &sessions,
        ALLOW,
        SinkInjected::Accept,
        body,
        principal(TARGET),
        FRESH,
        WINDOW,
    );
    assert!(is_entry_rejection(&r.got));
    let printed = format!("{:?}", r.got);
    assert!(!printed.contains("tst-marker-id"));
}

mod refusal_count_tests;
mod store_tests;

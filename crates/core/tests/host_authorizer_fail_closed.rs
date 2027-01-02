//! 公開の認可の口の外からの試験（`HOST-12`・`HOST-13`・`HOST-15`・`LIFE-40`）。
//! 管理操作・認可・監査の送り先は模擬（〔モック〕）。期待の語は本番の `match` から導かず、リテラルの表で書く。

use core::future::{Future, pending};
use core::pin::pin;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};
use std::sync::Mutex;

use fandhe_auth_core::auth_event_sink::{AuthEvent, AuthEventSink, SinkError};
use fandhe_auth_core::host_authorizer::{
    ActorId, AdminAction, AuthorizeError, Decision, HostAuthorizer, ResourceId,
    authorize_admin_action_recorded,
};
use fandhe_auth_core::ports::Clock;

const AT: i64 = 1_234_567;

const ACTIONS: [(AdminAction, &str); 12] = [
    (AdminAction::Invite, "invite"),
    (AdminAction::Reinvite, "reinvite"),
    (AdminAction::Suspend, "suspend"),
    (AdminAction::IssueApiKey, "api_key_issue"),
    (AdminAction::RevokeApiKey, "api_key_revoke"),
    (AdminAction::Resume, "resume"),
    (AdminAction::Delete, "delete"),
    (AdminAction::DelegateApiKeyScope, "api_key_scope_delegate"),
    (AdminAction::InviteAdministrator, "invite_administrator"),
    (AdminAction::RevokeInvitation, "revoke_invitation"),
    (AdminAction::ListInvitations, "list_invitations"),
    (AdminAction::DeleteOwnPrincipal, "delete_own"),
];

const FAILURES: [(Result<Decision, AuthorizeError>, &str); 4] = [
    (Ok(Decision::Deny), "host_denied"),
    (Err(AuthorizeError::Unavailable), "host_unavailable"),
    (Err(AuthorizeError::Timeout), "host_timeout"),
    (Err(AuthorizeError::Failed), "host_failed"),
];

const SINK_RESULTS: [Result<(), SinkError>; 4] = [
    Ok(()),
    Err(SinkError::Retryable),
    Err(SinkError::Unknown),
    Err(SinkError::Timeout),
];

struct Host {
    result: Result<Decision, AuthorizeError>,
    calls: AtomicUsize,
}

impl Host {
    fn new(result: Result<Decision, AuthorizeError>) -> Self {
        Self {
            result,
            calls: AtomicUsize::new(0),
        }
    }
}

impl HostAuthorizer for Host {
    fn authorize(
        &self,
        _: &ActorId,
        _: AdminAction,
        _: &ResourceId,
    ) -> impl Future<Output = Result<Decision, AuthorizeError>> + Send {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let r = self.result;
        async move { r }
    }
}

struct Never;

impl HostAuthorizer for Never {
    fn authorize(
        &self,
        _: &ActorId,
        _: AdminAction,
        _: &ResourceId,
    ) -> impl Future<Output = Result<Decision, AuthorizeError>> + Send {
        pending()
    }
}

/// 受けた件数を積み、決めた結果を返す送り先。`None` は応答なし。
struct Sink {
    result: Option<Result<(), SinkError>>,
    events: Mutex<Vec<AuthEvent>>,
}

impl Sink {
    fn new(result: Option<Result<(), SinkError>>) -> Self {
        Self {
            result,
            events: Mutex::new(Vec::new()),
        }
    }

    fn words(&self) -> Vec<(&'static str, &'static str, i64)> {
        let events = self.events.lock().unwrap();
        events
            .iter()
            .map(|e| match e {
                AuthEvent::AdminActionRejected { detail, .. } => {
                    (detail.operation(), detail.reason_code(), detail.at_ms())
                }
                other => panic!("unexpected event {other:?}"),
            })
            .collect()
    }
}

impl AuthEventSink for Sink {
    fn record(&self, ev: AuthEvent) -> impl Future<Output = Result<(), SinkError>> + Send {
        self.events.lock().unwrap().push(ev);
        let result = self.result;
        async move {
            match result {
                Some(r) => r,
                None => pending().await,
            }
        }
    }
}

/// 読まれた回数を数える時計。
#[derive(Default)]
struct CountingClock(AtomicUsize);

impl Clock for CountingClock {
    fn now(&self) -> i64 {
        self.0.fetch_add(1, Ordering::SeqCst);
        AT
    }
}

fn poll_once<T>(f: &mut core::pin::Pin<&mut impl Future<Output = T>>) -> Poll<T> {
    f.as_mut().poll(&mut Context::from_waker(Waker::noop()))
}

/// 拒否の結果。外向きの文字列と、記録の成否。
#[derive(Debug, PartialEq, Eq)]
struct Refusal {
    display: String,
    debug: String,
    recorded: Result<(), SinkError>,
}

/// 模擬の管理操作。印を得た後にだけ回数を増やす。
async fn guarded_op<H: HostAuthorizer>(
    h: &H,
    sink: &Sink,
    clock: &CountingClock,
    a: &ActorId,
    act: AdminAction,
    r: &ResourceId,
    executed: &AtomicUsize,
) -> Result<(), Refusal> {
    match authorize_admin_action_recorded(h, sink, clock, a, act, r).await {
        Ok(mark) => {
            assert_eq!((mark.actor(), mark.action(), mark.resource()), (a, act, r));
            executed.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        Err(outcome) => {
            let (denied, recorded) = outcome.into_parts();
            Err(Refusal {
                display: denied.to_string(),
                debug: format!("{denied:?}"),
                recorded,
            })
        }
    }
}

struct Run {
    result: Poll<Result<(), Refusal>>,
    words: Vec<(&'static str, &'static str, i64)>,
    executed: usize,
    clock_reads: usize,
    host_calls: usize,
}

fn run(
    host: Result<Decision, AuthorizeError>,
    sink: Option<Result<(), SinkError>>,
    actor: &str,
    action: AdminAction,
    resource: &str,
) -> Run {
    let host = Host::new(host);
    let sink = Sink::new(sink);
    let clock = CountingClock::default();
    let executed = AtomicUsize::new(0);
    let a = ActorId::new(actor).unwrap();
    let r = ResourceId::new(resource).unwrap();
    let result = {
        let mut fut = pin!(guarded_op(&host, &sink, &clock, &a, action, &r, &executed));
        poll_once(&mut fut)
    };
    Run {
        result,
        words: sink.words(),
        executed: executed.load(Ordering::SeqCst),
        clock_reads: clock.0.load(Ordering::SeqCst),
        host_calls: host.calls.load(Ordering::SeqCst),
    }
}

/// 拒否が 1 件だけ記録され、操作が 0 回であることを確かめて、拒否を返す。
fn assert_refused(run: Run, op: &str, reason: &str) -> Refusal {
    assert_eq!(run.words, [(op, reason, AT)]);
    assert_eq!(
        (run.executed, run.clock_reads, run.host_calls),
        (0, 1, 1),
        "{op} {reason}"
    );
    match run.result {
        Poll::Ready(Err(refusal)) => refusal,
        other => panic!("refusal expected: {other:?}"),
    }
}

/// 許可で、記録も時計の読み取りも無いことを確かめる。
fn assert_allowed(run: Run) {
    assert_eq!(run.result, Poll::Ready(Ok(())));
    assert!(run.words.is_empty(), "HOST-11: 成功は送らない");
    assert_eq!((run.executed, run.clock_reads, run.host_calls), (1, 0, 1));
}

#[test]
fn host_15_every_refusal_is_recorded_once_and_never_executes() {
    for (act, op) in ACTIONS {
        for (host, reason) in FAILURES {
            let got = run(host, Some(Ok(())), "a", act, "r");
            assert_eq!(assert_refused(got, op, reason).recorded, Ok(()));
        }
    }
}

#[test]
fn host_15_allow_executes_exactly_once_positive_control() {
    for (act, _) in ACTIONS {
        let resource = if act == AdminAction::DeleteOwnPrincipal {
            "a"
        } else {
            "r"
        };
        assert_allowed(run(Ok(Decision::Allow), Some(Ok(())), "a", act, resource));
    }
}

#[test]
fn life_40_self_reinvite_is_refused_even_when_the_host_allows() {
    let allow = Ok(Decision::Allow);
    let got = run(allow, Some(Ok(())), "p", AdminAction::Reinvite, "p");
    assert_refused(got, "reinvite", "self_target");
    // 対照: 別の本人への再招待は通る。
    assert_allowed(run(allow, Some(Ok(())), "p", AdminAction::Reinvite, "q"));
    // 認可が先。認可が拒否したときの理由は認可のまま。
    for (host, reason) in FAILURES {
        let got = run(host, Some(Ok(())), "p", AdminAction::Reinvite, "p");
        assert_refused(got, "reinvite", reason);
    }
}

#[test]
fn life_49_self_suspend_and_delete_are_refused_even_when_the_host_allows() {
    let allow = Ok(Decision::Allow);
    for (act, op) in [
        (AdminAction::Suspend, "suspend"),
        (AdminAction::Delete, "delete"),
    ] {
        let got = run(allow, Some(Ok(())), "p", act, "p");
        assert_refused(got, op, "self_target");
        // 対照: 別の本人が対象なら通る。
        assert_allowed(run(allow, Some(Ok(())), "p", act, "q"));
        for (host, reason) in FAILURES {
            let got = run(host, Some(Ok(())), "p", act, "p");
            assert_refused(got, op, reason);
        }
    }
    // 本人の自己削除は、逆に別人が対象なら拒否する。
    let got = run(
        allow,
        Some(Ok(())),
        "p",
        AdminAction::DeleteOwnPrincipal,
        "q",
    );
    assert_refused(got, "delete_own", "self_target");
}

// 限界: 正規化しないので、表し方が違う同じ本人は検出しない。
#[test]
fn life_40_limit_differently_written_identifiers_are_not_detected() {
    let uuid = "0000000a-0000-4000-8000-00000000000b";
    let bare = uuid.replace('-', "");
    for (actor, other) in [
        ("p", "P"),
        ("p", " p"),
        ("p", "p "),
        ("p", "%70"),
        (uuid, bare.as_str()),
    ] {
        let got = run(
            Ok(Decision::Allow),
            Some(Ok(())),
            actor,
            AdminAction::Reinvite,
            other,
        );
        assert_allowed(got);
    }
}

// 自己対象を拒否する操作は別の試験が見る。
#[test]
fn other_actions_ignore_equal_identifiers() {
    for (act, _) in ACTIONS {
        if matches!(
            act,
            AdminAction::Reinvite | AdminAction::Suspend | AdminAction::Delete
        ) {
            continue;
        }
        assert_allowed(run(Ok(Decision::Allow), Some(Ok(())), "p", act, "p"));
    }
}

#[test]
fn host_12_sink_failure_is_returned_and_never_turns_into_allow() {
    for sink in SINK_RESULTS {
        for (act, op) in ACTIONS {
            for (host, reason) in FAILURES {
                let got = run(host, Some(sink), "a", act, "r");
                assert_eq!(assert_refused(got, op, reason).recorded, sink);
            }
        }
        let got = run(
            Ok(Decision::Allow),
            Some(sink),
            "p",
            AdminAction::Reinvite,
            "p",
        );
        assert_eq!(
            assert_refused(got, "reinvite", "self_target").recorded,
            sink
        );
    }
}

#[test]
fn host_15_outward_form_is_identical_for_every_reason_and_sink_result() {
    let mut forms = Vec::new();
    for sink in SINK_RESULTS {
        let cases = FAILURES
            .map(|(host, reason)| (host, "a", reason))
            .into_iter()
            .chain([(Ok(Decision::Allow), "p", "self_target")]);
        for (host, actor, reason) in cases {
            let resource = if actor == "p" { "p" } else { "res-1" };
            let got = run(host, Some(sink), actor, AdminAction::Reinvite, resource);
            let refusal = assert_refused(got, "reinvite", reason);
            forms.push((refusal.display, refusal.debug));
        }
    }
    assert_eq!(forms.len(), 20);
    assert!(forms.windows(2).all(|w| w[0] == w[1]));
}

#[test]
fn host_15_no_response_stays_pending_without_record() {
    let a = ActorId::new("a").unwrap();
    let r = ResourceId::new("r").unwrap();
    let sink = Sink::new(Some(Ok(())));
    let clock = CountingClock::default();
    let executed = AtomicUsize::new(0);
    {
        let mut fut = pin!(guarded_op(
            &Never,
            &sink,
            &clock,
            &a,
            AdminAction::Suspend,
            &r,
            &executed
        ));
        for _ in 0..3 {
            assert!(poll_once(&mut fut).is_pending());
        }
    }
    assert!(sink.words().is_empty());
    assert_eq!(executed.load(Ordering::SeqCst), 0);
    assert_eq!(clock.0.load(Ordering::SeqCst), 0);
}

#[test]
fn sink_no_response_keeps_the_refusal_pending() {
    for (act, op) in ACTIONS {
        for (host, reason) in FAILURES {
            let got = run(host, None, "a", act, "r");
            assert_eq!(got.result, Poll::Pending, "拒否も許可も返らない");
            assert_eq!(got.words, [(op, reason, AT)], "送り先には 1 回届いている");
            assert_eq!(got.executed, 0);
        }
    }
}

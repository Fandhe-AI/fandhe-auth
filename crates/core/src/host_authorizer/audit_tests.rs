//! 管理操作の拒否の監査の試験（`HOST-13`・`HOST-15`・`HOST-16`）。
//!
//! 〔モック〕の試験で、行を満たした根拠にも確定にもしない（`ACPT-7`）。期待の語と理由の順は本番の `match` から導かず、
//! この中のリテラルの表で書く。

use core::future::Future;
use core::pin::pin;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};
use std::collections::BTreeSet;
use std::sync::Arc;

use super::admin_operation::{
    AdminOperation, AdminOperationEffect, AdminOperationRefusal, AdminOperationRefused,
};
use super::audit::{
    AdminAuditDeps, authorize_admin_action_recorded, rejection_event, run_admin_operation_recorded,
};
use super::fake::{FakeHostAuthorizer, Injected as HostInjected};
use super::human_approval::{HumanApprovalInput, HumanApprovalRefusal, HumanConfirmationMethod};
use super::{
    ActorId, AdminAction, AdminDenyReason, AuthorizeError, Decision, HostAuthorized, ResourceId,
};
use crate::auth_event_sink::fake::{FakeAuthEventSink, Injected};
use crate::auth_event_sink::{AdminActionEventDetail, AttemptOutcome, AuthEvent, SinkError};
use crate::ports::Clock;

const AT: i64 = 1_234_567;
const ACTOR: &str = "actor-secret-marker";
const RESOURCE: &str = "resource-secret-marker";
const ALLOW: HostInjected = HostInjected::Respond(Decision::Allow);

const OPS: [(AdminOperation, &str); 7] = [
    (AdminOperation::Invite, "invite"),
    (AdminOperation::Reinvite, "reinvite"),
    (AdminOperation::Suspend, "suspend"),
    (AdminOperation::Resume, "resume"),
    (AdminOperation::Delete, "delete"),
    (AdminOperation::InviteAdministrator, "invite_administrator"),
    (AdminOperation::RevokeInvitation, "revoke_invitation"),
];

const HOST_FAILURES: [(HostInjected, &str); 4] = [
    (HostInjected::Respond(Decision::Deny), "host_denied"),
    (
        HostInjected::Fail(AuthorizeError::Unavailable),
        "host_unavailable",
    ),
    (HostInjected::Fail(AuthorizeError::Timeout), "host_timeout"),
    (HostInjected::Fail(AuthorizeError::Failed), "host_failed"),
];

/// 読まれた回数を数える時計。
#[derive(Default)]
struct CountingClock(AtomicUsize);

impl Clock for CountingClock {
    fn now(&self) -> i64 {
        self.0.fetch_add(1, Ordering::SeqCst);
        AT
    }
}

/// 呼ばれた回数を数える状態を変える側。
struct Counting(Arc<AtomicUsize>);

impl AdminOperationEffect for Counting {
    type Output = u8;

    fn apply(self, _: &HostAuthorized<'_>) -> impl Future<Output = u8> + Send {
        self.0.fetch_add(1, Ordering::SeqCst);
        async { 7 }
    }
}

fn poll_n<T>(f: impl Future<Output = T>, n: usize) -> Option<T> {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..n {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return Some(v);
        }
    }
    None
}

fn input(s: bool, r: bool, c: bool, method: bool) -> HumanApprovalInput {
    HumanApprovalInput {
        human_session: s,
        recently_authenticated: r,
        human_confirmed: c,
        method: method.then_some(HumanConfirmationMethod::InPerson),
    }
}

struct Run {
    result: Option<Result<u8, AttemptOutcome<AdminOperationRefused>>>,
    events: Vec<AuthEvent>,
    effects: usize,
    clock_reads: usize,
}

fn run_once(
    host: HostInjected,
    sink: Injected,
    op: AdminOperation,
    approval: HumanApprovalInput,
) -> Run {
    let host = FakeHostAuthorizer::always(host);
    let sink = FakeAuthEventSink::always(sink);
    let clock = CountingClock::default();
    let effects = Arc::new(AtomicUsize::new(0));
    let actor = ActorId::new(ACTOR).unwrap();
    let resource = ResourceId::new(RESOURCE).unwrap();
    let deps = AdminAuditDeps {
        host: &host,
        sink: &sink,
        clock: &clock,
    };
    let result = poll_n(
        run_admin_operation_recorded(
            &deps,
            op,
            &actor,
            &resource,
            approval,
            Counting(effects.clone()),
        ),
        16,
    );
    Run {
        result,
        events: sink.received(),
        effects: effects.load(Ordering::SeqCst),
        clock_reads: clock.0.load(Ordering::SeqCst),
    }
}

fn detail(ev: &AuthEvent) -> &AdminActionEventDetail {
    match ev {
        AuthEvent::AdminActionRejected { detail } => detail,
        other => panic!("unexpected event {other:?}"),
    }
}

/// 拒否が 1 件だけ記録され、状態が変わらないことを確かめて、記録の成否を返す。
fn assert_refused(run: Run, op: &str, reason: &str) -> Result<(), SinkError> {
    assert_eq!(run.effects, 0, "状態を変える側は呼ばない");
    assert_eq!(run.clock_reads, 1);
    assert_eq!(run.events.len(), 1);
    let d = detail(&run.events[0]);
    assert_eq!(
        (d.operation(), d.reason_code(), d.at_ms()),
        (op, reason, AT)
    );
    let Some(Err(outcome)) = run.result else {
        panic!("refusal expected");
    };
    let (refused, recorded) = outcome.into_parts();
    assert_eq!(refused.to_string(), "admin operation not permitted");
    assert_eq!(format!("{refused:?}"), "AdminOperationRefused");
    recorded
}

#[test]
fn every_reason_has_its_own_static_word() {
    use AdminOperationRefusal as R;
    use HumanApprovalRefusal as H;
    let table = [
        (R::Host(AdminDenyReason::Denied), "host_denied"),
        (R::Host(AdminDenyReason::Unavailable), "host_unavailable"),
        (R::Host(AdminDenyReason::Timeout), "host_timeout"),
        (R::Host(AdminDenyReason::Failed), "host_failed"),
        (R::MarkMismatch, "mark_mismatch"),
        (R::SelfTarget, "self_target"),
        (R::Approval(H::NotHumanSession), "session_not_human"),
        (R::Approval(H::ReauthRequired), "reauth_required"),
        (R::Approval(H::NotConfirmed), "not_confirmed"),
        (R::Approval(H::MethodMissing), "method_missing"),
    ];
    let mut seen = BTreeSet::new();
    for (reason, word) in table {
        let ev = rejection_event(AdminOperation::Invite, reason, AT);
        assert_eq!(detail(&ev).reason_code(), word);
        assert!(word.starts_with(|c: char| c.is_ascii_lowercase()));
        assert!(
            word.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        );
        assert!(seen.insert(word));
    }
}

#[test]
fn host_15_host_refusals_are_recorded_once_with_reason() {
    for (op, op_word) in OPS {
        for (host, reason) in HOST_FAILURES {
            let run = run_once(host, Injected::Accept, op, input(true, true, true, true));
            assert_eq!(assert_refused(run, op_word, reason), Ok(()));
        }
    }
}

#[test]
fn host_16_multiple_missing_conditions_record_the_first_one() {
    let mut refused = 0;
    for (op, op_word) in OPS {
        for bits in 0..16u8 {
            let [s, r, c, m] = [bits & 1, bits & 2, bits & 4, bits & 8].map(|b| b != 0);
            // 独立に書いた順。方法を求めるのは再招待だけ。
            let order = [
                (!s, "session_not_human"),
                (!r, "reauth_required"),
                (!c, "not_confirmed"),
                (!m && op_word == "reinvite", "method_missing"),
            ];
            let want = order.iter().find(|(missing, _)| *missing).map(|(_, w)| *w);
            let run = run_once(ALLOW, Injected::Accept, op, input(s, r, c, m));
            match want {
                Some(reason) => {
                    refused += 1;
                    assert_eq!(assert_refused(run, op_word, reason), Ok(()));
                }
                None => {
                    assert!(matches!(run.result, Some(Ok(7))));
                    assert_eq!(run.effects, 1);
                    assert!(run.events.is_empty(), "HOST-11: 成功は送らない");
                    assert_eq!(run.clock_reads, 0);
                }
            }
        }
    }
    // 16 通りのうち通るのは、再招待が 1、ほか 6 操作が各 2。
    assert_eq!(refused, 16 * 7 - 13);
}

#[test]
fn host_15_no_response_stays_pending_without_record() {
    for (op, _) in OPS {
        let run = run_once(
            HostInjected::NoResponse,
            Injected::Accept,
            op,
            input(true, true, true, true),
        );
        assert!(run.result.is_none());
        assert!(run.events.is_empty());
        assert_eq!((run.effects, run.clock_reads), (0, 0));
    }
}

#[test]
fn sink_no_response_keeps_refusal_pending() {
    for (op, op_word) in OPS {
        let cases = HOST_FAILURES
            .map(|(host, reason)| (host, input(true, true, true, true), reason))
            .into_iter()
            .chain([(ALLOW, input(true, true, false, true), "not_confirmed")]);
        for (host, approval, reason) in cases {
            let run = run_once(host, Injected::NoResponse, op, approval);
            assert!(run.result.is_none(), "拒否も許可も返らない");
            assert_eq!((run.effects, run.clock_reads), (0, 1));
            assert_eq!(run.events.len(), 1, "送り先には 1 回届いている");
            let d = detail(&run.events[0]);
            assert_eq!((d.operation(), d.reason_code()), (op_word, reason));
        }
    }
}

#[test]
fn host_12_sink_failure_is_returned_and_does_not_change_outcome() {
    for error in [SinkError::Retryable, SinkError::Unknown, SinkError::Timeout] {
        for (op, op_word) in OPS {
            for (host, reason) in HOST_FAILURES {
                let run = run_once(
                    host,
                    Injected::Fail(error),
                    op,
                    input(true, true, true, true),
                );
                assert_eq!(assert_refused(run, op_word, reason), Err(error));
            }
            let run = run_once(
                ALLOW,
                Injected::Fail(error),
                op,
                input(true, true, false, true),
            );
            assert_eq!(assert_refused(run, op_word, "not_confirmed"), Err(error));
        }
    }
}

/// 出力のどれかに識別子が現れるか。
fn leaks(outputs: &[Vec<u8>]) -> bool {
    outputs.iter().any(|o| {
        [ACTOR, RESOURCE]
            .iter()
            .any(|s| o.windows(s.len()).any(|w| w == s.as_bytes()))
    })
}

#[test]
fn event_carries_no_actor_or_resource() {
    let run = run_once(
        HOST_FAILURES[0].0,
        Injected::Accept,
        AdminOperation::Delete,
        input(true, true, true, true),
    );
    let ev = &run.events[0];
    let d = detail(ev);
    let mut outputs = d.field_bytes();
    for text in [
        format!("{ev:?}"),
        format!("{ev:#?}"),
        format!("{d:?}"),
        format!("{d:#?}"),
    ] {
        outputs.push(text.into_bytes());
    }
    assert!(!leaks(&outputs));
    // 陽性対照: 混ぜれば検知する。
    outputs.push(format!("x {ACTOR}").into_bytes());
    assert!(leaks(&outputs));
}

#[test]
fn recorded_gate_future_is_send() {
    fn assert_send<T: Send>(_: &T) {}
    let host = FakeHostAuthorizer::always(ALLOW);
    let sink = FakeAuthEventSink::always(Injected::Accept);
    let clock = CountingClock::default();
    let actor = ActorId::new(ACTOR).unwrap();
    let resource = ResourceId::new(RESOURCE).unwrap();
    let deps = AdminAuditDeps {
        host: &host,
        sink: &sink,
        clock: &clock,
    };
    assert_send(&run_admin_operation_recorded(
        &deps,
        AdminOperation::Invite,
        &actor,
        &resource,
        input(true, true, true, true),
        Counting(Arc::new(AtomicUsize::new(0))),
    ));
}

#[test]
fn public_entry_future_is_send() {
    fn assert_send<T: Send>(_: &T) {}
    let host = FakeHostAuthorizer::always(ALLOW);
    let sink = FakeAuthEventSink::always(Injected::Accept);
    let clock = CountingClock::default();
    let actor = ActorId::new(ACTOR).unwrap();
    let resource = ResourceId::new(RESOURCE).unwrap();
    assert_send(&authorize_admin_action_recorded(
        &host,
        &sink,
        &clock,
        &actor,
        AdminAction::Invite,
        &resource,
    ));
}

#[test]
fn public_entry_event_carries_no_actor_or_resource() {
    let host = FakeHostAuthorizer::always(HOST_FAILURES[0].0);
    let sink = FakeAuthEventSink::always(Injected::Accept);
    let clock = CountingClock::default();
    let actor = ActorId::new(ACTOR).unwrap();
    let resource = ResourceId::new(RESOURCE).unwrap();
    let got = poll_n(
        authorize_admin_action_recorded(
            &host,
            &sink,
            &clock,
            &actor,
            AdminAction::Delete,
            &resource,
        ),
        16,
    );
    assert!(matches!(got, Some(Err(_))));
    let events = sink.received();
    let d = detail(&events[0]);
    let mut outputs = d.field_bytes();
    for text in [format!("{:?}", events[0]), format!("{d:#?}")] {
        outputs.push(text.into_bytes());
    }
    assert!(!leaks(&outputs));
    // 陽性対照: 混ぜれば検知する。
    outputs.push(format!("x {RESOURCE}").into_bytes());
    assert!(leaks(&outputs));
}

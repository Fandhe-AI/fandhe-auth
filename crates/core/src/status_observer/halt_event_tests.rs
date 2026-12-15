//! 発行の停止の開始・終了のイベントの確認（`AVLB-39`・`HOST-12`。TASK-786 8/10）。契約テストは 9/10。
//!
//! 時間の数値では合否を決めない。時計は呼ぶたびに進む（開始より終了が後であることだけを見る）。

use std::collections::BTreeSet;
use std::pin::pin;
use std::sync::atomic::{AtomicI64, Ordering};
use std::task::{Context, Poll, Waker};

use super::probe::{
    HaltTransition, ProbeOutcome, SnapshotObserver, StatusSource, StatusSourceError,
};
use super::timing::test_timing;
use super::*;
use crate::auth_event_sink::fake::{ALL_FAILURES, FakeAuthEventSink, Injected};
use crate::auth_event_sink::{AuthEvent, SinkError};
use crate::ports::Clock;
use crate::ports::fixed::FixedRng;
use std::time::Duration;

fn run<T>(f: impl Future<Output = T>) -> T {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

fn assert_send<T: Send>(_: &T) {}

struct OkSource;

impl StatusSource for OkSource {
    fn check_db(&self) -> impl Future<Output = Result<(), StatusSourceError>> + Send {
        std::future::ready(Ok(()))
    }

    fn count_pending_notices(&self) -> impl Future<Output = Result<u64, StatusSourceError>> + Send {
        std::future::ready(Ok(0))
    }

    fn read_revocation_state(
        &self,
    ) -> impl Future<Output = Result<(RevocationGeneration, AppliedVersion), StatusSourceError>> + Send
    {
        std::future::ready(Ok((RevocationGeneration::new(1), AppliedVersion::new(1))))
    }
}

/// 呼ぶたびに 1 ms 進む。
struct TickClock(AtomicI64);

impl Clock for TickClock {
    fn now(&self) -> i64 {
        self.0.fetch_add(1, Ordering::SeqCst)
    }
}

type Observer = SnapshotObserver<OkSource, TickClock, FakeAuthEventSink>;

fn build_with(seed: u64, halt: IssuanceHalt, sink: FakeAuthEventSink) -> Observer {
    SnapshotObserver::new(
        OkSource,
        TickClock(AtomicI64::new(1_000)),
        &FixedRng::new(seed),
        halt,
        sink,
        test_timing(Duration::from_millis(1_000), Duration::from_millis(3_000)),
    )
    .expect("fixed rng does not fail")
}

fn build(sink: FakeAuthEventSink) -> Observer {
    build_with(1, IssuanceHalt::Running, sink)
}

fn ops() -> HaltedOperations {
    HaltedOperations::new(vec![HaltedOperation::Login, HaltedOperation::Refresh])
        .expect("not empty")
}

fn detail(e: &AuthEvent) -> &HaltEventDetail {
    match e {
        AuthEvent::IssuanceHaltStarted { detail } | AuthEvent::IssuanceHaltEnded { detail } => {
            detail
        }
        _ => panic!("not a halt event"),
    }
}

fn is_started(e: &AuthEvent) -> bool {
    matches!(e, AuthEvent::IssuanceHaltStarted { .. })
}

fn accept() -> FakeAuthEventSink {
    FakeAuthEventSink::always(Injected::Accept)
}

#[test]
fn avlb39_started_event_matches_reported_state() {
    let o = build(accept());
    let r = run(o.report_halted(HaltReason::LedgerAhead, ops()));
    assert_eq!(r.transition(), HaltTransition::Started);
    assert_eq!(r.delivery(), Ok(()));
    assert!(!r.sequence_exhausted());
    let got = o.sink().stored();
    assert_eq!(got.len(), 1);
    assert!(is_started(&got[0]));
    let d = detail(&got[0]);
    assert_eq!(d.sequence(), 1);
    assert_eq!(d.instance_id(), o.observe().instance_id());
    assert_eq!(d.reason(), HaltReason::LedgerAhead);
    assert_eq!(d.operations(), &ops());
    let IssuanceHalt::Halted {
        started_at_ms,
        reason,
        operations,
    } = o.observe().halt().clone()
    else {
        panic!("not halted");
    };
    assert_eq!(d.at_ms(), started_at_ms);
    assert_eq!((reason, operations), (HaltReason::LedgerAhead, ops()));
}

#[test]
fn avlb39_ended_event_follows_started() {
    let o = build(accept());
    run(o.report_halted(HaltReason::GenerationMismatch, ops()));
    let r = run(o.report_running());
    assert_eq!(r.transition(), HaltTransition::Ended);
    assert_eq!(o.observe().halt(), &IssuanceHalt::Running);
    let got = o.sink().stored();
    assert_eq!(got.len(), 2);
    assert!(is_started(&got[0]) && !is_started(&got[1]));
    assert_eq!(detail(&got[1]).sequence(), 2);
    assert_eq!(detail(&got[1]).instance_id(), detail(&got[0]).instance_id());
    assert!(detail(&got[1]).at_ms() > detail(&got[0]).at_ms());
    assert_eq!(detail(&got[1]).reason(), HaltReason::GenerationMismatch);
}

#[test]
fn avlb39_repeating_same_state_makes_no_event() {
    let o = build(accept());
    assert_eq!(
        run(o.report_running()).transition(),
        HaltTransition::Unchanged
    );
    run(o.report_halted(HaltReason::LedgerAhead, ops()));
    for _ in 0..3 {
        let r = run(o.report_halted(HaltReason::LedgerAhead, ops()));
        assert_eq!(r.transition(), HaltTransition::Unchanged);
    }
    run(o.report_running());
    for _ in 0..3 {
        run(o.report_running());
    }
    assert_eq!(o.sink().calls(), 2);
}

#[test]
fn avlb39_failed_send_is_kept_and_resent_by_probe_without_new_events() {
    for failure in ALL_FAILURES {
        let Injected::Fail(kind) = failure else {
            panic!("not a failure");
        };
        let o = build(FakeAuthEventSink::scripted([failure, Injected::Accept]));
        let r = run(o.report_halted(HaltReason::ExternalStoreUnreachable, ops()));
        // HOST-12: 送れなくても判定（止めたまま）を変えない。
        assert_eq!(r.delivery(), Err(kind));
        assert!(matches!(o.observe().halt(), IssuanceHalt::Halted { .. }));
        assert_eq!(o.undelivered_halt_events(), 1);
        // 後続のイベントを起こさずに `probe` を呼ぶ。
        assert_eq!(run(o.probe()), ProbeOutcome::Ran);
        assert_eq!(o.undelivered_halt_events(), 0);
        assert!(matches!(o.observe().halt(), IssuanceHalt::Halted { .. }));
        let received = o.sink().received();
        assert_eq!(received.len(), 2);
        assert_eq!(received[0], received[1]);
        // 受け手が（インスタンス ID・連番）で重複を除くと、開始は 1 件。
        let keys: BTreeSet<_> = received.iter().map(|e| detail(e).sequence()).collect();
        assert_eq!(keys.len(), 1);
        assert_eq!(o.sink().stored().len(), 1);
    }
}

#[test]
fn avlb39_events_resent_in_sequence_order() {
    let o = build(FakeAuthEventSink::scripted([
        Injected::Fail(SinkError::Retryable),
        Injected::Fail(SinkError::Unknown),
        Injected::Accept,
        Injected::Accept,
    ]));
    run(o.report_halted(HaltReason::LedgerAhead, ops()));
    let r = run(o.report_running());
    assert_eq!(r.delivery(), Err(SinkError::Unknown));
    assert_eq!(o.undelivered_halt_events(), 2);
    run(o.probe());
    let stored = o.sink().stored();
    let seqs: Vec<_> = stored.iter().map(|e| detail(e).sequence()).collect();
    assert_eq!(seqs, [1, 2]);
    assert!(is_started(&stored[0]));
    assert_eq!(o.undelivered_halt_events(), 0);
}

#[test]
fn avlb39_dropped_send_keeps_event_and_next_probe_delivers() {
    let o = build(FakeAuthEventSink::scripted([
        Injected::NoResponse,
        Injected::Accept,
    ]));
    {
        let mut f = pin!(o.report_halted(HaltReason::LedgerAhead, ops()));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(f.as_mut().poll(&mut cx).is_pending());
    }
    assert_eq!(o.undelivered_halt_events(), 1);
    assert_eq!(run(o.probe()), ProbeOutcome::Ran);
    assert_eq!(o.undelivered_halt_events(), 0);
    assert_eq!(o.sink().stored().len(), 1);
}

#[test]
fn avlb39_concurrent_sends_remove_head_once() {
    // 1 本目が応答待ちの間に、2 本目が同じ先頭を送り切る。1 本目を落としても欠落も二重の取り除きも無い。
    let o = build(FakeAuthEventSink::scripted([
        Injected::NoResponse,
        Injected::Accept,
    ]));
    {
        let mut first = pin!(o.report_halted(HaltReason::LedgerAhead, ops()));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(first.as_mut().poll(&mut cx).is_pending());
        let second = run(o.report_halted(HaltReason::LedgerAhead, ops()));
        assert_eq!(second.transition(), HaltTransition::Unchanged);
        assert_eq!(second.delivery(), Ok(()));
        assert_eq!(o.undelivered_halt_events(), 0);
    }
    assert_eq!(o.sink().stored().len(), 1);
    assert_eq!(o.undelivered_halt_events(), 0);
}

#[test]
fn avlb39_observe_does_not_touch_sink() {
    let o = build(accept());
    run(o.report_halted(HaltReason::LedgerAhead, ops()));
    let before = o.sink().calls();
    for _ in 0..100 {
        let _ = o.observe();
    }
    assert_eq!(o.sink().calls(), before);
}

#[test]
fn avlb39_instances_do_not_share_state_or_ids() {
    let a = build_with(1, IssuanceHalt::Running, accept());
    let b = build_with(2, IssuanceHalt::Running, accept());
    assert_ne!(a.observe().instance_id(), b.observe().instance_id());
    run(a.report_halted(HaltReason::LedgerAhead, ops()));
    assert_eq!(b.observe().halt(), &IssuanceHalt::Running);
    let got = a.sink().stored();
    assert_eq!(detail(&got[0]).instance_id(), a.observe().instance_id());
    assert!(b.sink().stored().is_empty());
}

#[test]
fn avlb39_initial_halt_sends_started_on_first_probe() {
    let halt = IssuanceHalt::Halted {
        started_at_ms: 500,
        reason: HaltReason::GenerationUnreadable,
        operations: ops(),
    };
    let o = build_with(1, halt, accept());
    assert_eq!(o.sink().calls(), 0);
    assert_eq!(o.undelivered_halt_events(), 1);
    run(o.probe());
    let got = o.sink().stored();
    assert_eq!(got.len(), 1);
    assert_eq!(detail(&got[0]).sequence(), 1);
    assert_eq!(detail(&got[0]).at_ms(), 500);
}

#[test]
fn avlb39_changed_reason_ends_old_and_starts_new() {
    let o = build(accept());
    run(o.report_halted(HaltReason::LedgerAhead, ops()));
    let r = run(o.report_halted(HaltReason::GenerationMismatch, ops()));
    assert_eq!(r.transition(), HaltTransition::Changed);
    let got = o.sink().stored();
    assert_eq!(got.len(), 3);
    assert!(!is_started(&got[1]) && is_started(&got[2]));
    assert_eq!(detail(&got[1]).reason(), HaltReason::LedgerAhead);
    assert_eq!(detail(&got[2]).reason(), HaltReason::GenerationMismatch);
    let IssuanceHalt::Halted { reason, .. } = o.observe().halt().clone() else {
        panic!("not halted");
    };
    assert_eq!(reason, HaltReason::GenerationMismatch);
}

#[test]
fn avlb39_exhausted_sequence_is_reported_and_never_reused() {
    let o = build(accept());
    o.set_next_sequence(None);
    let r = run(o.report_halted(HaltReason::LedgerAhead, ops()));
    assert!(r.sequence_exhausted());
    assert!(matches!(o.observe().halt(), IssuanceHalt::Halted { .. }));
    assert_eq!(o.sink().calls(), 0);
    o.set_next_sequence(Some(u64::MAX));
    let r = run(o.report_running());
    assert!(!r.sequence_exhausted());
    let r = run(o.report_halted(HaltReason::LedgerAhead, ops()));
    assert!(r.sequence_exhausted());
    let seqs: Vec<_> = o
        .sink()
        .stored()
        .iter()
        .map(|e| detail(e).sequence())
        .collect();
    assert_eq!(seqs, [u64::MAX]);
}

#[test]
fn host25_observer_and_futures_are_send() {
    let o = build(accept());
    assert_send(&o);
    assert_send(&o.report_halted(HaltReason::LedgerAhead, ops()));
    assert_send(&o.report_running());
    assert_send(&o.probe());
}

#[test]
fn host13_debug_of_halt_event_shows_only_the_name() {
    let e = AuthEvent::IssuanceHaltStarted {
        detail: HaltEventDetail::sample(),
    };
    assert_eq!(format!("{e:?}"), "IssuanceHaltStarted");
    assert_eq!(format!("{e:#?}"), "IssuanceHaltStarted");
}

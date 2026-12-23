//! 時計の差の知らせの単体試験（`AVLB-31`・`CLM-20`・TASK-554 3/6）。数値は試験の値（要件の値ではない）。

use super::super::alert::*;
use super::*;

/// 知らせの口の偽物の状態。
#[derive(Default)]
pub(super) struct Inbox {
    notices: Mutex<Vec<ClockNotice>>,
    failure: Mutex<Option<ClockNoticeError>>,
    /// 立っている間、口は応答しない。
    hold: AtomicBool,
}

impl Inbox {
    fn fail(&self, failure: Option<ClockNoticeError>) {
        *self.failure.lock().unwrap_or_else(PoisonError::into_inner) = failure;
    }

    pub(super) fn notices(&self) -> Vec<ClockNotice> {
        let notices = self.notices.lock().unwrap_or_else(PoisonError::into_inner);
        notices.clone()
    }
}

pub(super) struct FakePort(pub(super) Arc<Inbox>);

impl ClockNoticePort for FakePort {
    fn notify(
        &self,
        notice: ClockNotice,
    ) -> impl Future<Output = Result<(), ClockNoticeError>> + Send {
        let inbox = Arc::clone(&self.0);
        inbox
            .notices
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(notice);
        std::future::poll_fn(move |_| {
            if inbox.hold.load(Ordering::SeqCst) {
                return Poll::Pending;
            }
            let failure = *inbox.failure.lock().unwrap_or_else(PoisonError::into_inner);
            Poll::Ready(failure.map_or(Ok(()), Err))
        })
    }
}

type Alerter = ClockOffsetAlerter<FakeSource, FakeClock, FakePort>;

fn alerter_with(recorder: Recorder, t_skew: TSkew) -> (Alerter, Arc<Inbox>) {
    let inbox = Arc::new(Inbox::default());
    let port = FakePort(Arc::clone(&inbox));
    (ClockOffsetAlerter::new(recorder, t_skew, port), inbox)
}

fn alerter(world: &Arc<World>, seed: u64) -> (Alerter, Arc<Inbox>) {
    alerter_with(recorder(world, seed), TSkew::INITIAL)
}

fn latest(alerter: &Alerter) -> ClockOffsetRecord {
    alerter.recorder.latest().expect("記録がある")
}

/// 最新の記録に対する警報。
fn alert_of(alerter: &Alerter, reason: AlertReason) -> ClockNotice {
    let record = latest(alerter);
    ClockNotice::Alert {
        instance_id: record.instance_id(),
        sequence: record.sequence(),
        reason,
    }
}

/// 最新の記録に対する「測れない」。
fn unmeasured_of(alerter: &Alerter, reason: UnknownReason) -> ClockNotice {
    let record = latest(alerter);
    ClockNotice::Unmeasured {
        instance_id: record.instance_id(),
        sequence: record.sequence(),
        reason,
    }
}

fn delivered(notice: ClockNotice) -> CheckOutcome {
    CheckOutcome::Reported {
        notice,
        delivery: Ok(()),
    }
}

fn sequence_of(notice: ClockNotice) -> Option<u64> {
    match notice {
        ClockNotice::Alert { sequence, .. } | ClockNotice::Unmeasured { sequence, .. } => {
            Some(sequence)
        }
        ClockNotice::SequenceExhausted { .. } => None,
    }
}

#[test]
fn avlb31_only_the_instance_over_the_threshold_is_notified() {
    let (skewed, skewed_inbox) = alerter(&World::new(10_000, 2_501), 1);
    let (aligned, aligned_inbox) = alerter(&World::new(10_000, 0), 2);
    let outcome = run(skewed.check());
    let expected = alert_of(&skewed, AlertReason::Exceeded);
    assert_eq!(outcome, delivered(expected));
    assert_eq!(skewed_inbox.notices(), [expected]);
    assert_eq!(run(aligned.check()), CheckOutcome::Within);
    assert_eq!(aligned_inbox.notices(), []);
}

#[test]
fn avlb31_exactly_half_is_not_notified() {
    for skew in [2_500, -2_500] {
        let (alerter, inbox) = alerter(&World::new(10_000, skew), 1);
        assert_eq!(run(alerter.check()), CheckOutcome::Within, "ずれ {skew}");
        assert_eq!(inbox.notices(), []);
    }
}

#[test]
fn avlb31_both_directions_are_notified() {
    for skew in [2_501, -2_501] {
        let (alerter, inbox) = alerter(&World::new(10_000, skew), 1);
        let outcome = run(alerter.check());
        let expected = alert_of(&alerter, AlertReason::Exceeded);
        assert_eq!(outcome, delivered(expected), "ずれ {skew}");
        assert_eq!(inbox.notices(), [expected]);
    }
}

#[test]
fn avlb31_range_across_the_threshold_is_notified_as_may_exceed() {
    let world = World::new(10_000, 2_490);
    world.latency_ms.store(20, Ordering::SeqCst);
    let (alerter, _inbox) = alerter(&world, 1);
    let outcome = run(alerter.check());
    assert_eq!(
        outcome,
        delivered(alert_of(&alerter, AlertReason::MayExceed))
    );
}

#[test]
fn clm20_tightened_t_skew_notifies_a_smaller_skew() {
    let world = World::new(10_000, 1_001);
    let (initial, _inbox) = alerter(&world, 1);
    assert_eq!(run(initial.check()), CheckOutcome::Within);
    let tightened = TSkew::new(2_000).expect("範囲内の値");
    let (alerter, _inbox) = alerter_with(recorder(&world, 1), tightened);
    let outcome = run(alerter.check());
    assert_eq!(
        outcome,
        delivered(alert_of(&alerter, AlertReason::Exceeded))
    );
}

#[test]
fn avlb31_unmeasured_offset_is_notified_with_its_reason() {
    for (failure, jump_ms, reason) in [
        (Some(DbTimeError::Error), 0, UnknownReason::DbError),
        (Some(DbTimeError::Timeout), 0, UnknownReason::DbTimeout),
        (None, -1, UnknownReason::ClockWentBack),
    ] {
        let world = World::new(10_000, 0);
        world.fail(failure);
        world.jump_ms.store(jump_ms, Ordering::SeqCst);
        let (alerter, inbox) = alerter(&world, 1);
        let outcome = run(alerter.check());
        let expected = unmeasured_of(&alerter, reason);
        assert_eq!(outcome, delivered(expected));
        assert_eq!(inbox.notices(), [expected]);
    }
}

#[test]
fn avlb31_continuing_state_is_notified_every_time_and_recovery_is_silent() {
    let world = World::new(10_000, 3_000);
    let (alerter, inbox) = alerter(&world, 1);
    for _ in 0..3 {
        let outcome = run(alerter.check());
        assert_eq!(
            outcome,
            delivered(alert_of(&alerter, AlertReason::Exceeded))
        );
    }
    world.skew_ms.store(0, Ordering::SeqCst);
    assert_eq!(run(alerter.check()), CheckOutcome::Within);
    let sequences: Vec<_> = inbox.notices().into_iter().map(sequence_of).collect();
    assert_eq!(sequences, [Some(1), Some(2), Some(3)]);
}

#[test]
fn avlb31_failed_notice_is_returned_and_the_next_check_notifies_again() {
    for failure in [ClockNoticeError::Error, ClockNoticeError::Timeout] {
        let (alerter, inbox) = alerter(&World::new(10_000, 3_000), 1);
        inbox.fail(Some(failure));
        let outcome = run(alerter.check());
        assert_eq!(
            outcome,
            CheckOutcome::Reported {
                notice: alert_of(&alerter, AlertReason::Exceeded),
                delivery: Err(failure),
            }
        );
        assert_eq!(latest(&alerter).sequence(), 1);
        inbox.fail(None);
        let outcome = run(alerter.check());
        assert_eq!(
            outcome,
            delivered(alert_of(&alerter, AlertReason::Exceeded))
        );
        assert_eq!(inbox.notices().len(), 2);
    }
}

#[test]
fn avlb31_unresponsive_port_does_not_stop_the_next_measurement() {
    let world = World::new(10_000, 3_000);
    let (alerter, inbox) = alerter(&world, 1);
    inbox.hold.store(true, Ordering::SeqCst);
    let mut cx = Context::from_waker(Waker::noop());
    let mut first = pin!(alerter.check());
    assert!(first.as_mut().poll(&mut cx).is_pending());
    let mut second = pin!(alerter.check());
    assert!(second.as_mut().poll(&mut cx).is_pending());
    assert_eq!(world.reads.load(Ordering::SeqCst), 2);
    assert_eq!(latest(&alerter).sequence(), 2);
    assert_eq!(inbox.notices().len(), 2);
}

#[test]
fn avlb31_dropped_check_during_notice_keeps_the_record() {
    let (alerter, inbox) = alerter(&World::new(10_000, 3_000), 1);
    inbox.hold.store(true, Ordering::SeqCst);
    {
        let mut f = pin!(alerter.check());
        let mut cx = Context::from_waker(Waker::noop());
        assert!(f.as_mut().poll(&mut cx).is_pending());
    }
    assert_eq!(latest(&alerter).sequence(), 1);
    inbox.hold.store(false, Ordering::SeqCst);
    let outcome = run(alerter.check());
    assert_eq!(
        outcome,
        delivered(alert_of(&alerter, AlertReason::Exceeded))
    );
    assert_eq!(latest(&alerter).sequence(), 2);
}

#[test]
fn avlb31_overlapping_check_is_skipped_without_notice() {
    let world = World::new(10_000, 3_000);
    world.hold.store(true, Ordering::SeqCst);
    let (alerter, inbox) = alerter(&world, 1);
    let mut first = pin!(alerter.check());
    let mut cx = Context::from_waker(Waker::noop());
    assert!(first.as_mut().poll(&mut cx).is_pending());
    assert_eq!(run(alerter.check()), CheckOutcome::Skipped);
    assert_eq!(inbox.notices(), []);
    world.hold.store(false, Ordering::SeqCst);
    assert!(first.as_mut().poll(&mut cx).is_ready());
}

#[test]
fn avlb31_exhausted_sequence_is_notified_without_judging_the_old_record() {
    // 古い記録が閾値の内でも外でも、結果は同じ。
    for skew in [0, 3_000] {
        let world = World::new(10_000, skew);
        let recorder = recorder(&world, 1);
        recorder.set_next_sequence(Some(u64::MAX));
        let last = record(&recorder);
        let (alerter, inbox) = alerter_with(recorder, TSkew::INITIAL);
        let expected = ClockNotice::SequenceExhausted {
            instance_id: last.instance_id(),
        };
        for _ in 0..2 {
            assert_eq!(run(alerter.check()), delivered(expected), "ずれ {skew}");
        }
        assert_eq!(inbox.notices(), [expected, expected]);
    }
}

#[test]
fn avlb31_notice_debug_has_no_offset_or_time() {
    let (alerter, _inbox) = alerter(&World::new(1_234_567, 7_654), 1);
    let text = format!("{:?}", run(alerter.check()));
    assert!(text.contains("Exceeded"));
    for value in ["7654", "1242221", "1234567", "2500", "5000", "_ms"] {
        assert!(!text.contains(value), "値が出た: {value}");
    }
}

#[test]
fn avlb31_check_future_is_send() {
    fn assert_send<T: Send>(_: &T) {}
    let (alerter, _inbox) = alerter(&World::new(10_000, 0), 1);
    let future = alerter.check();
    assert_send(&future);
}

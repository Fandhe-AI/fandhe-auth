//! 時計の差の記録の単体試験（`AVLB-31`・TASK-554 1/6）。時刻は手で進める偽物で、数値は試験の値（要件の値ではない）。

use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};

use super::threshold::{AlertReason, TSkew, ThresholdJudgment, judge};
use super::*;
use crate::ports::fixed::FixedRng;

mod alert;
mod stages;

/// 2 つの時計の状態。インスタンスの時刻は「DB の時刻 + ずれ」。
#[derive(Default)]
struct World {
    db_ms: AtomicI64,
    skew_ms: AtomicI64,
    /// 読み取り中に進む時間（往復の待ち）。
    latency_ms: AtomicI64,
    /// 読み取り中にずれへ足す値。
    jump_ms: AtomicI64,
    failure: Mutex<Option<DbTimeError>>,
    /// 立っている間、読み取りは応答しない。
    hold: AtomicBool,
    reads: AtomicUsize,
    clock_reads: AtomicUsize,
}

impl World {
    fn new(db_ms: i64, skew_ms: i64) -> Arc<Self> {
        let world = Self::default();
        world.db_ms.store(db_ms, Ordering::SeqCst);
        world.skew_ms.store(skew_ms, Ordering::SeqCst);
        Arc::new(world)
    }

    fn fail(&self, failure: Option<DbTimeError>) {
        *self.failure.lock().unwrap_or_else(PoisonError::into_inner) = failure;
    }
}

struct FakeClock(Arc<World>);

impl Clock for FakeClock {
    fn now(&self) -> i64 {
        self.0.clock_reads.fetch_add(1, Ordering::SeqCst);
        let db = self.0.db_ms.load(Ordering::SeqCst);
        db.saturating_add(self.0.skew_ms.load(Ordering::SeqCst))
    }
}

struct FakeSource(Arc<World>);

impl DbTimeSource for FakeSource {
    fn read_db_time_ms(&self) -> impl Future<Output = Result<i64, DbTimeError>> + Send {
        let world = Arc::clone(&self.0);
        world.reads.fetch_add(1, Ordering::SeqCst);
        std::future::poll_fn(move |_| {
            if world.hold.load(Ordering::SeqCst) {
                return Poll::Pending;
            }
            let db = world.db_ms.load(Ordering::SeqCst);
            let latency = world.latency_ms.load(Ordering::SeqCst);
            world.db_ms.fetch_add(latency, Ordering::SeqCst);
            let jump = world.jump_ms.load(Ordering::SeqCst);
            world.skew_ms.fetch_add(jump, Ordering::SeqCst);
            let failure = *world.failure.lock().unwrap_or_else(PoisonError::into_inner);
            Poll::Ready(failure.map_or(Ok(db), Err))
        })
    }
}

type Recorder = ClockOffsetRecorder<FakeSource, FakeClock>;

fn recorder(world: &Arc<World>, seed: u64) -> Recorder {
    let id = InstanceId::generate(&FixedRng::new(seed)).unwrap();
    ClockOffsetRecorder::new(
        FakeSource(Arc::clone(world)),
        FakeClock(Arc::clone(world)),
        id,
    )
}

fn run<T>(f: impl Future<Output = T>) -> T {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

fn record(recorder: &Recorder) -> ClockOffsetRecord {
    match run(recorder.sample()) {
        SampleOutcome::Recorded(record) => record,
        other => panic!("記録されない: {other:?}"),
    }
}

fn known(min_ms: i64, max_ms: i64) -> ClockOffset {
    ClockOffset::Known { min_ms, max_ms }
}

#[test]
fn avlb31_each_instance_records_its_offset_on_every_call() {
    let worlds = [World::new(10_000, 0), World::new(10_000, 250)];
    let recorders = [recorder(&worlds[0], 1), recorder(&worlds[1], 2)];
    let mut records = [Vec::new(), Vec::new()];
    for _ in 0..5 {
        for i in 0..2 {
            let r = record(&recorders[i]);
            assert_eq!(recorders[i].latest(), Some(r));
            records[i].push(r);
            worlds[i].db_ms.fetch_add(1_000, Ordering::SeqCst);
        }
    }
    for (i, skew) in [0, 250].into_iter().enumerate() {
        assert_eq!(records[i].len(), 5);
        for (n, r) in (0_i64..).zip(&records[i]) {
            assert_eq!(r.sequence(), n.unsigned_abs() + 1);
            assert_eq!(r.measured_at_ms(), 10_000 + n * 1_000 + skew);
            assert_eq!(r.offset(), known(skew, skew));
        }
    }
    assert_ne!(records[0][0].instance_id(), records[1][0].instance_id());
}

#[test]
fn avlb31_offset_sign_is_instance_minus_db() {
    for skew in [400, -400] {
        let world = World::new(10_000, skew);
        assert_eq!(record(&recorder(&world, 1)).offset(), known(skew, skew));
    }
}

#[test]
fn avlb31_round_trip_widens_the_range_around_the_true_offset() {
    let world = World::new(10_000, 100);
    world.latency_ms.store(30, Ordering::SeqCst);
    assert_eq!(record(&recorder(&world, 1)).offset(), known(100, 130));
}

#[test]
fn avlb31_changed_skew_appears_in_the_next_record() {
    let world = World::new(10_000, 0);
    let recorder = recorder(&world, 1);
    assert_eq!(record(&recorder).offset(), known(0, 0));
    world.skew_ms.store(700, Ordering::SeqCst);
    assert_eq!(record(&recorder).offset(), known(700, 700));
}

#[test]
fn avlb31_db_failure_is_recorded_as_unknown() {
    let world = World::new(10_000, 100);
    let recorder = recorder(&world, 1);
    record(&recorder);
    for (n, failure, reason) in [
        (2, DbTimeError::Error, UnknownReason::DbError),
        (3, DbTimeError::Timeout, UnknownReason::DbTimeout),
    ] {
        world.fail(Some(failure));
        let r = record(&recorder);
        assert_eq!(r.sequence(), n);
        assert_eq!(r.offset(), ClockOffset::Unknown(reason));
        assert_eq!(recorder.latest(), Some(r));
    }
    world.fail(None);
    assert_eq!(record(&recorder).offset(), known(100, 100));
}

#[test]
fn avlb31_broken_clock_values_are_unknown() {
    let world = World::new(10_000, 0);
    world.jump_ms.store(-1, Ordering::SeqCst);
    assert_eq!(
        record(&recorder(&world, 1)).offset(),
        ClockOffset::Unknown(UnknownReason::ClockWentBack)
    );
    for (before, db, after) in [
        (i64::MAX, i64::MIN, i64::MAX),
        (i64::MIN, 1, 0),
        (0, i64::MIN, 0),
    ] {
        assert_eq!(
            ClockOffset::between(before, db, after),
            ClockOffset::Unknown(UnknownReason::OutOfRange)
        );
    }
}

#[test]
fn avlb31_overlapping_call_does_nothing() {
    let world = World::new(10_000, 0);
    world.hold.store(true, Ordering::SeqCst);
    let recorder = recorder(&world, 1);
    let mut first = pin!(recorder.sample());
    let mut cx = Context::from_waker(Waker::noop());
    assert!(first.as_mut().poll(&mut cx).is_pending());
    let clock_reads = world.clock_reads.load(Ordering::SeqCst);
    assert_eq!(run(recorder.sample()), SampleOutcome::Skipped);
    assert_eq!(world.reads.load(Ordering::SeqCst), 1);
    assert_eq!(world.clock_reads.load(Ordering::SeqCst), clock_reads);
    assert_eq!(recorder.latest(), None);
    world.hold.store(false, Ordering::SeqCst);
    assert!(first.as_mut().poll(&mut cx).is_ready());
}

#[test]
fn avlb31_dropped_call_records_nothing_and_releases_the_flag() {
    let world = World::new(10_000, 0);
    let recorder = recorder(&world, 1);
    let before = record(&recorder);
    world.hold.store(true, Ordering::SeqCst);
    {
        let mut f = pin!(recorder.sample());
        let mut cx = Context::from_waker(Waker::noop());
        assert!(f.as_mut().poll(&mut cx).is_pending());
    }
    assert_eq!(recorder.latest(), Some(before));
    world.hold.store(false, Ordering::SeqCst);
    assert_eq!(record(&recorder).sequence(), 2);
}

#[test]
fn avlb31_sequence_is_never_reused() {
    let world = World::new(10_000, 0);
    let recorder = recorder(&world, 1);
    recorder.set_next_sequence(Some(u64::MAX));
    let last = record(&recorder);
    assert_eq!(last.sequence(), u64::MAX);
    for _ in 0..2 {
        assert_eq!(run(recorder.sample()), SampleOutcome::SequenceExhausted);
    }
    assert_eq!(recorder.latest(), Some(last));
}

#[test]
fn avlb31_debug_output_has_no_offset_or_time() {
    let world = World::new(1_234_567, 7_654);
    let recorder = recorder(&world, 1);
    let text = format!("{:?}", run(recorder.sample()));
    assert!(text.contains("Known"));
    for value in ["7654", "1242221", "1234567", "min_ms", "measured_at_ms"] {
        assert!(!text.contains(value), "値が出た: {value}");
    }
}

#[test]
fn avlb31_sample_future_is_send() {
    fn assert_send<T: Send>(_: &T) {}
    let world = World::new(10_000, 0);
    let recorder = recorder(&world, 1);
    let future = recorder.sample();
    assert_send(&future);
}

fn judged(recorder: &Recorder) -> ThresholdJudgment {
    judge(TSkew::INITIAL, record(recorder).offset())
}

#[test]
fn avlb31_tightened_t_skew_alerts_the_recorded_skew() {
    let world = World::new(10_000, 1_001);
    let offset = record(&recorder(&world, 1)).offset();
    let tightened = TSkew::new(2_000).expect("範囲内の値");
    assert_eq!(judge(TSkew::INITIAL, offset), ThresholdJudgment::Within);
    assert_eq!(
        judge(tightened, offset),
        ThresholdJudgment::Alert(AlertReason::Exceeded)
    );
}

#[test]
fn avlb31_only_the_instance_over_half_of_t_skew_alerts() {
    let skewed = World::new(10_000, 2_501);
    let aligned = World::new(10_000, 0);
    assert_eq!(
        judged(&recorder(&skewed, 1)),
        ThresholdJudgment::Alert(AlertReason::Exceeded)
    );
    assert_eq!(judged(&recorder(&aligned, 2)), ThresholdJudgment::Within);
}

#[test]
fn avlb31_judgment_follows_the_recorded_skew() {
    let world = World::new(10_000, 2_500);
    let recorder = recorder(&world, 1);
    for (skew, expected) in [
        (2_500, ThresholdJudgment::Within),
        (2_501, ThresholdJudgment::Alert(AlertReason::Exceeded)),
        (0, ThresholdJudgment::Within),
    ] {
        world.skew_ms.store(skew, Ordering::SeqCst);
        assert_eq!(judged(&recorder), expected, "ずれ {skew}");
    }
}

#[test]
fn avlb31_round_trip_across_the_threshold_may_exceed() {
    let world = World::new(10_000, 2_490);
    world.latency_ms.store(20, Ordering::SeqCst);
    assert_eq!(
        judged(&recorder(&world, 1)),
        ThresholdJudgment::Alert(AlertReason::MayExceed)
    );
}

#[test]
fn avlb31_db_failure_is_not_judged_within() {
    let world = World::new(10_000, 0);
    world.fail(Some(DbTimeError::Error));
    assert_eq!(
        judged(&recorder(&world, 1)),
        ThresholdJudgment::Unknown(UnknownReason::DbError)
    );
}

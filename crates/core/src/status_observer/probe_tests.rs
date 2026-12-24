//! `probe` の骨組みの確認（`RVPG-62`・`AVLB-39`。TASK-786 3/10）。契約テストは 9/10。

use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::task::{Context, Poll, Waker};
use std::thread;
use std::time::Duration;

use super::probe::{ProbeOutcome, SnapshotObserver, StatusSource, StatusSourceError};
use super::timing::test_timing;
use super::*;
use super::{HaltReason, HaltedOperation, HaltedOperations};
use crate::auth_event_sink::fake::{FakeAuthEventSink, Injected};
use crate::ports::fixed::FixedRng;
use crate::ports::{Clock, Rng, RngError};

/// 試験用の有効期間。PoC-15 の試験値と同じで、要件の値ではない。
const TEST_MAX_AGE: Duration = Duration::from_millis(3_000);
/// 周期の試験値（PoC-15 の値。要件の値ではない）。
const TEST_INTERVAL: Duration = Duration::from_millis(1_000);

/// 有効期間が周期に満たない試験値では、関係を満たすよう周期を 1 ms にする。
fn interval_for(max_age: Duration) -> Duration {
    if max_age >= TEST_INTERVAL {
        TEST_INTERVAL
    } else {
        Duration::from_millis(1)
    }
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

fn assert_send<T: Send>(_: &T) {}

#[derive(Clone, Copy)]
struct Plan {
    db: Result<(), StatusSourceError>,
    pending: Result<u64, StatusSourceError>,
    revocation: Result<(u64, u64), StatusSourceError>,
}

const GOOD: Plan = Plan {
    db: Ok(()),
    pending: Ok(3),
    revocation: Ok((7, 5)),
};

#[derive(Default)]
struct Calls {
    db: AtomicUsize,
    pending: AtomicUsize,
    revocation: AtomicUsize,
}

impl Calls {
    fn total(&self) -> usize {
        self.db.load(Ordering::SeqCst)
            + self.pending.load(Ordering::SeqCst)
            + self.revocation.load(Ordering::SeqCst)
    }
}

struct FakeSource {
    plan: Mutex<Plan>,
    calls: Arc<Calls>,
    clock: Option<Arc<StepClock>>,
}

impl FakeSource {
    fn new(plan: Plan) -> (Self, Arc<Calls>) {
        let calls = Arc::new(Calls::default());
        let source = Self {
            plan: Mutex::new(plan),
            calls: Arc::clone(&calls),
            clock: None,
        };
        (source, calls)
    }

    fn plan(&self) -> Plan {
        *self
            .plan
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl StatusSource for FakeSource {
    fn check_db(&self) -> impl Future<Output = Result<(), StatusSourceError>> + Send {
        self.calls.db.fetch_add(1, Ordering::SeqCst);
        if let Some(clock) = &self.clock {
            clock.advance(50);
        }
        std::future::ready(self.plan().db)
    }

    fn count_pending_notices(&self) -> impl Future<Output = Result<u64, StatusSourceError>> + Send {
        self.calls.pending.fetch_add(1, Ordering::SeqCst);
        std::future::ready(self.plan().pending)
    }

    fn read_revocation_state(
        &self,
    ) -> impl Future<Output = Result<(RevocationGeneration, AppliedVersion), StatusSourceError>> + Send
    {
        self.calls.revocation.fetch_add(1, Ordering::SeqCst);
        std::future::ready(
            self.plan()
                .revocation
                .map(|(g, v)| (RevocationGeneration::new(g), AppliedVersion::new(v))),
        )
    }
}

struct StepClock(AtomicI64);

impl StepClock {
    fn advance(&self, ms: i64) {
        self.0.fetch_add(ms, Ordering::SeqCst);
    }
}

impl Clock for Arc<StepClock> {
    fn now(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

type Observer = SnapshotObserver<FakeSource, Arc<StepClock>, FakeAuthEventSink>;

fn build_with(
    plan: Plan,
    halt: IssuanceHalt,
    track_time: bool,
) -> (Observer, Arc<Calls>, Arc<StepClock>) {
    let clock = Arc::new(StepClock(AtomicI64::new(1_000)));
    let (mut source, calls) = FakeSource::new(plan);
    if track_time {
        source.clock = Some(Arc::clone(&clock));
    }
    let observer = SnapshotObserver::new(
        source,
        Arc::clone(&clock),
        &FixedRng::new(1),
        halt,
        FakeAuthEventSink::always(Injected::Accept),
        test_timing(TEST_INTERVAL, TEST_MAX_AGE),
    )
    .expect("fixed rng does not fail");
    (observer, calls, clock)
}

fn build(plan: Plan) -> (Observer, Arc<Calls>, Arc<StepClock>) {
    build_with(plan, IssuanceHalt::Running, false)
}

fn set_plan(observer: &Observer, plan: Plan) {
    *observer
        .source()
        .plan
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = plan;
}

#[test]
fn rvpg62_before_first_probe_is_unknown_and_calls_no_port() {
    let (o, calls, _) = build(GOOD);
    let s = o.observe();
    assert_eq!(s.db_state(), DbState::Unknown);
    assert_eq!(s.pending(), PendingNotices::Unknown);
    assert_eq!(s.revocation(), RevocationState::Unknown);
    assert_eq!(s.age(), SnapshotAge::NoSnapshot);
    assert_eq!(calls.total(), 0);
}

#[test]
fn rvpg62_probe_builds_snapshot_from_source() {
    let (o, calls, clock) = build(GOOD);
    run(o.probe());
    clock.advance(250);
    let s = o.observe();
    assert_eq!(s.db_state(), DbState::Ok);
    assert_eq!(s.pending(), PendingNotices::Count(3));
    assert_eq!(
        s.revocation(),
        RevocationState::Known {
            generation: RevocationGeneration::new(7),
            last_applied_version: AppliedVersion::new(5),
        }
    );
    assert_eq!(s.age(), SnapshotAge::Millis(250));
    assert_eq!(calls.total(), 3);
}

#[test]
fn rvpg62_probe_maps_db_error_and_timeout() {
    for (err, expected) in [
        (StatusSourceError::Error, DbState::Error),
        (StatusSourceError::Timeout, DbState::Timeout),
    ] {
        let (o, calls, _) = build(Plan {
            db: Err(err),
            ..GOOD
        });
        run(o.probe());
        let s = o.observe();
        assert_eq!(s.db_state(), expected);
        assert_eq!(s.pending(), PendingNotices::Unknown);
        assert_eq!(s.revocation(), RevocationState::Unknown);
        assert_eq!(calls.pending.load(Ordering::SeqCst), 0);
        assert_eq!(calls.revocation.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn rvpg62_pending_not_carried_over() {
    let (o, _, _) = build(GOOD);
    run(o.probe());
    assert_eq!(o.observe().pending(), PendingNotices::Count(3));
    set_plan(
        &o,
        Plan {
            pending: Err(StatusSourceError::Error),
            ..GOOD
        },
    );
    run(o.probe());
    assert_eq!(o.observe().pending(), PendingNotices::Unknown);
    set_plan(&o, GOOD);
    run(o.probe());
    set_plan(
        &o,
        Plan {
            db: Err(StatusSourceError::Timeout),
            ..GOOD
        },
    );
    run(o.probe());
    assert_eq!(o.observe().pending(), PendingNotices::Unknown);
}

#[test]
fn rvpg62_revocation_not_carried_over() {
    let (o, _, _) = build(GOOD);
    run(o.probe());
    assert!(matches!(
        o.observe().revocation(),
        RevocationState::Known { .. }
    ));
    set_plan(
        &o,
        Plan {
            revocation: Err(StatusSourceError::Timeout),
            ..GOOD
        },
    );
    run(o.probe());
    assert_eq!(o.observe().revocation(), RevocationState::Unknown);
    set_plan(&o, GOOD);
    run(o.probe());
    set_plan(
        &o,
        Plan {
            db: Err(StatusSourceError::Error),
            ..GOOD
        },
    );
    run(o.probe());
    assert_eq!(o.observe().revocation(), RevocationState::Unknown);
}

#[test]
fn rvpg62_observe_calls_no_port() {
    let (o, calls, _) = build(GOOD);
    run(o.probe());
    let after_probe = calls.total();
    for _ in 0..100 {
        let _ = o.observe();
    }
    assert_eq!(calls.total(), after_probe);
}

#[test]
fn rvpg62_probe_takes_time_at_start() {
    let (o, _, clock) = build_with(GOOD, IssuanceHalt::Running, true);
    run(o.probe());
    // 開始 1000、確認の途中で 1050 に進む。写しの時刻は開始の値。
    assert_eq!(clock.now(), 1_050);
    assert_eq!(o.observe().age(), SnapshotAge::Millis(50));
}

#[test]
fn rvpg62_probe_future_is_send() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Observer>();
    let (o, _, _) = build(GOOD);
    let fut = o.probe();
    assert_send(&fut);
    run(fut);
}

#[test]
fn avlb39_new_propagates_rng_error() {
    struct FailingRng;
    impl Rng for FailingRng {
        fn fill(&self, _buf: &mut [u8]) -> Result<(), RngError> {
            Err(RngError::Timeout)
        }
    }
    let (source, _) = FakeSource::new(GOOD);
    let clock = Arc::new(StepClock(AtomicI64::new(0)));
    let r = SnapshotObserver::new(
        source,
        clock,
        &FailingRng,
        IssuanceHalt::Running,
        FakeAuthEventSink::always(Injected::Accept),
        test_timing(TEST_INTERVAL, TEST_MAX_AGE),
    );
    assert!(matches!(r, Err(RngError::Timeout)));
}

#[test]
fn avlb39_observe_returns_given_halt_and_instance_id() {
    let operations = HaltedOperations::new(vec![HaltedOperation::Login]).expect("non-empty");
    let halt = IssuanceHalt::Halted {
        started_at_ms: 10,
        reason: HaltReason::LedgerAhead,
        operations,
    };
    let (o, _, _) = build_with(GOOD, halt.clone(), false);
    let expected_id = InstanceId::generate(&FixedRng::new(1)).unwrap();
    let before = o.observe();
    assert_eq!(before.halt(), &halt);
    assert_eq!(before.instance_id(), expected_id);
    run(o.probe());
    let after = o.observe();
    assert_eq!(after.halt(), &halt);
    assert_eq!(after.instance_id(), expected_id);
}

#[test]
fn rvpg62_observe_survives_poisoned_lock() {
    let (o, _, _) = build(GOOD);
    run(o.probe());
    let o = Arc::new(o);
    let poisoner = Arc::clone(&o);
    let joined = thread::spawn(move || {
        let _guard = poisoner
            .snapshot_lock()
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        panic!("poison");
    })
    .join();
    assert!(joined.is_err());
    assert!(o.snapshot_lock().is_poisoned());
    assert_eq!(o.observe().db_state(), DbState::Ok);
    set_plan(
        &o,
        Plan {
            pending: Ok(9),
            ..GOOD
        },
    );
    run(o.probe());
    assert_eq!(o.observe().pending(), PendingNotices::Count(9));
}

// 以下は同時実行 1 の確認（`RVPG-62` の (2)(h)。TASK-786 4/10）。

#[derive(Default)]
struct Gauge {
    calls: AtomicUsize,
    running: AtomicUsize,
    max: AtomicUsize,
}

/// 門が開き、数えた回数だけ `Pending` を返した後に `Ready` になる確認の future。落とされたら実行中の数を戻す。
struct GateFuture {
    gate: Arc<AtomicBool>,
    spins: u32,
    gauge: Arc<Gauge>,
}

impl Future for GateFuture {
    type Output = Result<(), StatusSourceError>;

    fn poll(mut self: std::pin::Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.spins > 0 {
            self.spins -= 1;
            thread::yield_now();
            return Poll::Pending;
        }
        if self.gate.load(Ordering::SeqCst) {
            Poll::Ready(Ok(()))
        } else {
            thread::yield_now();
            Poll::Pending
        }
    }
}

impl Drop for GateFuture {
    fn drop(&mut self) {
        self.gauge.running.fetch_sub(1, Ordering::SeqCst);
    }
}

struct GatedSource {
    gate: Arc<AtomicBool>,
    spins: u32,
    panic_on_check: Arc<AtomicBool>,
    gauge: Arc<Gauge>,
}

impl StatusSource for GatedSource {
    fn check_db(&self) -> impl Future<Output = Result<(), StatusSourceError>> + Send {
        assert!(
            !self.panic_on_check.load(Ordering::SeqCst),
            "source failure"
        );
        self.gauge.calls.fetch_add(1, Ordering::SeqCst);
        let now = self.gauge.running.fetch_add(1, Ordering::SeqCst) + 1;
        self.gauge.max.fetch_max(now, Ordering::SeqCst);
        GateFuture {
            gate: Arc::clone(&self.gate),
            spins: self.spins,
            gauge: Arc::clone(&self.gauge),
        }
    }

    fn count_pending_notices(&self) -> impl Future<Output = Result<u64, StatusSourceError>> + Send {
        std::future::ready(Ok(3))
    }

    fn read_revocation_state(
        &self,
    ) -> impl Future<Output = Result<(RevocationGeneration, AppliedVersion), StatusSourceError>> + Send
    {
        std::future::ready(Ok((RevocationGeneration::new(7), AppliedVersion::new(5))))
    }
}

struct Gated {
    observer: SnapshotObserver<GatedSource, Arc<StepClock>, FakeAuthEventSink>,
    gate: Arc<AtomicBool>,
    panic_on_check: Arc<AtomicBool>,
    gauge: Arc<Gauge>,
}

fn build_gated(open: bool, spins: u32) -> Gated {
    let gate = Arc::new(AtomicBool::new(open));
    let panic_on_check = Arc::new(AtomicBool::new(false));
    let gauge = Arc::new(Gauge::default());
    let source = GatedSource {
        gate: Arc::clone(&gate),
        spins,
        panic_on_check: Arc::clone(&panic_on_check),
        gauge: Arc::clone(&gauge),
    };
    let clock = Arc::new(StepClock(AtomicI64::new(1_000)));
    let observer = SnapshotObserver::new(
        source,
        clock,
        &FixedRng::new(1),
        IssuanceHalt::Running,
        FakeAuthEventSink::always(Injected::Accept),
        test_timing(TEST_INTERVAL, TEST_MAX_AGE),
    )
    .expect("fixed rng does not fail");
    Gated {
        observer,
        gate,
        panic_on_check,
        gauge,
    }
}

fn poll_once<F: Future>(f: &mut std::pin::Pin<&mut F>) -> Poll<F::Output> {
    f.as_mut().poll(&mut Context::from_waker(Waker::noop()))
}

#[test]
fn rvpg62_second_probe_skipped_while_first_running() {
    let g = build_gated(false, 0);
    let o = &g.observer;
    let mut first = pin!(o.probe());
    assert!(poll_once(&mut first).is_pending());
    assert_eq!(run(o.probe()), ProbeOutcome::Skipped);
    assert_eq!(g.gauge.calls.load(Ordering::SeqCst), 1);
    assert_eq!(o.observe().age(), SnapshotAge::NoSnapshot);
    g.gate.store(true, Ordering::SeqCst);
    assert_eq!(run(first), ProbeOutcome::Ran);
    assert_eq!(o.observe().db_state(), DbState::Ok);
    assert_eq!(run(o.probe()), ProbeOutcome::Ran);
    assert_eq!(g.gauge.max.load(Ordering::SeqCst), 1);
}

#[test]
fn rvpg62_cancelled_probe_releases_slot() {
    let g = build_gated(false, 0);
    let o = &g.observer;
    {
        let mut first = pin!(o.probe());
        assert!(poll_once(&mut first).is_pending());
    }
    g.gate.store(true, Ordering::SeqCst);
    assert_eq!(run(o.probe()), ProbeOutcome::Ran);
}

#[test]
fn rvpg62_panicking_source_releases_slot() {
    let g = build_gated(true, 0);
    let o = &g.observer;
    g.panic_on_check.store(true, Ordering::SeqCst);
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(o.probe())));
    assert!(r.is_err());
    g.panic_on_check.store(false, Ordering::SeqCst);
    assert_eq!(run(o.probe()), ProbeOutcome::Ran);
}

#[test]
fn rvpg62_concurrent_probes_max_one() {
    // 発見的な試験。主張の根拠は決定的な試験に置く。
    const THREADS: usize = 8;
    let g = build_gated(true, 20);
    let barrier = Barrier::new(THREADS);
    let ran = AtomicUsize::new(0);
    thread::scope(|scope| {
        let handles: Vec<_> = (0..THREADS)
            .map(|_| {
                scope.spawn(|| {
                    barrier.wait();
                    for _ in 0..50 {
                        if run(g.observer.probe()) == ProbeOutcome::Ran {
                            ran.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                })
            })
            .collect();
        for h in handles {
            assert!(h.join().is_ok());
        }
    });
    assert_eq!(g.gauge.max.load(Ordering::SeqCst), 1);
    assert!(ran.load(Ordering::SeqCst) >= 1);
    assert_eq!(g.gauge.running.load(Ordering::SeqCst), 0);
}

#[test]
fn rvpg62_observe_returns_while_probe_parked() {
    let g = build_gated(false, 0);
    let o = &g.observer;
    let mut first = pin!(o.probe());
    assert!(poll_once(&mut first).is_pending());
    thread::scope(|scope| {
        let handles: Vec<_> = (0..4)
            .map(|_| {
                scope.spawn(|| {
                    for _ in 0..100 {
                        assert_eq!(o.observe().age(), SnapshotAge::NoSnapshot);
                    }
                })
            })
            .collect();
        for h in handles {
            assert!(h.join().is_ok());
        }
    });
    assert_eq!(g.gauge.calls.load(Ordering::SeqCst), 1);
}

fn build_aged(max_age: Duration) -> (Observer, Arc<Calls>, Arc<StepClock>) {
    let clock = Arc::new(StepClock(AtomicI64::new(1_000)));
    let (source, calls) = FakeSource::new(GOOD);
    let observer = SnapshotObserver::new(
        source,
        Arc::clone(&clock),
        &FixedRng::new(1),
        IssuanceHalt::Running,
        FakeAuthEventSink::always(Injected::Accept),
        test_timing(interval_for(max_age), max_age),
    )
    .expect("fixed rng does not fail");
    (observer, calls, clock)
}

fn assert_all_unknown(s: &AuthStatus) {
    assert_eq!(s.db_state(), DbState::Unknown);
    assert_eq!(s.pending(), PendingNotices::Unknown);
    assert_eq!(s.revocation(), RevocationState::Unknown);
}

#[test]
fn rvpg62_snapshot_inside_max_age_returns_values() {
    let (o, _, clock) = build_aged(TEST_MAX_AGE);
    run(o.probe());
    clock.advance(2_999);
    let s = o.observe();
    assert_eq!(s.db_state(), DbState::Ok);
    assert_eq!(s.pending(), PendingNotices::Count(3));
    assert_eq!(s.age(), SnapshotAge::Millis(2_999));
}

#[test]
fn rvpg62_snapshot_at_max_age_returns_values() {
    let (o, _, clock) = build_aged(TEST_MAX_AGE);
    run(o.probe());
    clock.advance(3_000);
    let s = o.observe();
    assert_eq!(s.db_state(), DbState::Ok);
    assert_eq!(s.age(), SnapshotAge::Millis(3_000));
}

#[test]
fn rvpg62_snapshot_past_max_age_is_unknown() {
    let (o, _, clock) = build_aged(TEST_MAX_AGE);
    run(o.probe());
    clock.advance(3_001);
    let s = o.observe();
    assert_all_unknown(&s);
    assert_eq!(s.age(), SnapshotAge::Millis(3_001));
    assert_eq!(s.halt(), &IssuanceHalt::Running);
}

#[test]
fn rvpg62_stale_observe_calls_no_port() {
    let (o, calls, clock) = build_aged(TEST_MAX_AGE);
    run(o.probe());
    clock.advance(10_000);
    let before = calls.total();
    for _ in 0..100 {
        assert_all_unknown(&o.observe());
    }
    assert_eq!(calls.total(), before);
}

#[test]
fn rvpg62_probe_after_stale_restores_values() {
    let (o, _, clock) = build_aged(TEST_MAX_AGE);
    run(o.probe());
    clock.advance(10_000);
    assert_all_unknown(&o.observe());
    run(o.probe());
    assert_eq!(o.observe().db_state(), DbState::Ok);
}

#[test]
fn rvpg62_poisoned_lock_still_applies_max_age() {
    let (o, _, clock) = build_aged(TEST_MAX_AGE);
    run(o.probe());
    let o = Arc::new(o);
    let poisoner = Arc::clone(&o);
    let joined = thread::spawn(move || {
        let _guard = poisoner
            .snapshot_lock()
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        panic!("poison");
    })
    .join();
    assert!(joined.is_err());
    clock.advance(3_001);
    assert_all_unknown(&o.observe());
}

#[test]
fn rvpg62_clock_rewind_is_unknown() {
    let (o, _, clock) = build_aged(TEST_MAX_AGE);
    run(o.probe());
    clock.advance(-1);
    let s = o.observe();
    assert_all_unknown(&s);
    assert_eq!(s.age(), SnapshotAge::Indeterminate);
}

#[test]
fn rvpg62_minimum_max_age_expires_after_one_millisecond() {
    let (o, _, clock) = build_aged(Duration::from_millis(1));
    run(o.probe());
    assert_eq!(o.observe().db_state(), DbState::Ok);
    clock.advance(1);
    assert_eq!(o.observe().db_state(), DbState::Ok);
    clock.advance(1);
    assert_all_unknown(&o.observe());
}

#[test]
fn rvpg62_sub_millisecond_max_age_truncates_to_stricter() {
    let (o, _, clock) = build_aged(Duration::from_micros(1_999));
    run(o.probe());
    clock.advance(1);
    assert_eq!(o.observe().db_state(), DbState::Ok);
    clock.advance(1);
    assert_all_unknown(&o.observe());
}

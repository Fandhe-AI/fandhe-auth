//! `probe` の骨組みの確認（`RVPG-62`・`AVLB-39`。TASK-786 3/10）。契約テストは 9/10。

use std::pin::pin;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::thread;

use super::probe::{SnapshotObserver, StatusSource, StatusSourceError};
use super::*;
use super::{HaltReason, HaltedOperation, HaltedOperations};
use crate::ports::fixed::FixedRng;
use crate::ports::{Clock, Rng, RngError};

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

type Observer = SnapshotObserver<FakeSource, Arc<StepClock>>;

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
    let observer = SnapshotObserver::new(source, Arc::clone(&clock), &FixedRng::new(1), halt)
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
    let r = SnapshotObserver::new(source, clock, &FailingRng, IssuanceHalt::Running);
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

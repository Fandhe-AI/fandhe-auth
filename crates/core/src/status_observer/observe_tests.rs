//! `observe` が保存のポートを呼ばないことの確認（`RVPG-62` の (a)(i)。TASK-786 5/10）。契約テストは 9/10。
//!
//! 数える対象は観測器が持つ状態の口（`StatusSource`）の 3 つのメソッドの呼び出しの合計。
//! 遅延は「止まった後に戻る」、遮断は「止まったまま戻らない（future を落とす）」で表す。時間の数値は使わない。

use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::thread;
use std::time::Duration;

use super::probe::{ProbeOutcome, SnapshotObserver, StatusSource, StatusSourceError};
use super::timing::test_timing;
use super::*;
use crate::auth_event_sink::fake::{FakeAuthEventSink, Injected};
use crate::ports::fixed::{FixedClock, FixedRng};

/// 試験用の有効期間。要件の値ではない。
const TEST_MAX_AGE: Duration = Duration::from_millis(3_000);
const TEST_INTERVAL: Duration = Duration::from_millis(1_000);

#[derive(Clone, Copy)]
enum Mode<T> {
    Ready(Result<T, StatusSourceError>),
    /// 門が開くまで戻らず、開いたら値を返す。
    Stall(Result<T, StatusSourceError>),
}

impl<T> Mode<T> {
    fn stall(self) -> Self {
        match self {
            Self::Ready(r) | Self::Stall(r) => Self::Stall(r),
        }
    }
}

#[derive(Clone, Copy)]
struct Behavior {
    db: Mode<()>,
    pending: Mode<u64>,
    revocation: Mode<(u64, u64)>,
}

#[derive(Clone, Copy)]
enum Stage {
    Db,
    Pending,
    Revocation,
}

const STAGES: [Stage; 3] = [Stage::Db, Stage::Pending, Stage::Revocation];
const ERRORS: [StatusSourceError; 2] = [StatusSourceError::Error, StatusSourceError::Timeout];

impl Behavior {
    fn ready(pending: u64, revocation: (u64, u64)) -> Self {
        Self {
            db: Mode::Ready(Ok(())),
            pending: Mode::Ready(Ok(pending)),
            revocation: Mode::Ready(Ok(revocation)),
        }
    }

    fn stalled_at(self, stage: Stage) -> Self {
        let mut b = self;
        match stage {
            Stage::Db => b.db = b.db.stall(),
            Stage::Pending => b.pending = b.pending.stall(),
            Stage::Revocation => b.revocation = b.revocation.stall(),
        }
        b
    }

    fn failing_at(self, stage: Stage, e: StatusSourceError) -> Self {
        let mut b = self;
        match stage {
            Stage::Db => b.db = Mode::Ready(Err(e)),
            Stage::Pending => b.pending = Mode::Ready(Err(e)),
            Stage::Revocation => b.revocation = Mode::Ready(Err(e)),
        }
        b
    }
}

async fn resolve<T: Copy>(mode: Mode<T>, gate: &AtomicBool) -> Result<T, StatusSourceError> {
    match mode {
        Mode::Ready(r) => r,
        Mode::Stall(r) => {
            std::future::poll_fn(|_| {
                if gate.load(Ordering::SeqCst) {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await;
            r
        }
    }
}

/// 3 つのメソッドの呼び出しを 1 つの数に合計する状態の口。
struct CountingSource {
    behavior: Mutex<Behavior>,
    gate: Arc<AtomicBool>,
    calls: AtomicUsize,
}

impl CountingSource {
    fn behavior(&self) -> Behavior {
        *self
            .behavior
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl StatusSource for CountingSource {
    fn check_db(&self) -> impl Future<Output = Result<(), StatusSourceError>> + Send {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let mode = self.behavior().db;
        let gate = Arc::clone(&self.gate);
        async move { resolve(mode, &gate).await }
    }

    fn count_pending_notices(&self) -> impl Future<Output = Result<u64, StatusSourceError>> + Send {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let mode = self.behavior().pending;
        let gate = Arc::clone(&self.gate);
        async move { resolve(mode, &gate).await }
    }

    fn read_revocation_state(
        &self,
    ) -> impl Future<Output = Result<(RevocationGeneration, AppliedVersion), StatusSourceError>> + Send
    {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let mode = self.behavior().revocation;
        let gate = Arc::clone(&self.gate);
        async move {
            resolve(mode, &gate)
                .await
                .map(|(g, v)| (RevocationGeneration::new(g), AppliedVersion::new(v)))
        }
    }
}

type Observer = SnapshotObserver<CountingSource, FixedClock, FakeAuthEventSink>;

const GOOD: (u64, (u64, u64)) = (3, (7, 5));

fn build(behavior: Behavior) -> Observer {
    let source = CountingSource {
        behavior: Mutex::new(behavior),
        gate: Arc::new(AtomicBool::new(false)),
        calls: AtomicUsize::new(0),
    };
    SnapshotObserver::new(
        source,
        FixedClock::new(1_000),
        &FixedRng::new(1),
        IssuanceHalt::Running,
        FakeAuthEventSink::always(Injected::Accept),
        test_timing(TEST_INTERVAL, TEST_MAX_AGE),
    )
    .expect("fixed rng does not fail")
}

fn set_behavior(o: &Observer, behavior: Behavior) {
    *o.source()
        .behavior
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = behavior;
}

fn calls(o: &Observer) -> usize {
    o.source().calls.load(Ordering::SeqCst)
}

fn run<T>(f: impl Future<Output = T>) -> T {
    let mut f = pin!(f);
    loop {
        if let Poll::Ready(v) = poll_once(&mut f) {
            return v;
        }
    }
}

fn poll_once<F: Future>(f: &mut std::pin::Pin<&mut F>) -> Poll<F::Output> {
    f.as_mut().poll(&mut Context::from_waker(Waker::noop()))
}

/// `observe` を 100 回呼び、状態の口の呼び出しの増分を返す。増分で判定する。
fn observe_100(o: &Observer) -> usize {
    let before = calls(o);
    for _ in 0..100 {
        let _ = o.observe();
    }
    calls(o) - before
}

/// 良い値の写しがある（または無い）観測器と、そのときの `observe` の値。
fn prepared(with_snapshot: bool) -> (Observer, AuthStatus) {
    let o = build(Behavior::ready(GOOD.0, GOOD.1));
    if with_snapshot {
        assert_eq!(run(o.probe()), ProbeOutcome::Ran);
    }
    let expected = o.observe();
    (o, expected)
}

const NEW: (u64, (u64, u64)) = (4, (8, 6));

fn arm_stall(o: &Observer, stage: Stage) {
    set_behavior(o, Behavior::ready(NEW.0, NEW.1).stalled_at(stage));
}

#[test]
fn rvpg62_observe_calls_no_port_before_first_probe() {
    let (o, expected) = prepared(false);
    assert_eq!(expected.age(), SnapshotAge::NoSnapshot);
    assert_eq!(observe_100(&o), 0);
    assert_eq!(calls(&o), 0);
}

#[test]
fn rvpg62_observe_calls_no_port_when_source_fails() {
    for stage in STAGES {
        for e in ERRORS {
            let o = build(Behavior::ready(GOOD.0, GOOD.1).failing_at(stage, e));
            assert_eq!(run(o.probe()), ProbeOutcome::Ran);
            let expected = o.observe();
            let before = calls(&o);
            let mut seen = Vec::new();
            for _ in 0..100 {
                seen.push(o.observe());
            }
            assert_eq!(calls(&o), before);
            assert!(seen.iter().all(|s| *s == expected));
            match stage {
                Stage::Db => {
                    let db = if e == StatusSourceError::Timeout {
                        DbState::Timeout
                    } else {
                        DbState::Error
                    };
                    assert_eq!(expected.db_state(), db);
                    assert_eq!(expected.pending(), PendingNotices::Unknown);
                    assert_eq!(expected.revocation(), RevocationState::Unknown);
                }
                Stage::Pending => {
                    assert_eq!(expected.db_state(), DbState::Ok);
                    assert_eq!(expected.pending(), PendingNotices::Unknown);
                }
                Stage::Revocation => {
                    assert_eq!(expected.db_state(), DbState::Ok);
                    assert_eq!(expected.revocation(), RevocationState::Unknown);
                }
            }
        }
    }
}

#[test]
fn rvpg62_observe_calls_no_port_while_probe_stalled_and_after_cancel() {
    for stage in STAGES {
        for with_snapshot in [false, true] {
            let (o, expected) = prepared(with_snapshot);
            arm_stall(&o, stage);
            let before = calls(&o);
            {
                let mut fut = pin!(o.probe());
                assert!(poll_once(&mut fut).is_pending());
                assert!(calls(&o) > before, "probe must have reached the source");
                assert_eq!(observe_100(&o), 0);
                assert_eq!(o.observe(), expected);
            }
            assert_eq!(observe_100(&o), 0);
            assert_eq!(o.observe(), expected);
        }
    }
}

#[test]
fn rvpg62_observe_calls_no_port_while_probe_delayed_and_after_it_returns() {
    for stage in STAGES {
        for with_snapshot in [false, true] {
            let (o, expected) = prepared(with_snapshot);
            arm_stall(&o, stage);
            let mut fut = pin!(o.probe());
            assert!(poll_once(&mut fut).is_pending());
            assert_eq!(observe_100(&o), 0);
            assert_eq!(o.observe(), expected);
            o.source().gate.store(true, Ordering::SeqCst);
            assert_eq!(run(fut), ProbeOutcome::Ran);
            assert_eq!(observe_100(&o), 0);
            let now = o.observe();
            assert_eq!(now.db_state(), DbState::Ok);
            assert_eq!(now.pending(), PendingNotices::Count(NEW.0));
            assert_eq!(
                now.revocation(),
                RevocationState::Known {
                    generation: RevocationGeneration::new(NEW.1.0),
                    last_applied_version: AppliedVersion::new(NEW.1.1),
                }
            );
        }
    }
}

#[test]
fn rvpg62_observe_does_not_recheck_after_source_changes() {
    let (o, expected) = prepared(true);
    set_behavior(
        &o,
        Behavior::ready(0, (0, 0)).failing_at(Stage::Db, StatusSourceError::Timeout),
    );
    assert_eq!(observe_100(&o), 0);
    assert_eq!(o.observe(), expected);
}

#[test]
fn rvpg62_concurrent_observe_calls_no_port_while_probe_stalled() {
    // 発見的な試験。主張の根拠は決定的な試験に置く。
    let (o, _) = prepared(true);
    arm_stall(&o, Stage::Db);
    let mut fut = pin!(o.probe());
    assert!(poll_once(&mut fut).is_pending());
    let before = calls(&o);
    thread::scope(|scope| {
        let handles: Vec<_> = (0..4)
            .map(|_| {
                scope.spawn(|| {
                    for _ in 0..100 {
                        let _ = o.observe();
                    }
                })
            })
            .collect();
        for h in handles {
            assert!(h.join().is_ok());
        }
    });
    assert_eq!(calls(&o), before);
}

#[test]
fn rvpg62_observe_returns_generation_and_version_of_snapshot() {
    let pairs = [(7, 5), (8, 5), (8, 6), (3, 6), (0, 0), (u64::MAX, u64::MAX)];
    let o = build(Behavior::ready(GOOD.0, GOOD.1));
    for (g, v) in pairs {
        set_behavior(&o, Behavior::ready(GOOD.0, (g, v)));
        assert_eq!(run(o.probe()), ProbeOutcome::Ran);
        let s = o.observe();
        assert_eq!(
            s.revocation(),
            RevocationState::Known {
                generation: RevocationGeneration::new(g),
                last_applied_version: AppliedVersion::new(v),
            }
        );
        assert!(matches!(s.age(), SnapshotAge::Millis(_)));
    }
}

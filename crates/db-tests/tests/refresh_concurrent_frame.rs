//! 同じ refresh の同時提示の枠の自己試験（AUDB-19・ADB-11。TASK-595 1/8）。
//! 偽の store だけで流し、DB は使わない。メモリ実装でも DB の実装でもなく、合格は `AUDB-19` の根拠にならない（ACPT-7）。

use fandhe_auth_core::db_contract::{
    NewRefresh, Recorded, RefreshRotation, RefreshRotationOutcome, Rejection, StoreError,
    TokenStore,
};
use fandhe_auth_db_tests::contract::token::RefreshSeed;
use fandhe_auth_db_tests::contract::token::concurrent::{
    ConcurrentPresentConfig, DEFAULT_TRIALS, Parallelism, present_all, present_once,
};
use std::collections::HashSet;
use std::collections::hash_map::DefaultHasher;
use std::future::Future;
use std::hash::{Hash, Hasher};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

fn digest(plain: &str) -> u64 {
    let mut h = DefaultHasher::new();
    plain.hash(&mut h);
    h.finish()
}

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    // 完了しない future で無限ループにしない。fake は 1 回の poll で終わるので上限は十分に大きい。
    for _ in 0..10_000 {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
    }
    panic!("future did not complete within the poll limit");
}

#[derive(Clone, Copy)]
enum Mode {
    Normal,
    RotateRetryable,
    RotateRejected,
    SeedFails,
}

struct Fake {
    mode: Mode,
    seeded: Mutex<HashSet<Vec<u8>>>,
    consumed: Mutex<HashSet<u64>>,
    running: AtomicUsize,
    max_running: AtomicUsize,
}

impl Fake {
    fn new(mode: Mode) -> Self {
        Self {
            mode,
            seeded: Mutex::default(),
            consumed: Mutex::default(),
            running: AtomicUsize::new(0),
            max_running: AtomicUsize::new(0),
        }
    }
}

/// 最初の poll で実行中に数えて 1 回 Pending を返し、次の poll で判定する。
struct Yield {
    first: bool,
}
impl Future for Yield {
    type Output = ();
    fn poll(mut self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.first {
            self.first = false;
            cx.waker().wake_by_ref();
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    }
}

impl RefreshSeed for Fake {
    fn seed_refresh(
        &self,
        first: &NewRefresh,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let r = if matches!(self.mode, Mode::SeedFails) {
            Err(StoreError::Retryable)
        } else if self
            .seeded
            .lock()
            .unwrap()
            .insert(first.jti().as_bytes().to_vec())
        {
            Ok(())
        } else {
            Err(StoreError::Retryable)
        };
        std::future::ready(r)
    }
}

impl TokenStore for Fake {
    fn revoke_refresh_lineage(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::RefreshLineageRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn rotate_refresh(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> impl Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send {
        let (change, _) = rotation.into_parts();
        let from = digest(change.presented().secret().expose());
        async move {
            let now = self.running.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_running.fetch_max(now, Ordering::SeqCst);
            Yield { first: true }.await;
            self.running.fetch_sub(1, Ordering::SeqCst);
            match self.mode {
                Mode::RotateRetryable => Err(StoreError::Retryable),
                Mode::RotateRejected => Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
                _ => {
                    if self.consumed.lock().unwrap().insert(from) {
                        Ok(RefreshRotationOutcome::Rotated)
                    } else {
                        Ok(RefreshRotationOutcome::ReuseDetected)
                    }
                }
            }
        }
    }
}

fn cfg(p: Parallelism, trials: u32) -> ConcurrentPresentConfig {
    ConcurrentPresentConfig::new(p)
        .with_trials(trials)
        .expect("trials")
}

#[test]
fn config_defaults_and_validation() {
    assert_eq!(Parallelism::ALL.map(Parallelism::count), [2, 64]);
    assert_ne!(Parallelism::Two.label(), Parallelism::SixtyFour.label());
    let d = ConcurrentPresentConfig::new(Parallelism::Two);
    assert_eq!(d.trials(), DEFAULT_TRIALS);
    assert_eq!(DEFAULT_TRIALS, 100);
    assert!(d.is_contract_scale());
    assert!(d.with_trials(0).is_none());
    let small = d.with_trials(5).expect("5");
    assert_eq!(small.trials(), 5);
    assert!(!small.is_contract_scale());
}

#[test]
fn presents_concurrently_at_both_widths() {
    for p in Parallelism::ALL {
        let fake = Fake::new(Mode::Normal);
        let run = block_on(present_all(&fake, cfg(p, 3))).expect("run");
        assert_eq!(run.trials().len(), 3);
        for t in run.trials() {
            assert_eq!(t.presented(), p.count());
            assert_eq!(t.rotated(), 1);
            assert_eq!(t.reuse_detected(), p.count() - 1);
            assert_eq!(t.failed(), 0);
        }
        assert!(run.every_trial_presented());
        assert_eq!(fake.max_running.load(Ordering::SeqCst), p.count());
    }
}

#[test]
fn trial_count_follows_config() {
    for n in [1, 3, DEFAULT_TRIALS] {
        let fake = Fake::new(Mode::Normal);
        let run = block_on(present_all(&fake, cfg(Parallelism::SixtyFour, n))).expect("run");
        assert_eq!(run.trials().len(), n as usize);
        assert_eq!(run.config().trials(), n);
    }
}

#[test]
fn widths_do_not_collide_but_reuse_of_a_store_is_an_error() {
    let fake = Fake::new(Mode::Normal);
    block_on(present_all(&fake, cfg(Parallelism::Two, 2))).expect("two");
    block_on(present_all(&fake, cfg(Parallelism::SixtyFour, 2))).expect("sixty-four");
    assert!(block_on(present_all(&fake, cfg(Parallelism::Two, 2))).is_err());
}

#[test]
fn out_of_range_trial_is_an_error() {
    let fake = Fake::new(Mode::Normal);
    let c = cfg(Parallelism::Two, 2);
    assert!(block_on(present_once(&fake, &c, 2)).is_err());
    assert!(block_on(present_once(&fake, &c, 1)).is_ok());
}

#[test]
fn classifies_failures_separately() {
    let fake = Fake::new(Mode::RotateRetryable);
    let t = block_on(present_once(&fake, &cfg(Parallelism::Two, 1), 0)).expect("once");
    assert_eq!((t.failed(), t.rejected(), t.rotated()), (2, 0, 0));
    assert_eq!(t.total(), t.presented());
    let fake = Fake::new(Mode::RotateRejected);
    let t = block_on(present_once(&fake, &cfg(Parallelism::Two, 1), 0)).expect("once");
    assert_eq!((t.failed(), t.rejected(), t.rotated()), (0, 2, 0));
    assert_eq!(t.total(), t.presented());
}

#[test]
fn seed_failure_is_an_error_without_values() {
    let fake = Fake::new(Mode::SeedFails);
    let e = block_on(present_all(&fake, cfg(Parallelism::SixtyFour, 2))).expect_err("seed");
    assert!(e.contains("seed failed"));
    assert!(
        !e.contains("cc00") && !e.contains("cd00") && !e.contains("0xcc") && !e.contains("0xcd")
    );
}

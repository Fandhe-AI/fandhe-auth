//! ADB-5（AUDB-13）の同時承認・拒否ケースを、試験専用の偽の実装で確かめる（TASK-591 3/4）。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。交換・逆行・変異 M5-1 は #747。

use fandhe_auth_core::db_contract::{
    DeviceRequestId, DeviceRequestState as S, DeviceRequestStore, NewDeviceRequest, Rejection,
    StoreError,
};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::runner::{Report, run_cases};
use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

fn run<T: DeviceRequestStore>(make: impl Fn() -> T) -> Report {
    block_on(run_cases("fake", make, &contract::device_request::cases()))
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Correct,
    AlwaysOk,
    RetryableLosers,
    UnknownLosers,
    LoserOverwrites,
    WinnerDoesNotWrite,
}

/// 確かめと書き込みを 1 回のロックの中で行う偽の実装。`mode` で壊し方を選ぶ。
struct Fake {
    mode: Mode,
    rows: Mutex<HashMap<Vec<u8>, (S, i64)>>,
    approved: AtomicUsize,
    denied: AtomicUsize,
    won: Mutex<HashSet<Vec<u8>>>,
}

impl Fake {
    fn new(mode: Mode) -> Self {
        Self {
            mode,
            rows: Mutex::new(HashMap::new()),
            approved: AtomicUsize::new(0),
            denied: AtomicUsize::new(0),
            won: Mutex::new(HashSet::new()),
        }
    }

    fn step(&self, id: &DeviceRequestId, now: i64, to: S) -> Result<(), StoreError> {
        let mut rows = self.rows.lock().expect("lock");
        let Some((state, exp)) = rows.get_mut(id.as_bytes()) else {
            return Err(StoreError::Rejected(Rejection::AlreadyConsumed));
        };
        if self.mode == Mode::AlwaysOk {
            *state = to;
            return Ok(());
        }
        let step = if to == S::Approved {
            fandhe_auth_core::db_contract::DeviceRequestStep::Approve
        } else {
            fandhe_auth_core::db_contract::DeviceRequestStep::Deny
        };
        let first = self.mode != Mode::WinnerDoesNotWrite
            || self
                .won
                .lock()
                .expect("lock")
                .insert(id.as_bytes().to_vec());
        if first && state.after(step) == Some(to) && now < *exp {
            if self.mode != Mode::WinnerDoesNotWrite {
                *state = to;
            }
            let counter = if to == S::Approved {
                &self.approved
            } else {
                &self.denied
            };
            counter.fetch_add(1, Ordering::SeqCst);
            return Ok(());
        }
        match self.mode {
            Mode::RetryableLosers => Err(StoreError::Retryable),
            Mode::UnknownLosers => Err(StoreError::Unknown),
            Mode::LoserOverwrites => {
                *state = to;
                Err(StoreError::Rejected(Rejection::AlreadyConsumed))
            }
            _ => Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
        }
    }
}

impl DeviceRequestStore for Fake {
    fn start_device_request(
        &self,
        r: &NewDeviceRequest,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut rows = self.rows.lock().expect("lock");
        let res = match rows.entry(r.id().as_bytes().to_vec()) {
            Entry::Occupied(_) => Err(StoreError::Rejected(Rejection::AlreadyRegistered)),
            Entry::Vacant(e) => {
                e.insert((S::Pending, r.expires_at_ms()));
                Ok(())
            }
        };
        std::future::ready(res)
    }
    fn approve_device_request(
        &self,
        id: &DeviceRequestId,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(self.step(id, now_ms, S::Approved))
    }
    fn deny_device_request(
        &self,
        id: &DeviceRequestId,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(self.step(id, now_ms, S::Denied))
    }
    fn exchange_device_request(
        &self,
        id: &DeviceRequestId,
        _now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let _ = id;
        std::future::ready(Err(StoreError::Rejected(Rejection::AlreadyConsumed)))
    }
    fn device_request_state(
        &self,
        id: &DeviceRequestId,
        _now_ms: i64,
    ) -> impl Future<Output = Result<Option<S>, StoreError>> + Send {
        let s = self
            .rows
            .lock()
            .expect("lock")
            .get(id.as_bytes())
            .map(|r| r.0);
        std::future::ready(Ok(s))
    }
}

#[test]
fn correct_store_passes_and_both_winners_occur() {
    let stores = std::cell::RefCell::new(Vec::new());
    let r = run(|| {
        let f = std::sync::Arc::new(Fake::new(Mode::Correct));
        stores.borrow_mut().push(f.clone());
        ArcStore(f)
    });
    assert_eq!((r.executed(), r.failed()), (1, 0));
    // 交互の並べ方で、承認と拒否の両方が勝つこと（最終の状態の判定の両方の枝を通した確認）。
    let f = stores.borrow()[0].clone();
    assert!(f.approved.load(Ordering::SeqCst) >= 1);
    assert!(f.denied.load(Ordering::SeqCst) >= 1);
}

struct ArcStore(std::sync::Arc<Fake>);
impl DeviceRequestStore for ArcStore {
    fn start_device_request(
        &self,
        r: &NewDeviceRequest,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.0.start_device_request(r)
    }
    fn approve_device_request(
        &self,
        id: &DeviceRequestId,
        n: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.0.approve_device_request(id, n)
    }
    fn deny_device_request(
        &self,
        id: &DeviceRequestId,
        n: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.0.deny_device_request(id, n)
    }
    fn exchange_device_request(
        &self,
        id: &DeviceRequestId,
        n: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.0.exchange_device_request(id, n)
    }
    fn device_request_state(
        &self,
        id: &DeviceRequestId,
        n: i64,
    ) -> impl Future<Output = Result<Option<S>, StoreError>> + Send {
        self.0.device_request_state(id, n)
    }
}

fn fails(mode: Mode, needle: &str) {
    let r = run(|| Fake::new(mode));
    assert_eq!((r.executed(), r.failed()), (1, 1));
    let msg = r.outcomes[0].failure.clone().expect("failure reason");
    assert!(msg.contains(needle), "unexpected reason: {msg}");
}

#[test]
fn store_that_always_succeeds_fails() {
    fails(Mode::AlwaysOk, "success=");
}

#[test]
fn retryable_losers_are_not_counted_as_already_consumed() {
    fails(Mode::RetryableLosers, "success=");
}

#[test]
fn unknown_losers_are_not_counted_as_already_consumed() {
    fails(Mode::UnknownLosers, "success=");
}

#[test]
fn loser_that_overwrites_the_state_fails_the_final_state_check() {
    fails(Mode::LoserOverwrites, "final state");
}

#[test]
fn winner_that_does_not_write_fails_the_final_state_check() {
    fails(Mode::WinnerDoesNotWrite, "final state");
}

//! ADB-5（AUDB-13）の 4 ケースを、試験専用の偽の実装で確かめる（TASK-591）。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。合格を `AUDB-13` の確定に数えない（ACPT-7）。
//! 変異 M5-1 は `mutation/device_request_m5_1.rs`。

use fandhe_auth_core::db_contract::{
    DeviceRequestId, DeviceRequestState as S, DeviceRequestStep as T, DeviceRequestStore,
    NewDeviceRequest, Rejection, StoreError,
};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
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

fn run<T: DeviceRequestStore>(make: impl Fn() -> T) -> TableRun {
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
    /// 交換が状態を見ずに成功する。
    ExchangeAlwaysOk,
    /// 終端の状態からの承認・拒否を受け付ける（逆行を許す）。
    TerminalOverwritten,
    /// 期限を見ずに遷移し、読む口も期限切れと見せない。
    ExpiryIgnored,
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

    fn step(&self, id: &DeviceRequestId, now: i64, step: T) -> Result<(), StoreError> {
        let to = match step {
            T::Approve => S::Approved,
            T::Deny => S::Denied,
            _ => S::Exchanged,
        };
        let mut rows = self.rows.lock().expect("lock");
        let Some((state, exp)) = rows.get_mut(id.as_bytes()) else {
            return Err(StoreError::Rejected(Rejection::AlreadyConsumed));
        };
        let unconditional = self.mode == Mode::AlwaysOk
            || (self.mode == Mode::ExchangeAlwaysOk && step == T::Exchange)
            || (self.mode == Mode::TerminalOverwritten
                && step != T::Exchange
                && state.is_terminal());
        if unconditional {
            *state = to;
            return Ok(());
        }
        let first = self.mode != Mode::WinnerDoesNotWrite
            || self
                .won
                .lock()
                .expect("lock")
                .insert(id.as_bytes().to_vec());
        let fresh = self.mode == Mode::ExpiryIgnored || now < *exp;
        if first && state.after(step) == Some(to) && fresh {
            if self.mode != Mode::WinnerDoesNotWrite {
                *state = to;
            }
            match step {
                T::Approve => self.approved.fetch_add(1, Ordering::SeqCst),
                T::Deny => self.denied.fetch_add(1, Ordering::SeqCst),
                _ => 0,
            };
            return Ok(());
        }
        match self.mode {
            Mode::RetryableLosers => Err(StoreError::Retryable),
            Mode::UnknownLosers => Err(StoreError::Unknown),
            Mode::LoserOverwrites => {
                *state = to;
                Err(StoreError::Rejected(Rejection::AlreadyConsumed))
            }
            _ if !state.is_terminal() && now >= *exp => {
                Err(StoreError::Rejected(Rejection::Expired))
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
    fn insert_unique_user_code(
        &self,
        _: &NewDeviceRequest,
        _: &fandhe_auth_core::db_contract::UserCodeHmac,
        _: i64,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        // 試験専用: この表では流さない。成否不明は失敗として扱う
        std::future::ready(Err(StoreError::Unknown))
    }
    fn approve_device_request(
        &self,
        id: &DeviceRequestId,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(self.step(id, now_ms, T::Approve))
    }
    fn deny_device_request(
        &self,
        id: &DeviceRequestId,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(self.step(id, now_ms, T::Deny))
    }
    fn exchange_device_request(
        &self,
        id: &DeviceRequestId,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(self.step(id, now_ms, T::Exchange))
    }
    fn device_request_state(
        &self,
        id: &DeviceRequestId,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<S>, StoreError>> + Send {
        let s = self
            .rows
            .lock()
            .expect("lock")
            .get(id.as_bytes())
            .map(|&(state, exp)| {
                if self.mode != Mode::ExpiryIgnored && !state.is_terminal() && now_ms >= exp {
                    S::Expired
                } else {
                    state
                }
            });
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
    assert_eq!((r.executed(), r.failed()), (4, 0));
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
    fn insert_unique_user_code(
        &self,
        r: &NewDeviceRequest,
        h: &fandhe_auth_core::db_contract::UserCodeHmac,
        n: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.0.insert_unique_user_code(r, h, n)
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

/// 落ちたケースの位置の一覧と、位置 0 の理由に `needle` を含むこと（位置 0 が落ちるときだけ）を確かめる。
const POS_ALWAYS_OK: &[usize] = &[0, 1, 2, 3];
const POS_RETRYABLE: &[usize] = &[0, 1, 2, 3];
const POS_UNKNOWN: &[usize] = &[0, 1, 2, 3];
const POS_OVERWRITES: &[usize] = &[0, 2, 3];
const POS_NO_WRITE: &[usize] = &[0, 1, 2, 3];
const POS_EXCHANGE_OK: &[usize] = &[1, 2, 3];
const POS_TERMINAL: &[usize] = &[0, 3];
const POS_EXPIRY: &[usize] = &[2, 3];

fn fails(mode: Mode, needle: &str, positions: &[usize]) {
    let r = run(|| Fake::new(mode));
    assert_eq!(r.executed(), 4);
    let failed: Vec<usize> = (0..4)
        .filter(|i| r.outcomes()[*i].failure().is_some())
        .collect();
    assert_eq!(failed, positions);
    if positions.contains(&0) {
        let msg = r.outcomes()[0].failure().expect("failure reason");
        assert!(msg.contains(needle), "unexpected reason: {msg}");
    }
}

#[test]
fn store_that_always_succeeds_fails() {
    fails(Mode::AlwaysOk, "success=", POS_ALWAYS_OK);
}

#[test]
fn retryable_losers_are_not_counted_as_already_consumed() {
    fails(Mode::RetryableLosers, "success=", POS_RETRYABLE);
}

#[test]
fn unknown_losers_are_not_counted_as_already_consumed() {
    fails(Mode::UnknownLosers, "success=", POS_UNKNOWN);
}

#[test]
fn loser_that_overwrites_the_state_fails_the_final_state_check() {
    fails(Mode::LoserOverwrites, "final state", POS_OVERWRITES);
}

#[test]
fn winner_that_does_not_write_fails_the_final_state_check() {
    fails(Mode::WinnerDoesNotWrite, "final state", POS_NO_WRITE);
}

#[test]
fn exchange_that_ignores_the_state_fails_exchange_cases() {
    fails(Mode::ExchangeAlwaysOk, "", POS_EXCHANGE_OK);
}

#[test]
fn terminal_state_that_can_be_overwritten_fails_the_reverse_case() {
    fails(Mode::TerminalOverwritten, "", POS_TERMINAL);
}

#[test]
fn expiry_that_is_ignored_fails_expiry_cases() {
    fails(Mode::ExpiryIgnored, "", POS_EXPIRY);
}

//! ユーザーコードの HMAC の一意性ケース 4 件を、試験専用の偽の実装で確かめる（TASK-504 4/8。DGRT-23・SECR-34）。
//! 偽の実装は DB の実装ではない。合格を `DGRT-23` の確定に数えない（ACPT-7）。
//! 変異は spec に ID が無く、この試験の `Mode` で表す。検知されること（不合格になること）を確かめる。

use fandhe_auth_core::db_contract::{
    DeviceRequestId, DeviceRequestState as S, DeviceRequestStore, NewDeviceRequest, Rejection,
    StoreError, UserCodeHmac,
};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

/// 偽の実装は即時に完了する。上限を超えたら `Pending` を返し続けたと見なして失敗にする（AUDB-6）。
const POLL_LIMIT: usize = 1_000;

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..POLL_LIMIT {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
    }
    panic!("future did not complete within the poll limit");
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Correct,
    /// 一意性の検査を外し、同じ HMAC でも保存する。
    NoCheck,
    /// 保存してから衝突を返す。
    StoreThenCollide,
    /// 全ての開始を衝突にする（偽の衝突）。
    AlwaysCollide,
    /// 同じ ID も衝突として返す。
    IdAsCollision,
}

type Rows = HashMap<Vec<u8>, (S, i64, Option<[u8; 32]>)>;

struct Fake {
    mode: Mode,
    rows: Mutex<Rows>,
}

impl Fake {
    fn new(mode: Mode) -> Self {
        Self {
            mode,
            rows: Mutex::new(HashMap::new()),
        }
    }

    fn insert(&self, r: &NewDeviceRequest, h: &UserCodeHmac, now: i64) -> Result<(), StoreError> {
        let mut rows = self.rows.lock().expect("lock");
        if self.mode == Mode::AlwaysCollide {
            return Err(StoreError::Rejected(Rejection::Collision));
        }
        let key = r.id().as_bytes().to_vec();
        if rows.contains_key(&key) {
            let kind = if self.mode == Mode::IdAsCollision {
                Rejection::Collision
            } else {
                Rejection::AlreadyRegistered
            };
            return Err(StoreError::Rejected(kind));
        }
        let live = rows.values().any(|(s, exp, hm)| {
            *hm == Some(h.expose()) && matches!(s, S::Pending | S::Approved) && now < *exp
        });
        let row = (S::Pending, r.expires_at_ms(), Some(h.expose()));
        match (live, self.mode) {
            (true, Mode::NoCheck) | (false, _) => {
                rows.insert(key, row);
                Ok(())
            }
            (true, Mode::StoreThenCollide) => {
                rows.insert(key, row);
                Err(StoreError::Rejected(Rejection::Collision))
            }
            (true, _) => Err(StoreError::Rejected(Rejection::Collision)),
        }
    }
}

impl DeviceRequestStore for Fake {
    fn start_device_request(
        &self,
        _: &NewDeviceRequest,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn insert_unique_user_code(
        &self,
        r: &NewDeviceRequest,
        h: &UserCodeHmac,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(self.insert(r, h, now_ms))
    }
    fn approve_device_request(
        &self,
        id: &DeviceRequestId,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut rows = self.rows.lock().expect("lock");
        let res = match rows.get_mut(id.as_bytes()) {
            Some((s @ S::Pending, exp, _)) if now_ms < *exp => {
                *s = S::Approved;
                Ok(())
            }
            _ => Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
        };
        std::future::ready(res)
    }
    fn deny_device_request(
        &self,
        _: &DeviceRequestId,
        _: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn exchange_device_request(
        &self,
        _: &DeviceRequestId,
        _: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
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
            .map(|&(s, exp, _)| {
                if !s.is_terminal() && now_ms >= exp {
                    S::Expired
                } else {
                    s
                }
            });
        std::future::ready(Ok(s))
    }
}

struct ArcStore(Arc<Fake>);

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
        h: &UserCodeHmac,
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

fn run(mode: Mode) -> TableRun {
    block_on(run_cases(
        "fake",
        || ArcStore(Arc::new(Fake::new(mode))),
        &contract::device_request::user_code_cases(),
    ))
}

#[test]
fn correct_store_passes_all_four_cases() {
    let r = run(Mode::Correct);
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((r.executed(), r.failed()), (4, 0));
}

#[test]
fn missing_uniqueness_check_is_detected() {
    let r = run(Mode::NoCheck);
    assert_eq!(r.executed(), 4);
    assert!(r.failed() >= 1);
}

#[test]
fn storing_before_reporting_collision_is_detected() {
    let r = run(Mode::StoreThenCollide);
    assert_eq!(r.executed(), 4);
    assert!(r.failed() >= 1);
}

#[test]
fn false_collisions_are_detected() {
    let r = run(Mode::AlwaysCollide);
    assert_eq!(r.executed(), 4);
    assert!(r.failed() >= 1);
}

#[test]
fn id_conflict_reported_as_collision_is_detected() {
    let r = run(Mode::IdAsCollision);
    assert_eq!(r.executed(), 4);
    assert!(r.failed() >= 1);
}

/// 全ての操作が完了しない実装。止まらずに失敗として表に出ること（AUDB-6）。
struct NeverReady;

impl DeviceRequestStore for NeverReady {
    fn start_device_request(
        &self,
        _: &NewDeviceRequest,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::pending()
    }
    fn insert_unique_user_code(
        &self,
        _: &NewDeviceRequest,
        _: &UserCodeHmac,
        _: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::pending()
    }
    fn approve_device_request(
        &self,
        _: &DeviceRequestId,
        _: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::pending()
    }
    fn deny_device_request(
        &self,
        _: &DeviceRequestId,
        _: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::pending()
    }
    fn exchange_device_request(
        &self,
        _: &DeviceRequestId,
        _: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::pending()
    }
    fn device_request_state(
        &self,
        _: &DeviceRequestId,
        _: i64,
    ) -> impl Future<Output = Result<Option<S>, StoreError>> + Send {
        std::future::pending()
    }
}

#[test]
#[should_panic(expected = "future did not complete within the poll limit")]
fn never_completing_store_fails_instead_of_hanging() {
    let _ = block_on(run_cases(
        "never-ready",
        || NeverReady,
        &contract::device_request::user_code_cases(),
    ));
}

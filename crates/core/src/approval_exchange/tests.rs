//! 承認の 1 回きりの交換の試験（`TASK-789` 1/6。`HAPR-19`・`DGRT-9`・`DGRT-36`・`DGRT-34`・`ADLG-3`・`AUDB-28`）。
//! store は〔モック〕で、`HAPR-19` を満たした根拠や確定にしない（`ACPT-7`）。並列・件数・確認からの通し試験は `reuse_tests`。

use std::collections::HashMap;
use std::future::Future;
use std::pin::pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use super::{ApprovalExchangeError as E, ApprovalExchangeRefusal as R, exchange_approval_once};
use crate::db_contract::{
    DeviceRequestId, DeviceRequestState as S, DeviceRequestStep as T, DeviceRequestStore,
    NewDeviceRequest, Rejection, StoreError,
};

mod reuse_tests;

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

fn rid(b: u8) -> DeviceRequestId {
    DeviceRequestId::new(vec![b]).unwrap()
}

const REFUSED: StoreError = StoreError::Rejected(Rejection::AlreadyConsumed);

/// 契約の遷移表と期限の規則を再現するメモリ上の store。
#[derive(Default)]
struct MemStore(Mutex<HashMap<Vec<u8>, (S, i64)>>);

impl MemStore {
    fn step(&self, id: &DeviceRequestId, now: i64, step: T) -> Result<(), StoreError> {
        let mut m = self.0.lock().unwrap();
        let Some((state, exp)) = m.get_mut(id.as_bytes()) else {
            return Err(REFUSED);
        };
        let Some(next) = state.after(step) else {
            return Err(REFUSED);
        };
        if now >= *exp {
            return Err(StoreError::Rejected(Rejection::Expired));
        }
        *state = next;
        Ok(())
    }
    fn state_of(&self, id: &DeviceRequestId) -> Option<S> {
        self.0.lock().unwrap().get(id.as_bytes()).map(|v| v.0)
    }
}

impl DeviceRequestStore for MemStore {
    fn start_device_request(
        &self,
        r: &NewDeviceRequest,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.0
            .lock()
            .unwrap()
            .insert(r.id().as_bytes().to_vec(), (S::INITIAL, r.expires_at_ms()));
        std::future::ready(Ok(()))
    }
    fn insert_unique_user_code(
        &self,
        _: &NewDeviceRequest,
        _: &crate::db_contract::UserCodeHmac,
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
        _now_ms: i64,
    ) -> impl Future<Output = Result<Option<S>, StoreError>> + Send {
        std::future::ready(Ok(self.state_of(id)))
    }
}

fn started(ids: &[u8], exp: i64) -> MemStore {
    let s = MemStore::default();
    for b in ids {
        block_on(s.start_device_request(&NewDeviceRequest::new(rid(*b), exp))).unwrap();
    }
    s
}

#[test]
fn hapr19_dgrt9_second_exchange_after_approval_is_refused() {
    let s = started(&[1], 100);
    block_on(s.approve_device_request(&rid(1), 10)).unwrap();
    assert_eq!(block_on(exchange_approval_once(&s, &rid(1), 11)), Ok(()));
    assert_eq!(
        block_on(exchange_approval_once(&s, &rid(1), 12)),
        Err(E::Refused(R::NotExchangeable))
    );
    assert_eq!(s.state_of(&rid(1)), Some(S::Exchanged));
}

#[test]
fn hapr19_unapproved_and_unknown_requests_are_refused() {
    let s = started(&[1], 100);
    assert_eq!(
        block_on(exchange_approval_once(&s, &rid(1), 10)),
        Err(E::Refused(R::NotExchangeable))
    );
    assert_eq!(
        block_on(exchange_approval_once(&s, &rid(9), 10)),
        Err(E::Refused(R::NotExchangeable))
    );
    assert_eq!(s.state_of(&rid(1)), Some(S::Pending));
}

#[test]
fn dgrt36_denied_request_cannot_be_approved_or_exchanged() {
    let s = started(&[1], 100);
    block_on(s.deny_device_request(&rid(1), 10)).unwrap();
    assert_eq!(
        block_on(s.approve_device_request(&rid(1), 11)),
        Err(REFUSED)
    );
    assert_eq!(
        block_on(exchange_approval_once(&s, &rid(1), 12)),
        Err(E::Refused(R::NotExchangeable))
    );
    assert_eq!(s.state_of(&rid(1)), Some(S::Denied));
}

#[test]
fn dgrt34_expiry_boundary_is_exclusive() {
    let s = started(&[1, 2], 100);
    block_on(s.approve_device_request(&rid(1), 10)).unwrap();
    block_on(s.approve_device_request(&rid(2), 10)).unwrap();
    assert_eq!(block_on(exchange_approval_once(&s, &rid(1), 99)), Ok(()));
    assert_eq!(
        block_on(exchange_approval_once(&s, &rid(2), 100)),
        Err(E::Refused(R::Expired))
    );
    assert_eq!(s.state_of(&rid(2)), Some(S::Approved));
}

#[test]
fn adlg3_approval_of_another_request_does_not_allow_exchange() {
    let s = started(&[1, 2], 100);
    block_on(s.approve_device_request(&rid(1), 10)).unwrap();
    assert_eq!(
        block_on(exchange_approval_once(&s, &rid(2), 11)),
        Err(E::Refused(R::NotExchangeable))
    );
    assert_eq!(block_on(exchange_approval_once(&s, &rid(1), 12)), Ok(()));
}

/// 固定の結果を返し、各操作の呼び出し回数を数える store。
struct FixedStore {
    result: Result<(), StoreError>,
    exchanges: AtomicUsize,
    state_reads: AtomicUsize,
}

impl FixedStore {
    fn new(result: Result<(), StoreError>) -> Self {
        Self {
            result,
            exchanges: AtomicUsize::new(0),
            state_reads: AtomicUsize::new(0),
        }
    }
}

impl DeviceRequestStore for FixedStore {
    fn start_device_request(
        &self,
        _: &NewDeviceRequest,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn insert_unique_user_code(
        &self,
        _: &NewDeviceRequest,
        _: &crate::db_contract::UserCodeHmac,
        _: i64,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        // 試験専用: この表では流さない。成否不明は失敗として扱う
        std::future::ready(Err(StoreError::Unknown))
    }
    fn approve_device_request(
        &self,
        _: &DeviceRequestId,
        _: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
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
        self.exchanges.fetch_add(1, Ordering::Relaxed);
        std::future::ready(self.result)
    }
    fn device_request_state(
        &self,
        _: &DeviceRequestId,
        _: i64,
    ) -> impl Future<Output = Result<Option<S>, StoreError>> + Send {
        self.state_reads.fetch_add(1, Ordering::Relaxed);
        std::future::ready(Ok(Some(S::Approved)))
    }
}

#[test]
fn audb28_every_store_result_maps_fail_closed_with_one_call() {
    use Rejection as J;
    let cases: [(Result<(), StoreError>, Result<(), E>); 11] = [
        (Ok(()), Ok(())),
        (Err(REFUSED), Err(E::Refused(R::NotExchangeable))),
        (
            Err(StoreError::Rejected(J::Expired)),
            Err(E::Refused(R::Expired)),
        ),
        (
            Err(StoreError::Rejected(J::AlreadyRegistered)),
            Err(E::Internal),
        ),
        (Err(StoreError::Rejected(J::Reused)), Err(E::Internal)),
        (
            Err(StoreError::Rejected(J::AlreadyLinked)),
            Err(E::Internal),
        ),
        (
            Err(StoreError::Rejected(J::CapacityReached)),
            Err(E::Internal),
        ),
        (
            Err(StoreError::Rejected(J::LastLoginMethod)),
            Err(E::Internal),
        ),
        (
            Err(StoreError::Rejected(J::ActorNotAccepted)),
            Err(E::Internal),
        ),
        (
            Err(StoreError::Retryable),
            Err(E::Store(StoreError::Retryable)),
        ),
        (Err(StoreError::Unknown), Err(E::Store(StoreError::Unknown))),
    ];
    for (given, want) in cases {
        let s = FixedStore::new(given);
        assert_eq!(block_on(exchange_approval_once(&s, &rid(1), 5)), want);
        assert_eq!(s.exchanges.load(Ordering::Relaxed), 1, "再試行しない");
        assert_eq!(s.state_reads.load(Ordering::Relaxed), 0, "状態を読まない");
    }
}

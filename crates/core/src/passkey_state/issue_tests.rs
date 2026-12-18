//! state の保存の処理の試験（TASK-190 2/8。`PKEY-9`・`AUDB-9`・`AUDB-16`・`AUDB-28`・`HOST-2`・SECR-23）。
//! store は〔モック〕で、契約の充足の根拠にしない。

use std::future::Future;
use std::pin::pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use super::issue::{IssueStateError, issue_state};
use super::payload::decode;
use crate::db_contract::{
    PrincipalId, Rejection, StoreError, WebauthnState, WebauthnStateId, WebauthnStateStore,
};
use crate::passkey_state::{StateBinding, StateId};
use crate::ports::fixed::FixedRng;
use crate::ports::{Rng, RngError};
use fandhe_auth_secret::SecretString;

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

struct MockStore {
    result: Result<(), StoreError>,
    saved: Mutex<Vec<WebauthnState>>,
}

impl MockStore {
    fn new(result: Result<(), StoreError>) -> Self {
        Self {
            result,
            saved: Mutex::new(Vec::new()),
        }
    }
    fn calls(&self) -> usize {
        self.saved.lock().unwrap().len()
    }
}

impl WebauthnStateStore for MockStore {
    fn issue_webauthn_state(
        &self,
        state: &WebauthnState,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.saved.lock().unwrap().push(state.clone());
        std::future::ready(self.result)
    }
    fn consume_webauthn_state(
        &self,
        _id: &WebauthnStateId,
        _now_ms: i64,
    ) -> impl Future<Output = Result<Option<WebauthnState>, StoreError>> + Send {
        std::future::ready(Ok(None))
    }
}

struct CountingFailRng(AtomicUsize);

impl Rng for CountingFailRng {
    fn fill(&self, _buf: &mut [u8]) -> Result<(), RngError> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Err(RngError::Unavailable)
    }
}

fn pid() -> PrincipalId {
    PrincipalId::new(vec![9, 8, 7]).unwrap()
}

fn bindings() -> [StateBinding; 4] {
    [
        StateBinding::Register,
        StateBinding::Login,
        StateBinding::Reauth(pid()),
        StateBinding::AddPasskey(pid()),
    ]
}

fn body() -> SecretString {
    SecretString::new("challenge-body-xyz")
}

#[test]
fn pkey9_issue_saves_once_and_returns_only_state_id() {
    for b in bindings() {
        let store = MockStore::new(Ok(()));
        let rng = FixedRng::new(3);
        let id = block_on(issue_state(&store, &rng, &b, &body(), 1_000, 300_000)).unwrap();
        let saved = store.saved.lock().unwrap();
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0].id(), &id.to_store_id().unwrap());
        assert_eq!(saved[0].expires_at_ms(), 301_000);
        let d = decode(saved[0].payload()).unwrap();
        assert_eq!(d.binding(), &b);
        assert_eq!(d.body().expose(), "challenge-body-xyz");
        assert_eq!(id.expose().len(), 36);
        assert!(!id.expose().contains("challenge"));
        let dbg = format!("{id:?}");
        assert_eq!(dbg, "StateId(..)");
        assert!(StateId::parse(id.expose()).is_some());
    }
}

#[test]
fn audb28_store_errors_return_no_id_and_do_not_retry() {
    for e in [
        StoreError::Rejected(Rejection::AlreadyRegistered),
        StoreError::Unknown,
        StoreError::Retryable,
    ] {
        let store = MockStore::new(Err(e));
        let rng = FixedRng::new(1);
        let r = block_on(issue_state(
            &store,
            &rng,
            &StateBinding::Login,
            &body(),
            0,
            10,
        ));
        assert_eq!(r.unwrap_err(), IssueStateError::Store(e));
        assert_eq!(store.calls(), 1);
    }
}

#[test]
fn host2_rng_failure_skips_store() {
    let store = MockStore::new(Ok(()));
    let rng = CountingFailRng(AtomicUsize::new(0));
    let r = block_on(issue_state(
        &store,
        &rng,
        &StateBinding::Login,
        &body(),
        0,
        10,
    ));
    assert_eq!(r.unwrap_err(), IssueStateError::Rng(RngError::Unavailable));
    assert_eq!(store.calls(), 0);
}

#[test]
fn audb16_invalid_lifetime_skips_rng_and_store() {
    for (now, ttl) in [(0, 0), (0, -1), (i64::MAX, 1), (5, i64::MAX)] {
        let store = MockStore::new(Ok(()));
        let rng = CountingFailRng(AtomicUsize::new(0));
        let r = block_on(issue_state(
            &store,
            &rng,
            &StateBinding::Login,
            &body(),
            now,
            ttl,
        ));
        assert_eq!(r.unwrap_err(), IssueStateError::InvalidLifetime);
        assert_eq!(store.calls(), 0);
        assert_eq!(rng.0.load(Ordering::Relaxed), 0);
    }
}

#[test]
fn pkey9_empty_body_is_rejected_before_store() {
    let store = MockStore::new(Ok(()));
    let rng = FixedRng::new(1);
    let r = block_on(issue_state(
        &store,
        &rng,
        &StateBinding::Login,
        &SecretString::new(""),
        0,
        10,
    ));
    assert_eq!(r.unwrap_err(), IssueStateError::InvalidBody);
    assert_eq!(store.calls(), 0);
}

#[test]
fn secr23_error_debug_has_no_values() {
    let dbg = format!("{:?}", IssueStateError::Store(StoreError::Unknown));
    assert!(!dbg.contains("challenge"));
}

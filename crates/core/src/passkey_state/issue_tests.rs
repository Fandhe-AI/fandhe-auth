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
use crate::passkey_state::{StateBinding, StateId, store_id_from_text};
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

/// 実行ごとに変わる試験用の値を作る（秘密値の形の本体を固定文字列でコミットしない。`secret-values.md`）。
fn random_text(tag: &str) -> String {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write(tag.as_bytes());
    format!("{tag}-{:016x}", h.finish())
}

fn body() -> SecretString {
    SecretString::new(random_text("body"))
}

#[test]
fn pkey9_issue_saves_once_and_returns_only_state_id() {
    for (seed, b) in (3u64..).zip(bindings()) {
        let store = MockStore::new(Ok(()));
        let rng = FixedRng::new(seed);
        let text = random_text("body");
        let id = block_on(issue_state(
            &store,
            &rng,
            &b,
            &SecretString::new(text.clone()),
            1_000,
            300_000,
        ))
        .unwrap();
        let saved = store.saved.lock().unwrap();
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0].id(), &store_id_from_text(id.expose()).unwrap());
        assert_eq!(saved[0].expires_at_ms(), 301_000);
        let d = decode(saved[0].payload()).unwrap();
        assert_eq!(d.binding(), &b);
        assert_eq!(d.body().expose(), text);
        assert_eq!(id.expose().len(), 36);
        assert!(!id.expose().contains(&text));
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
    let text = random_text("body");
    let principal_bytes = vec![0xA1u8, 0xB2, 0xC3];
    let principal = PrincipalId::new(principal_bytes.clone()).unwrap();
    let id_text = StateId::generate(&FixedRng::new(5))
        .unwrap()
        .expose()
        .to_owned();
    let binding = StateBinding::Reauth(principal);
    let secret = SecretString::new(text.clone());
    let mut errors = vec![IssueStateError::Internal];
    // 入力の失敗で出る種別（期間・本体・乱数・保存の各誤り）。
    errors.push(
        block_on(issue_state(
            &MockStore::new(Ok(())),
            &FixedRng::new(5),
            &binding,
            &secret,
            0,
            0,
        ))
        .unwrap_err(),
    );
    errors.push(
        block_on(issue_state(
            &MockStore::new(Ok(())),
            &FixedRng::new(5),
            &binding,
            &SecretString::new(""),
            0,
            10,
        ))
        .unwrap_err(),
    );
    errors.push(
        block_on(issue_state(
            &MockStore::new(Ok(())),
            &CountingFailRng(AtomicUsize::new(0)),
            &binding,
            &secret,
            0,
            10,
        ))
        .unwrap_err(),
    );
    for e in [
        StoreError::Rejected(Rejection::AlreadyRegistered),
        StoreError::Unknown,
        StoreError::Retryable,
    ] {
        errors.push(
            block_on(issue_state(
                &MockStore::new(Err(e)),
                &FixedRng::new(5),
                &binding,
                &secret,
                0,
                10,
            ))
            .unwrap_err(),
        );
    }
    assert_eq!(errors.len(), 7);
    for e in errors {
        let dbg = format!("{e:?}");
        assert!(!dbg.contains(&text), "{dbg}");
        assert!(!dbg.contains(&id_text), "{dbg}");
        assert!(!dbg.contains(&format!("{principal_bytes:?}")), "{dbg}");
        assert!(
            !dbg.contains("A1B2C3") && !dbg.to_lowercase().contains("a1b2c3"),
            "{dbg}"
        );
    }
}

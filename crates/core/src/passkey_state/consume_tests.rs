//! state の消費・期限の処理の試験（TASK-190 3/8。`PKEY-10`・`PKEY-11`・`AUDB-9`・`AUDB-16`・`AUDB-28`・SECR-23）。
//! store は〔モック〕で、契約の充足の根拠にせず、`PKEY-10`・`PKEY-11` の確定の範囲も広げない。

use std::collections::HashMap;
use std::future::Future;
use std::pin::pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use super::consume::{ConsumeStateError, StateInvalidReason, consume_state, consume_state_text};
use super::issue::issue_state;
use crate::db_contract::{
    PrincipalId, Rejection, StoreError, WebauthnState, WebauthnStateId, WebauthnStatePayload,
    WebauthnStateStore,
};
use crate::passkey_state::{StateBinding, StateId, store_id_from_text};
use crate::ports::fixed::FixedRng;
use fandhe_auth_secret::SecretString;

pub(super) fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

/// 契約の分岐を再現するメモリ上の store。
#[derive(Default)]
pub(crate) struct MemStore(Mutex<HashMap<Vec<u8>, (WebauthnState, bool)>>);

impl MemStore {
    /// 発行した state の数と消費済みの数。ID と本体は返さない。
    pub(crate) fn counts(&self) -> (usize, usize) {
        let m = self.0.lock().unwrap();
        (
            m.len(),
            m.values().filter(|(_, consumed)| *consumed).count(),
        )
    }
}

impl WebauthnStateStore for MemStore {
    fn issue_webauthn_state(
        &self,
        state: &WebauthnState,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut m = self.0.lock().unwrap();
        let key = state.id().as_bytes().to_vec();
        let r = match m.entry(key) {
            std::collections::hash_map::Entry::Occupied(_) => {
                Err(StoreError::Rejected(Rejection::AlreadyRegistered))
            }
            std::collections::hash_map::Entry::Vacant(v) => {
                v.insert((state.clone(), false));
                Ok(())
            }
        };
        std::future::ready(r)
    }
    fn consume_webauthn_state(
        &self,
        id: &WebauthnStateId,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<WebauthnState>, StoreError>> + Send {
        let mut m = self.0.lock().unwrap();
        let r = match m.get_mut(id.as_bytes()) {
            None => Ok(None),
            Some((_, true)) => Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
            Some((s, _)) if now_ms >= s.expires_at_ms() => {
                Err(StoreError::Rejected(Rejection::Expired))
            }
            Some((s, consumed)) => {
                *consumed = true;
                Ok(Some(s.clone()))
            }
        };
        std::future::ready(r)
    }
}

/// 固定の結果を返し、呼び出し回数を数える store。
pub(super) struct FixedStore {
    result: Result<Option<WebauthnState>, StoreError>,
    calls: AtomicUsize,
}

impl FixedStore {
    pub(super) fn new(result: Result<Option<WebauthnState>, StoreError>) -> Self {
        Self {
            result,
            calls: AtomicUsize::new(0),
        }
    }
    pub(super) fn calls(&self) -> usize {
        self.calls.load(Ordering::Relaxed)
    }
}

impl WebauthnStateStore for FixedStore {
    fn issue_webauthn_state(
        &self,
        _state: &WebauthnState,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Ok(()))
    }
    fn consume_webauthn_state(
        &self,
        _id: &WebauthnStateId,
        _now_ms: i64,
    ) -> impl Future<Output = Result<Option<WebauthnState>, StoreError>> + Send {
        self.calls.fetch_add(1, Ordering::Relaxed);
        std::future::ready(self.result.clone())
    }
}

pub(super) fn pid() -> PrincipalId {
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

/// 実行ごとに変わる試験用の値（秘密値の形の本体を固定文字列でコミットしない。`secret-values.md`）。
pub(super) fn random_text(tag: &str) -> String {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write(tag.as_bytes());
    format!("{tag}-{:016x}", h.finish())
}

fn id_for(seed: u64) -> (StateId, WebauthnStateId) {
    let id = StateId::generate(&FixedRng::new(seed)).unwrap();
    let sid = store_id_from_text(id.expose()).unwrap();
    (id, sid)
}

fn payload_for(b: &StateBinding, text: &str) -> WebauthnStatePayload {
    let mem = MemStore::default();
    let id = block_on(issue_state(
        &mem,
        &FixedRng::new(1),
        b,
        &SecretString::new(text),
        0,
        10,
    ))
    .unwrap();
    let sid = store_id_from_text(id.expose()).unwrap();
    let m = mem.0.lock().unwrap();
    m.get(sid.as_bytes()).unwrap().0.payload().clone()
}

/// `issue_state` で保存し、期限が `now + ttl` の state の ID を返す。
pub(super) fn issued(mem: &MemStore, seed: u64, b: &StateBinding, text: &str, ttl: i64) -> StateId {
    block_on(issue_state(
        mem,
        &FixedRng::new(seed),
        b,
        &SecretString::new(text),
        1_000,
        ttl,
    ))
    .unwrap()
}

fn invalid(r: Result<impl Sized, ConsumeStateError>) -> StateInvalidReason {
    match r {
        Err(ConsumeStateError::StateInvalid(x)) => x,
        Err(e) => panic!("unexpected error {e:?}"),
        Ok(_) => panic!("unexpected success"),
    }
}

#[test]
fn pkey10_first_consume_returns_binding_and_body() {
    for (seed, b) in (3u64..).zip(bindings()) {
        let mem = MemStore::default();
        let text = random_text("body");
        let id = issued(&mem, seed, &b, &text, 300_000);
        let d = block_on(consume_state(&mem, &id, 1_001)).unwrap();
        assert_eq!(d.binding(), &b);
        assert_eq!(d.body().expose(), text);
    }
}

#[test]
fn pkey10_second_consume_is_state_invalid() {
    let mem = MemStore::default();
    let id = issued(&mem, 3, &StateBinding::Login, &random_text("body"), 300_000);
    assert!(block_on(consume_state(&mem, &id, 1_001)).is_ok());
    let r = block_on(consume_state(&mem, &id, 1_002));
    assert_eq!(invalid(r), StateInvalidReason::AlreadyConsumed);
}

#[test]
fn pkey11_boundary_three_points() {
    let ttl = 5_000;
    let exp = 1_000 + ttl;
    for (now, want) in [
        (exp - 1, None),
        (exp, Some(StateInvalidReason::Expired)),
        (exp + 1, Some(StateInvalidReason::Expired)),
    ] {
        let mem = MemStore::default();
        let id = issued(&mem, 4, &StateBinding::Login, &random_text("body"), ttl);
        let r = block_on(consume_state(&mem, &id, now));
        match want {
            None => assert!(r.is_ok()),
            Some(w) => assert_eq!(invalid(r), w),
        }
    }
}

#[test]
fn pkey11_core_rechecks_expiry_even_if_store_returns_state() {
    let (id, sid) = id_for(6);
    let exp = 10_000;
    let st = WebauthnState::new(
        sid,
        exp,
        payload_for(&StateBinding::Login, &random_text("body")),
    );
    for (now, ok) in [(exp - 1, true), (exp, false), (exp + 1, false)] {
        let store = FixedStore::new(Ok(Some(st.clone())));
        let r = block_on(consume_state(&store, &id, now));
        assert_eq!(store.calls(), 1);
        if ok {
            assert!(r.is_ok());
        } else {
            assert_eq!(invalid(r), StateInvalidReason::Expired);
        }
    }
}

#[test]
fn pkey11_i64_extremes() {
    let (id, sid) = id_for(7);
    let p = payload_for(&StateBinding::Login, &random_text("body"));
    for (exp, now, ok) in [
        (i64::MAX, i64::MAX - 1, true),
        (i64::MAX, i64::MAX, false),
        (i64::MIN, i64::MIN, false),
        (i64::MAX, i64::MIN, true),
        (i64::MIN, i64::MAX, false),
    ] {
        let store = FixedStore::new(Ok(Some(WebauthnState::new(sid.clone(), exp, p.clone()))));
        assert_eq!(block_on(consume_state(&store, &id, now)).is_ok(), ok);
    }
}

#[test]
fn audb9_unknown_id_is_state_invalid_not_found() {
    let (id, _) = id_for(8);
    let r = block_on(consume_state(&MemStore::default(), &id, 0));
    assert_eq!(invalid(r), StateInvalidReason::NotFound);
}

#[test]
fn audb28_store_errors_fail_closed_without_retry() {
    let (id, _) = id_for(9);
    for e in [
        StoreError::Unknown,
        StoreError::Retryable,
        StoreError::Rejected(Rejection::AlreadyRegistered),
        StoreError::Rejected(Rejection::Reused),
    ] {
        let store = FixedStore::new(Err(e));
        let r = block_on(consume_state(&store, &id, 0));
        assert_eq!(r.unwrap_err(), ConsumeStateError::Store(e));
        assert_eq!(store.calls(), 1);
    }
}

#[test]
fn consume_rejects_mismatched_id_and_broken_payload() {
    let (id, _) = id_for(10);
    let (_, other) = id_for(11);
    let p = payload_for(&StateBinding::Login, &random_text("body"));
    let store = FixedStore::new(Ok(Some(WebauthnState::new(other, i64::MAX, p))));
    assert_eq!(
        block_on(consume_state(&store, &id, 0)).unwrap_err(),
        ConsumeStateError::Internal
    );
    let (id, sid) = id_for(12);
    let broken = WebauthnStatePayload::new(vec![0xFF, 0xFF, 0xFF]).unwrap();
    let store = FixedStore::new(Ok(Some(WebauthnState::new(sid, i64::MAX, broken))));
    assert_eq!(
        block_on(consume_state(&store, &id, 0)).unwrap_err(),
        ConsumeStateError::Internal
    );
}

#[test]
fn consume_text_rejects_malformed_without_store_call() {
    let (id, _) = id_for(13);
    let good = id.expose().to_owned();
    let bad = [
        String::new(),
        good.to_uppercase(),
        good[..35].to_owned(),
        format!("{good}0"),
        format!("{}3{}", &good[..14], &good[15..]),
    ];
    for t in bad {
        let store = FixedStore::new(Ok(None));
        let r = block_on(consume_state_text(&store, &t, 0));
        assert_eq!(invalid(r), StateInvalidReason::NotFound);
        assert_eq!(store.calls(), 0);
    }
    let store = FixedStore::new(Ok(None));
    assert_eq!(
        invalid(block_on(consume_state_text(&store, &good, 0))),
        StateInvalidReason::NotFound
    );
    assert_eq!(store.calls(), 1);
}

#[test]
fn secr23_error_debug_has_no_values() {
    let (id, _) = id_for(14);
    let id_text = id.expose().to_owned();
    let text = random_text("body");
    let mem = MemStore::default();
    let issued_id = issued(&mem, 15, &StateBinding::Reauth(pid()), &text, 10);
    let issued_text = issued_id.expose().to_owned();
    let mut errors = vec![ConsumeStateError::Internal];
    errors.push(block_on(consume_state(&mem, &issued_id, 5_000)).unwrap_err());
    errors.push(block_on(consume_state(&MemStore::default(), &id, 0)).unwrap_err());
    errors.push(
        block_on(consume_state(
            &FixedStore::new(Err(StoreError::Unknown)),
            &id,
            0,
        ))
        .unwrap_err(),
    );
    for e in errors {
        let dbg = format!("{e:?}");
        for v in [&id_text, &issued_text, &text] {
            assert!(!dbg.contains(v.as_str()), "{dbg}");
        }
        assert!(!dbg.to_lowercase().contains("0x09"), "{dbg}");
    }
}

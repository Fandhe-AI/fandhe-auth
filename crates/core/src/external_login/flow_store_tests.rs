//! 進行中の状態の保存と一度だけの消費の試験（TASK-729 5/10）。
//! 根拠: PLG-3・PLG-4・PLG-32・AUDB-2・AUDB-16・AUDB-28・SECR-11・SECR-13。
//! 代替の口は試験ファイルの中だけに置く（DPOL-28〜32）。暗号に似た計算は書かず、値ごとに不透明な番号を割り当てる。

use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Barrier, Mutex};
use std::task::{Context, Waker};

use fandhe_auth_secret::SecretString;

use super::binding_tests::MapPort;
use super::complete_error::CompleteRejectReason;
use super::connection_registry::ConnectionRegistry;
use super::connection_secrets::require_secrets_for_begin;
use super::flow_seal::{StoredFlow, seal_flow_state};
use super::flow_store::{
    ConsumeOutcome, FlowStateStore, FlowStoreError, PutOutcome, StateKey, StateKeyPort,
    StateKeyPortFailed, consume_flow_state, store_flow_state,
};
use super::memory_flow_store::MemoryFlowStateStore;
use super::state_tests::Seq;
use super::{
    BeginError, BeginOutcome, BeginPorts, BeginRejectReason, BrowserBinding, ConnectionId,
    FlowPurpose, FlowState, pin_begin_flow,
};
use crate::external_login::BeginRequest;
use crate::secret_provider::fake::FakeSecretProvider;

pub(super) fn run<T>(f: impl Future<Output = T>) -> T {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let std::task::Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

fn assert_send<T: Send>(_: &T) {}

/// 値ごとに番号を割り当てる代替の口。
#[derive(Default)]
pub(super) struct KeyMap {
    seen: Mutex<Vec<SecretString>>,
    fail: AtomicBool,
    calls: AtomicUsize,
}

impl StateKeyPort for KeyMap {
    fn derive(&self, state: &SecretString) -> Result<StateKey, StateKeyPortFailed> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        if self.fail.load(Ordering::Relaxed) {
            return Err(StateKeyPortFailed);
        }
        let mut seen = self.seen.lock().unwrap();
        let idx = seen
            .iter()
            .position(|v| v.expose() == state.expose())
            .unwrap_or_else(|| {
                seen.push(SecretString::new(state.expose().to_string()));
                seen.len() - 1
            });
        StateKey::new(SecretString::new(format!("key{idx}"))).ok_or(StateKeyPortFailed)
    }
}

/// 鍵を作れない代替の口。
pub(super) struct FailingKeys;

impl StateKeyPort for FailingKeys {
    fn derive(&self, _: &SecretString) -> Result<StateKey, StateKeyPortFailed> {
        Err(StateKeyPortFailed)
    }
}

/// `corp-idp` だけを `plugin-a` の接続として載せた登録簿。
pub(super) fn one() -> ConnectionRegistry {
    super::plugin_check_tests::connections_of(&[("corp-idp", "plugin-a")])
}

pub(super) const EXP: i64 = 10_000;

pub(super) fn begin(seq: &Seq, binding: &str) -> BeginOutcome {
    let req = BeginRequest::new(
        ConnectionId::new("corp-idp").unwrap(),
        FlowPurpose::Login,
        BrowserBinding::new(SecretString::new(binding.to_string())),
    );
    pin_begin_flow(
        &req,
        &one(),
        &super::plugin_check_tests::registry_of(&["plugin-a"]),
        super::flow_ttl_tests::expiry_at(EXP),
        BeginPorts {
            rng: seq,

            binding: &MapPort::new(),

            digest: &super::pkce_tests::NullDigest,
            cipher: &super::pkce_tests::MapCipher::new(),
            nonce: &super::nonce_tests::MapNoncePort::new(),
        },
    )
    .unwrap()
}

/// `out` の接続の秘密を持つ代替の口。秘密値は実行時に作る。
fn provider_for(out: &BeginOutcome) -> FakeSecretProvider {
    let conn = out.pinned().connection_id().clone();
    FakeSecretProvider::new([(conn, SecretString::new(format!("val-{}", 6 * 7)))])
}

/// 保存先へ直接渡す暗号文を作る（本番の順序は `store_flow_state`）。
fn sealed(key: &StateKey, state: &FlowState) -> StoredFlow {
    seal_flow_state(key, state, &super::pkce_tests::MapCipher::new()).unwrap()
}

/// 本物の秘密の確かめを通してから、暗号化して保存する（印を偽造する道は作らない）。
pub(super) async fn store_checked(
    out: &BeginOutcome,
    keys: &dyn StateKeyPort,
    store: &impl FlowStateStore,
) -> Result<(), BeginError> {
    let provider = provider_for(out);
    let verified = require_secrets_for_begin(out, &provider).await.unwrap();
    store_flow_state(&verified, keys, &super::pkce_tests::MapCipher::new(), store).await
}

fn stored(store: &MemoryFlowStateStore, keys: &KeyMap) -> BeginOutcome {
    let out = begin(&Seq::new(), "b-1");
    run(store_checked(&out, keys, store)).unwrap();
    out
}

pub(super) fn presented(out: &BeginOutcome) -> SecretString {
    SecretString::new(out.state().expose().to_string())
}

#[test]
fn plg3_stored_state_is_consumed_once_with_the_same_content() {
    let (store, keys) = (MemoryFlowStateStore::default(), KeyMap::default());
    let out = stored(&store, &keys);
    let got = run(consume_flow_state(
        &presented(&out),
        EXP - 1,
        &keys,
        &super::pkce_tests::MapCipher::new(),
        &store,
    ))
    .unwrap();
    let sent = out.flow_state();
    assert_eq!(got.flow_id(), sent.flow_id());
    assert_eq!(got.binding_digest().expose(), sent.binding.expose());
    assert_eq!(
        got.sealed_code_verifier().as_secret().expose(),
        sent.sealed_code_verifier().as_secret().expose()
    );
    assert_eq!(
        got.nonce_digest().map(|d| d.expose()),
        sent.nonce_digest().map(|d| d.expose())
    );
    assert!(got.nonce_digest().is_some());
    assert_eq!(got.connection_id().as_str(), "corp-idp");
    assert_eq!(got.plugin_id().as_str(), "plugin-a");
    assert_eq!(got.purpose(), FlowPurpose::Login);
    assert_eq!(got.expires_at_ms(), EXP);
}

#[test]
fn plg3_second_consume_is_rejected_by_contract_and_by_function() {
    let (store, keys) = (MemoryFlowStateStore::default(), KeyMap::default());
    let out = stored(&store, &keys);
    let key = keys.derive(&presented(&out)).unwrap();
    assert!(matches!(
        run(store.consume_once(&key, 1)),
        Ok(ConsumeOutcome::Consumed(_))
    ));
    assert!(matches!(
        run(store.consume_once(&key, 1)),
        Ok(ConsumeOutcome::AlreadyConsumed)
    ));
    let store2 = MemoryFlowStateStore::default();
    let out2 = stored(&store2, &keys);
    run(consume_flow_state(
        &presented(&out2),
        1,
        &keys,
        &super::pkce_tests::MapCipher::new(),
        &store2,
    ))
    .unwrap();
    let err = run(consume_flow_state(
        &presented(&out2),
        1,
        &keys,
        &super::pkce_tests::MapCipher::new(),
        &store2,
    ))
    .unwrap_err();
    assert_eq!(err.reason(), CompleteRejectReason::StateConsumed);
}

#[test]
fn plg3_consumed_state_stays_consumed_after_a_later_step_fails() {
    use super::binding::verify_browser_binding;
    let (store, keys, port) = (
        MemoryFlowStateStore::default(),
        KeyMap::default(),
        MapPort::new(),
    );
    let out = begin_with_port(&port);
    run(store_checked(&out, &keys, &store)).unwrap();
    let got = run(consume_flow_state(
        &presented(&out),
        1,
        &keys,
        &super::pkce_tests::MapCipher::new(),
        &store,
    ))
    .unwrap();
    let wrong = BrowserBinding::new(SecretString::new("other".to_string()));
    assert!(verify_browser_binding(&got, Some(&wrong), &port).is_err());
    let retry = run(consume_flow_state(
        &presented(&out),
        1,
        &keys,
        &super::pkce_tests::MapCipher::new(),
        &store,
    ))
    .unwrap_err();
    assert_eq!(retry.reason(), CompleteRejectReason::StateConsumed);
}

fn begin_with_port(port: &MapPort) -> BeginOutcome {
    let req = BeginRequest::new(
        ConnectionId::new("corp-idp").unwrap(),
        FlowPurpose::Login,
        BrowserBinding::new(SecretString::new("b-1".to_string())),
    );
    pin_begin_flow(
        &req,
        &one(),
        &super::plugin_check_tests::registry_of(&["plugin-a"]),
        super::flow_ttl_tests::expiry_at(EXP),
        BeginPorts {
            rng: &Seq::new(),

            binding: port,

            digest: &super::pkce_tests::NullDigest,
            cipher: &super::pkce_tests::MapCipher::new(),
            nonce: &super::nonce_tests::MapNoncePort::new(),
        },
    )
    .unwrap()
}

#[test]
fn aud2_concurrent_consumes_have_exactly_one_winner() {
    const N: usize = 100;
    let keys = KeyMap::default();
    for round in 0..30 {
        let store = MemoryFlowStateStore::default();
        let out = begin(&Seq::new(), "b-1");
        let key = keys
            .derive(&SecretString::new(format!("state-{round}")))
            .unwrap();
        run(store.put(&key, sealed(&key, out.flow_state()))).unwrap();
        let barrier = Barrier::new(N);
        let results: Vec<_> = std::thread::scope(|s| {
            let hs: Vec<_> = (0..N)
                .map(|_| {
                    s.spawn(|| {
                        barrier.wait();
                        run(store.consume_once(&key, 1))
                    })
                })
                .collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let won = results
            .iter()
            .filter(|r| matches!(r, Ok(ConsumeOutcome::Consumed(_))))
            .count();
        let lost = results
            .iter()
            .filter(|r| matches!(r, Ok(ConsumeOutcome::AlreadyConsumed)))
            .count();
        assert_eq!((won, lost), (1, N - 1));
    }
}

#[test]
fn plg4_expiry_boundary_uses_the_given_time_only() {
    let keys = KeyMap::default();
    let cases = [(EXP - 1, true), (EXP, false), (EXP + 1, false)];
    for (now, ok) in cases {
        let store = MemoryFlowStateStore::default();
        let out = stored(&store, &keys);
        let r = run(consume_flow_state(
            &presented(&out),
            now,
            &keys,
            &super::pkce_tests::MapCipher::new(),
            &store,
        ));
        match (ok, r) {
            (true, Ok(_)) => {}
            (false, Err(e)) => assert_eq!(e.reason(), CompleteRejectReason::StateExpired),
            _ => panic!("boundary wrong at {now}"),
        }
    }
}

#[test]
fn plg4_expired_attempt_erases_the_row_and_consumed_wins_over_expired() {
    let (store, keys) = (MemoryFlowStateStore::default(), KeyMap::default());
    let out = stored(&store, &keys);
    let p = presented(&out);
    let e = run(consume_flow_state(
        &p,
        EXP + 5,
        &keys,
        &super::pkce_tests::MapCipher::new(),
        &store,
    ))
    .unwrap_err();
    assert_eq!(e.reason(), CompleteRejectReason::StateExpired);
    // 期限切れの試みで中身が消え、時刻を戻しても取り出せない。以後は時刻によらず「消費済み」。
    for now in [EXP - 1, EXP + 5, 0] {
        let e = run(consume_flow_state(
            &p,
            now,
            &keys,
            &super::pkce_tests::MapCipher::new(),
            &store,
        ))
        .unwrap_err();
        assert_eq!(e.reason(), CompleteRejectReason::StateConsumed);
    }
}

#[test]
fn put_never_overwrites_pending_or_consumed() {
    let (store, keys) = (MemoryFlowStateStore::default(), KeyMap::default());
    let out = stored(&store, &keys);
    let p = presented(&out);
    let key = keys.derive(&p).unwrap();
    let again = run(store.put(&key, sealed(&key, out.flow_state()))).unwrap();
    assert_eq!(again, PutOutcome::AlreadyExists);
    run(consume_flow_state(
        &p,
        1,
        &keys,
        &super::pkce_tests::MapCipher::new(),
        &store,
    ))
    .unwrap();
    let after = run(store.put(&key, sealed(&key, out.flow_state()))).unwrap();
    assert_eq!(after, PutOutcome::AlreadyExists);
    let e = run(consume_flow_state(
        &p,
        1,
        &keys,
        &super::pkce_tests::MapCipher::new(),
        &store,
    ))
    .unwrap_err();
    assert_eq!(e.reason(), CompleteRejectReason::StateConsumed);
    let dup = run(store_checked(&out, &keys, &store)).unwrap_err();
    assert_eq!(dup.reason(), BeginRejectReason::StateStoreUnavailable);
}

#[test]
fn missing_and_empty_values_are_rejected_without_the_port_for_empty() {
    let (store, keys) = (MemoryFlowStateStore::default(), KeyMap::default());
    let e = run(consume_flow_state(
        &SecretString::new("nope"),
        1,
        &keys,
        &super::pkce_tests::MapCipher::new(),
        &store,
    ))
    .unwrap_err();
    assert_eq!(e.reason(), CompleteRejectReason::StateMissing);
    let before = keys.calls.load(Ordering::Relaxed);
    let e = run(consume_flow_state(
        &SecretString::new(String::new()),
        1,
        &keys,
        &super::pkce_tests::MapCipher::new(),
        &store,
    ))
    .unwrap_err();
    assert_eq!(e.reason(), CompleteRejectReason::StateMissing);
    assert_eq!(keys.calls.load(Ordering::Relaxed), before);
}

/// 保存が失敗する代替。
pub(super) struct Broken(pub(super) FlowStoreError);

impl FlowStateStore for Broken {
    async fn put(&self, _: &StateKey, _: StoredFlow) -> Result<PutOutcome, FlowStoreError> {
        Err(self.0)
    }
    async fn consume_once(&self, _: &StateKey, _: i64) -> Result<ConsumeOutcome, FlowStoreError> {
        Err(self.0)
    }
}

#[test]
fn port_and_store_failures_are_rejected_fail_closed() {
    let keys = KeyMap::default();
    let out = begin(&Seq::new(), "b-1");
    let p = presented(&out);
    let v = out.state().expose().to_string();
    for err in [FlowStoreError::Retryable, FlowStoreError::Unknown] {
        let b = run(store_checked(&out, &keys, &Broken(err))).unwrap_err();
        assert_eq!(b.reason(), BeginRejectReason::StateStoreUnavailable);
        // PLG-32・SECR-11: 保存の失敗の表示は他の理由と同じ形で、秘密値を含まない。
        for s in [b.to_string(), format!("{b:?}"), format!("{b:#?}")] {
            assert!(!s.contains(&v), "state leaked");
            assert!(!s.contains("b-1"), "binding leaked");
        }
        let c = run(consume_flow_state(
            &p,
            1,
            &keys,
            &super::pkce_tests::MapCipher::new(),
            &Broken(err),
        ))
        .unwrap_err();
        assert_eq!(c.reason(), CompleteRejectReason::DependencyUnavailable);
    }
    keys.fail.store(true, Ordering::Relaxed);
    let store = MemoryFlowStateStore::default();
    let b = run(store_checked(&out, &keys, &store)).unwrap_err();
    assert_eq!(b.reason(), BeginRejectReason::StateStoreUnavailable);
    let c = run(consume_flow_state(
        &p,
        1,
        &keys,
        &super::pkce_tests::MapCipher::new(),
        &store,
    ))
    .unwrap_err();
    assert_eq!(c.reason(), CompleteRejectReason::DependencyUnavailable);
}

/// 期限を見ずに返す代替。
pub(super) struct IgnoresExpiry(pub(super) Mutex<Option<StoredFlow>>);

impl FlowStateStore for IgnoresExpiry {
    async fn put(&self, _: &StateKey, s: StoredFlow) -> Result<PutOutcome, FlowStoreError> {
        *self.0.lock().unwrap() = Some(s);
        Ok(PutOutcome::Stored)
    }
    async fn consume_once(&self, _: &StateKey, _: i64) -> Result<ConsumeOutcome, FlowStoreError> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .take()
            .map_or(ConsumeOutcome::NotFound, ConsumeOutcome::Consumed))
    }
}

#[test]
fn plg4_core_rechecks_expiry_even_if_the_store_does_not() {
    let keys = KeyMap::default();
    let store = IgnoresExpiry(Mutex::new(None));
    let out = begin(&Seq::new(), "b-1");
    run(store_checked(&out, &keys, &store)).unwrap();
    let e = run(consume_flow_state(
        &presented(&out),
        EXP,
        &keys,
        &super::pkce_tests::MapCipher::new(),
        &store,
    ))
    .unwrap_err();
    assert_eq!(e.reason(), CompleteRejectReason::StateExpired);
}

#[test]
fn plg32_rejections_look_the_same_outside() {
    let (store, keys) = (MemoryFlowStateStore::default(), KeyMap::default());
    let out = stored(&store, &keys);
    let p = presented(&out);
    let expired = run(consume_flow_state(
        &p,
        EXP,
        &keys,
        &super::pkce_tests::MapCipher::new(),
        &store,
    ))
    .unwrap_err();
    // 期限切れの消費は中身を消すので、消費済みの分は別の行で作る。
    let store = MemoryFlowStateStore::default();
    run(store_checked(&out, &keys, &store)).unwrap();
    run(consume_flow_state(
        &p,
        1,
        &keys,
        &super::pkce_tests::MapCipher::new(),
        &store,
    ))
    .unwrap();
    let consumed = run(consume_flow_state(
        &p,
        1,
        &keys,
        &super::pkce_tests::MapCipher::new(),
        &store,
    ))
    .unwrap_err();
    let missing = run(consume_flow_state(
        &SecretString::new("x"),
        1,
        &keys,
        &super::pkce_tests::MapCipher::new(),
        &store,
    ))
    .unwrap_err();
    let down = run(consume_flow_state(
        &p,
        1,
        &keys,
        &super::pkce_tests::MapCipher::new(),
        &Broken(FlowStoreError::Unknown),
    ))
    .unwrap_err();
    for e in [&consumed, &missing, &down] {
        assert_eq!(e.to_string(), expired.to_string());
        assert_eq!(format!("{e:?}"), format!("{expired:?}"));
    }
}

#[test]
fn secr11_nothing_prints_the_state_key_or_binding() {
    let (store, keys) = (MemoryFlowStateStore::default(), KeyMap::default());
    let out = stored(&store, &keys);
    let v = out.state().expose().to_string();
    let key = keys.derive(&presented(&out)).unwrap();
    let got = run(store.consume_once(&key, 1)).unwrap();
    let err = run(consume_flow_state(
        &presented(&out),
        1,
        &keys,
        &super::pkce_tests::MapCipher::new(),
        &store,
    ))
    .unwrap_err();
    let shown = [
        format!("{key:?}"),
        format!("{key:#?}"),
        format!("{got:?}"),
        format!("{got:#?}"),
        format!("{err:?}"),
        format!("{err:#?}"),
        err.to_string(),
    ];
    for s in shown {
        assert!(!s.contains(&v), "state leaked");
        assert!(!s.contains("key0"), "key leaked");
        assert!(!s.contains("b-1"), "binding leaked");
        assert!(!s.contains("slot"), "stored form leaked");
    }
}

#[test]
fn futures_are_send() {
    let (store, keys) = (MemoryFlowStateStore::default(), KeyMap::default());
    let out = begin(&Seq::new(), "b-1");
    let p = presented(&out);
    let provider = provider_for(&out);
    let verified = run(require_secrets_for_begin(&out, &provider)).unwrap();
    assert_send(&store_flow_state(
        &verified,
        &keys,
        &super::pkce_tests::MapCipher::new(),
        &store,
    ));
    assert_send(&consume_flow_state(
        &p,
        1,
        &keys,
        &super::pkce_tests::MapCipher::new(),
        &store,
    ));
}

/// AUDB-73: 結果の区分が増減したらここが壊れる（ワイルドカードを使わない）。
#[test]
fn audb73_outcome_kinds_are_fixed() {
    fn consume(o: &ConsumeOutcome) -> u8 {
        match o {
            ConsumeOutcome::Consumed(_) => 0,
            ConsumeOutcome::AlreadyConsumed => 1,
            ConsumeOutcome::Expired => 2,
            ConsumeOutcome::NotFound => 3,
        }
    }
    fn put(o: PutOutcome) -> u8 {
        match o {
            PutOutcome::Stored => 0,
            PutOutcome::AlreadyExists => 1,
        }
    }
    fn err(e: FlowStoreError) -> u8 {
        match e {
            FlowStoreError::Retryable => 0,
            FlowStoreError::Unknown => 1,
        }
    }
    assert_eq!(consume(&ConsumeOutcome::AlreadyConsumed), 1);
    assert_eq!(consume(&ConsumeOutcome::Expired), 2);
    assert_eq!(consume(&ConsumeOutcome::NotFound), 3);
    assert_eq!(put(PutOutcome::AlreadyExists), 1);
    assert_eq!(err(FlowStoreError::Unknown), 1);
}

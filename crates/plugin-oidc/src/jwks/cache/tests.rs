//! JWKS の保持・期限・取り直し・束ねの試験。時刻と外向き通信は模擬で、実際には眠らない。
//! 模擬の合格は実物の通信の証拠ではない（`ACPT-7`）。

use core::future::{Future, poll_fn};
use core::pin::{Pin, pin};
use core::sync::atomic::{AtomicU64, Ordering};
use core::task::{Context, Poll, Waker};
use std::sync::{Arc, Mutex};
use std::task::Wake;

use fandhe_auth_core::external_login::{ConnectionId, PluginError};
use fandhe_auth_core::outbound_http::{
    ConnectionOutbound, OutboundAllowlist, OutboundError, OutboundHttp, OutboundRequest,
    OutboundResponse,
};
use fandhe_auth_secret::SecretString;

use super::{ConnectionJwksCache, FlightState};
use crate::id_token::{ConnectionAlg, IdToken, SignatureInput};
use crate::jwks::{
    ConnectionJwks, ConnectionKeySource, JwksDocument, JwksFetch, JwksFetchLimits, JwksUri,
    JwksUriLimits, OutboundJwksFetch,
};
use crate::signature::{Pair, RingEs256, jwks_of, requested_kid, verify_id_token_signature};

const URI: &str = "https://idp.example/jwks";
const PAYLOAD: &str = r#"{"sub":"u1"}"#;

#[derive(Clone)]
enum Reply {
    Body(String),
    Status(u16),
    Transport,
}

/// 送信の回数と宛先を記録し、応答を差し替えられる模擬の口。`closed` が真の間は応答を返さない。
struct Idp {
    reply: Mutex<Reply>,
    urls: Mutex<Vec<String>>,
    closed: Mutex<bool>,
    gate: Mutex<Vec<Waker>>,
}

impl Idp {
    fn new(reply: Reply) -> Self {
        Self {
            reply: Mutex::new(reply),
            urls: Mutex::new(Vec::new()),
            closed: Mutex::new(false),
            gate: Mutex::new(Vec::new()),
        }
    }

    fn set(&self, reply: Reply) {
        *self.reply.lock().unwrap() = reply;
    }

    fn sends(&self) -> usize {
        self.urls.lock().unwrap().len()
    }

    fn close(&self) {
        *self.closed.lock().unwrap() = true;
    }

    fn open(&self) {
        *self.closed.lock().unwrap() = false;
        let wakers: Vec<Waker> = self.gate.lock().unwrap().drain(..).collect();
        wakers.into_iter().for_each(Waker::wake);
    }
}

impl OutboundHttp for Idp {
    async fn send(&self, req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        self.urls.lock().unwrap().push(req.url().to_owned());
        poll_fn(|cx| {
            if !*self.closed.lock().unwrap() {
                Poll::Ready(())
            } else {
                self.gate.lock().unwrap().push(cx.waker().clone());
                Poll::Pending
            }
        })
        .await;
        let (status, body) = match self.reply.lock().unwrap().clone() {
            Reply::Body(body) => (200, body),
            Reply::Status(status) => (status, String::new()),
            Reply::Transport => return Err(OutboundError::Timeout),
        };
        Ok(OutboundResponse::new(
            status,
            Vec::new(),
            SecretString::new(body),
        ))
    }
}

#[derive(Default)]
struct Woken(AtomicU64);

impl Wake for Woken {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

fn poll<F: Future>(f: Pin<&mut F>, woken: &Arc<Woken>) -> Poll<F::Output> {
    let waker = Waker::from(Arc::clone(woken));
    f.poll(&mut Context::from_waker(&waker))
}

/// 門が開いている前提で、1 回の poll で終わることも確かめる。
fn run<F: Future>(f: F) -> F::Output {
    let f = pin!(f);
    match poll(f, &Arc::default()) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("the future must not be pending"),
    }
}

fn source(connection_id: &str, uri: &str) -> ConnectionKeySource {
    ConnectionKeySource::new(
        ConnectionId::new(connection_id).unwrap(),
        JwksUri::new(uri, &JwksUriLimits::new(2048)).unwrap(),
    )
}

fn cache() -> ConnectionJwksCache {
    ConnectionJwksCache::new(source("a", URI))
}

/// 取得元の接続と `jwks_uri` だけを許す口を通して、本物の取得の実装で送る。
struct Via<'a>(&'a Idp);

impl JwksFetch for Via<'_> {
    async fn fetch(&self, source: &ConnectionKeySource) -> Result<JwksDocument, PluginError> {
        let id = source.connection_id().clone();
        let allowlist = OutboundAllowlist::new(id, [source.jwks_uri().as_str()]).unwrap();
        let scoped = ConnectionOutbound::new(&allowlist, self.0);
        let limits = JwksFetchLimits::new(8192);
        OutboundJwksFetch::new(&scoped, limits).fetch(source).await
    }
}

fn fetcher(idp: &Idp) -> Via<'_> {
    Via(idp)
}

fn duplicated(pair: &Pair) -> Reply {
    keys(pair, &["k1", "k1"])
}

fn keys(pair: &Pair, kids: &[&str]) -> Reply {
    let keys: Vec<String> = kids.iter().map(|k| pair.jwk(k, "")).collect();
    Reply::Body(jwks_of(&keys))
}

/// 時刻 `at` で 1 回呼ぶ。
fn get(
    cache: &ConnectionJwksCache,
    idp: &Idp,
    kid: &str,
    at: i64,
) -> Result<Arc<ConnectionJwks>, PluginError> {
    run(cache.keys_for(kid, &fetcher(idp), &move || at))
}

fn err(r: Result<Arc<ConnectionJwks>, PluginError>) -> PluginError {
    r.map(drop).unwrap_err()
}

#[test]
fn plg_21_fresh_keys_are_reused_until_ten_minutes() {
    let pair = Pair::new();
    let idp = Idp::new(keys(&pair, &["k1"]));
    let cache = cache();
    get(&cache, &idp, "k1", 0).unwrap();
    assert_eq!(idp.sends(), 1);
    get(&cache, &idp, "k1", 1).unwrap();
    get(&cache, &idp, "k1", 599_999).unwrap();
    assert_eq!(idp.sends(), 1);
    get(&cache, &idp, "k1", 600_000).unwrap();
    assert_eq!(idp.sends(), 2);
    get(&cache, &idp, "k1", 1_200_001).unwrap();
    assert_eq!(idp.sends(), 3);
}

#[test]
fn plg_31_expired_keys_are_never_used_after_a_failed_fetch() {
    let pair = Pair::new();
    let failures = [
        (Reply::Transport, PluginError::IdpUnavailable),
        (Reply::Status(503), PluginError::IdpUnavailable),
        (Reply::Body("not json".into()), PluginError::InvalidResponse),
        (
            Reply::Body(r#"{"keys":[]}"#.into()),
            PluginError::InvalidResponse,
        ),
        (duplicated(&pair), PluginError::InvalidResponse),
    ];
    for (i, (reply, expected)) in failures.into_iter().enumerate() {
        let idp = Idp::new(keys(&pair, &["k1"]));
        let cache = cache();
        get(&cache, &idp, "k1", 0).unwrap();
        idp.set(reply);
        assert_eq!(err(get(&cache, &idp, "k1", 600_000)), expected, "case {i}");
        assert_eq!(idp.sends(), 2, "case {i}");
        assert_eq!(
            err(get(&cache, &idp, "k1", 600_001)),
            PluginError::IdpUnavailable,
            "case {i}"
        );
        assert_eq!(idp.sends(), 2, "case {i}");
    }
}

#[test]
fn plg_8_unknown_kid_refetches_once_only_after_thirty_seconds() {
    let pair = Pair::new();
    let idp = Idp::new(keys(&pair, &["k1"]));
    let cache = cache();
    get(&cache, &idp, "k1", 0).unwrap();
    idp.set(keys(&pair, &["k2"]));
    assert_eq!(err(get(&cache, &idp, "k2", 29_999)), PluginError::Signature);
    assert_eq!(idp.sends(), 1);
    get(&cache, &idp, "k2", 30_000).unwrap();
    assert_eq!(idp.sends(), 2);
    // 置き換えで消えた鍵は使えない。
    assert_eq!(err(get(&cache, &idp, "k1", 30_001)), PluginError::Signature);
    assert_eq!(idp.sends(), 2);
    // 取り直しても無ければ拒否し、取得は 1 回だけ。
    assert_eq!(err(get(&cache, &idp, "zz", 60_000)), PluginError::Signature);
    assert_eq!(idp.sends(), 3);
}

#[test]
fn plg_31_failed_fetch_counts_as_the_previous_fetch() {
    let pair = Pair::new();
    let idp = Idp::new(Reply::Status(500));
    let cache = cache();
    assert_eq!(err(get(&cache, &idp, "k1", 0)), PluginError::IdpUnavailable);
    idp.set(keys(&pair, &["k1"]));
    assert_eq!(
        err(get(&cache, &idp, "k1", 29_999)),
        PluginError::IdpUnavailable
    );
    assert_eq!(idp.sends(), 1);
    get(&cache, &idp, "k1", 30_000).unwrap();
    assert_eq!(idp.sends(), 2);
}

#[test]
fn plg_31_failed_refetch_keeps_keys_without_extending_them() {
    let pair = Pair::new();
    let failures = [
        (Reply::Transport, PluginError::IdpUnavailable),
        (Reply::Status(503), PluginError::IdpUnavailable),
        (Reply::Body("not json".into()), PluginError::InvalidResponse),
        (duplicated(&pair), PluginError::InvalidResponse),
    ];
    for (i, (reply, expected)) in failures.into_iter().enumerate() {
        let idp = Idp::new(keys(&pair, &["k1"]));
        let cache = cache();
        get(&cache, &idp, "k1", 0).unwrap();
        idp.set(reply);
        assert_eq!(err(get(&cache, &idp, "k2", 30_000)), expected, "case {i}");
        get(&cache, &idp, "k1", 599_999).unwrap();
        assert_eq!(idp.sends(), 2, "case {i}");
        assert_eq!(err(get(&cache, &idp, "k1", 600_000)), expected, "case {i}");
        assert_eq!(idp.sends(), 3, "case {i}");
    }
}

#[test]
fn plg_31_expired_keys_are_rejected_inside_the_fetch_interval() {
    let pair = Pair::new();
    let idp = Idp::new(keys(&pair, &["k1"]));
    let cache = cache();
    get(&cache, &idp, "k1", 0).unwrap();
    idp.set(Reply::Transport);
    assert_eq!(
        err(get(&cache, &idp, "k2", 590_000)),
        PluginError::IdpUnavailable
    );
    // 期限は切れたが間隔の内なので、取得せずに拒否する。
    idp.set(keys(&pair, &["k1"]));
    for at in [600_000, 619_999] {
        assert_eq!(
            err(get(&cache, &idp, "k1", at)),
            PluginError::IdpUnavailable
        );
    }
    assert_eq!(idp.sends(), 2);
    get(&cache, &idp, "k1", 620_000).unwrap();
    assert_eq!(idp.sends(), 3);
}

#[test]
fn plg_8_many_unknown_kids_inside_the_interval_do_not_fetch() {
    let pair = Pair::new();
    let idp = Idp::new(keys(&pair, &["k1"]));
    let cache = cache();
    get(&cache, &idp, "k1", 0).unwrap();
    for at in (0..30_000).step_by(1_000) {
        let kid = format!("unknown-{at}");
        assert_eq!(err(get(&cache, &idp, &kid, at)), PluginError::Signature);
    }
    assert_eq!(idp.sends(), 1);
}

/// 口の実装が形を確かめずに返しても、一覧を置き換えない。
struct Raw(&'static str);

impl JwksFetch for Raw {
    async fn fetch(&self, _: &ConnectionKeySource) -> Result<JwksDocument, PluginError> {
        Ok(JwksDocument::new(self.0.to_owned()))
    }
}

#[test]
fn plg_8_unreadable_document_from_any_fetcher_is_rejected() {
    let pair = Pair::new();
    let duplicated = r#"{"keys":[{"kid":"k2"},{"kid":"k2"}]}"#;
    let bodies = ["", "{}", r#"{"keys":[]}"#, duplicated];
    for (i, body) in bodies.into_iter().enumerate() {
        let idp = Idp::new(keys(&pair, &["k1"]));
        let cache = cache();
        get(&cache, &idp, "k1", 0).unwrap();
        let r = run(cache.keys_for("k2", &Raw(body), &|| 30_000));
        assert_eq!(err(r), PluginError::InvalidResponse, "case {i}");
        get(&cache, &idp, "k1", 30_001).unwrap();
        assert_eq!(idp.sends(), 1, "case {i}");
    }
}

#[test]
fn plg_21_concurrent_requests_share_one_fetch() {
    let pair = Pair::new();
    let cases = [
        (keys(&pair, &["k1"]), None),
        (Reply::Status(500), Some(PluginError::IdpUnavailable)),
    ];
    for n in [2, 8] {
        for (reply, expected) in &cases {
            let idp = Idp::new(reply.clone());
            idp.close();
            let cache = cache();
            let fetcher = fetcher(&idp);
            let clock = || 0;
            let mut tasks: Vec<_> = (0..n)
                .map(|_| {
                    (
                        Box::pin(cache.keys_for("k1", &fetcher, &clock)),
                        Arc::<Woken>::default(),
                    )
                })
                .collect();
            for (task, woken) in &mut tasks {
                assert!(poll(task.as_mut(), woken).is_pending());
            }
            assert_eq!(idp.sends(), 1);
            idp.open();
            // 先頭が終わると、待つ側が全て起こされる。
            for (i, (task, woken)) in tasks.iter_mut().enumerate() {
                if i > 0 {
                    assert_eq!(woken.0.load(Ordering::SeqCst), 1, "waiter {i}");
                }
                let Poll::Ready(r) = poll(task.as_mut(), woken) else {
                    panic!("task {i} is still pending");
                };
                assert_eq!(r.map(drop).err(), *expected, "task {i}");
            }
            assert_eq!(idp.sends(), 1);
        }
    }
}

#[test]
fn plg_21_known_kid_does_not_wait_for_a_running_fetch() {
    let pair = Pair::new();
    let idp = Idp::new(keys(&pair, &["k1"]));
    let cache = cache();
    get(&cache, &idp, "k1", 0).unwrap();
    idp.close();
    let fetcher = fetcher(&idp);
    let clock = || 30_000;
    let mut refetch = pin!(cache.keys_for("k2", &fetcher, &clock));
    assert!(poll(refetch.as_mut(), &Arc::default()).is_pending());
    get(&cache, &idp, "k1", 30_000).unwrap();
    assert_eq!(idp.sends(), 2);
}

fn waiter_count(cache: &ConnectionJwksCache) -> usize {
    let state = cache.state.lock().unwrap();
    let flight = state.flight.as_ref().unwrap();
    match &*flight.state.lock().unwrap() {
        FlightState::Running(waiters) => waiters.len(),
        FlightState::Done(_) => panic!("the flight is done"),
    }
}

#[test]
fn plg_31_cancelled_leader_rejects_waiters_and_keeps_the_interval() {
    let pair = Pair::new();
    let idp = Idp::new(keys(&pair, &["k1"]));
    idp.close();
    let cache = cache();
    let fetcher = fetcher(&idp);
    let clock = || 0;
    let mut leader = Box::pin(cache.keys_for("k1", &fetcher, &clock));
    assert!(poll(leader.as_mut(), &Arc::default()).is_pending());
    let woken = Arc::<Woken>::default();
    let mut waiter = pin!(cache.keys_for("k1", &fetcher, &clock));
    assert!(poll(waiter.as_mut(), &woken).is_pending());
    {
        let mut dropped = Box::pin(cache.keys_for("k1", &fetcher, &clock));
        assert!(poll(dropped.as_mut(), &Arc::default()).is_pending());
        assert_eq!(waiter_count(&cache), 2);
    }
    assert_eq!(waiter_count(&cache), 1);
    drop(leader);
    assert_eq!(woken.0.load(Ordering::SeqCst), 1);
    let Poll::Ready(r) = poll(waiter.as_mut(), &woken) else {
        panic!("the waiter is still pending");
    };
    assert_eq!(err(r), PluginError::IdpUnavailable);
    idp.open();
    assert_eq!(
        err(get(&cache, &idp, "k1", 29_999)),
        PluginError::IdpUnavailable
    );
    assert_eq!(idp.sends(), 1);
    get(&cache, &idp, "k1", 30_000).unwrap();
    assert_eq!(idp.sends(), 2);
}

#[test]
fn plg_21_keys_that_expire_during_the_fetch_are_rejected() {
    let pair = Pair::new();
    let idp = Idp::new(keys(&pair, &["k1"]));
    idp.close();
    let cache = cache();
    let fetcher = fetcher(&idp);
    let now = AtomicU64::new(0);
    let clock = || i64::try_from(now.load(Ordering::SeqCst)).unwrap();
    let mut task = pin!(cache.keys_for("k1", &fetcher, &clock));
    assert!(poll(task.as_mut(), &Arc::default()).is_pending());
    now.store(600_000, Ordering::SeqCst);
    idp.open();
    let Poll::Ready(r) = poll(task.as_mut(), &Arc::default()) else {
        panic!("still pending");
    };
    assert_eq!(err(r), PluginError::IdpUnavailable);
    assert_eq!(idp.sends(), 1);
}

#[test]
fn plg_21_connections_do_not_share_keys_or_intervals() {
    let (pa, pb) = (Pair::new(), Pair::new());
    let idp_a = Idp::new(keys(&pa, &["ka"]));
    let idp_b = Idp::new(Reply::Status(500));
    let a = cache();
    let b = ConnectionJwksCache::new(source("b", URI));
    for i in 0..100 {
        let jwks = get(&a, &idp_a, "ka", i).unwrap();
        assert_eq!(jwks.connection_id().as_str(), "a");
        assert_eq!(err(get(&b, &idp_b, "ka", i)), PluginError::IdpUnavailable);
    }
    assert_eq!((idp_a.sends(), idp_b.sends()), (1, 1));
    idp_b.set(keys(&pb, &["kb"]));
    let jwks = get(&b, &idp_b, "kb", 30_000).unwrap();
    assert_eq!(jwks.connection_id().as_str(), "b");
    assert_eq!(err(get(&a, &idp_a, "kb", 1_000)), PluginError::Signature);
    assert_eq!((idp_a.sends(), idp_b.sends()), (1, 2));
}

#[test]
fn plg_8_same_kid_of_another_connection_does_not_verify() {
    let (pa, pb) = (Pair::new(), Pair::new());
    let idp_a = Idp::new(keys(&pa, &["k1"]));
    let idp_b = Idp::new(keys(&pb, &["k1"]));
    let a = cache();
    let b = ConnectionJwksCache::new(source("b", URI));
    let jwks_b = get(&b, &idp_b, "k1", 0).unwrap();
    let jwks_a = get(&a, &idp_a, "k1", 0).unwrap();
    let alg = ConnectionAlg::new("ES256").unwrap();
    let token_b = pb.sign(r#"{"alg":"ES256","kid":"k1"}"#, PAYLOAD);
    let token_b = IdToken::new(SecretString::new(token_b)).unwrap();
    let check = |connection_id: &str, jwks: &ConnectionJwks| {
        let id = ConnectionId::new(connection_id).unwrap();
        let input = SignatureInput::new(&id, &alg, &token_b);
        verify_id_token_signature(&input, jwks, &RingEs256).map(drop)
    };
    check("b", &jwks_b).unwrap();
    assert_eq!(check("a", &jwks_a).unwrap_err(), PluginError::Signature);
    assert_eq!(check("a", &jwks_b).unwrap_err(), PluginError::Signature);
}

#[test]
fn plg_21_outbound_of_another_connection_fetches_nothing() {
    let pair = Pair::new();
    let idp = Idp::new(keys(&pair, &["k1"]));
    let cache = cache();
    let other = ConnectionId::new("b").unwrap();
    let allowlist = OutboundAllowlist::new(other, [URI]).unwrap();
    let scoped = ConnectionOutbound::new(&allowlist, &idp);
    let wrong = OutboundJwksFetch::new(&scoped, JwksFetchLimits::new(8192));
    let r = run(cache.keys_for("k1", &wrong, &|| 0));
    assert_eq!(err(r), PluginError::IdpUnavailable);
    assert_eq!(idp.sends(), 0);
    assert!(cache.state.lock().unwrap().held.is_none());
}

#[test]
fn plg_21_changed_jwks_uri_starts_without_old_keys() {
    let pair = Pair::new();
    let idp = Idp::new(keys(&pair, &["k1"]));
    get(&cache(), &idp, "k1", 0).unwrap();
    let moved = "https://idp.example/new-jwks";
    let cache = ConnectionJwksCache::new(source("a", moved));
    idp.set(keys(&pair, &["k2"]));
    assert_eq!(err(get(&cache, &idp, "k1", 1)), PluginError::Signature);
    assert_eq!(*idp.urls.lock().unwrap(), [URI, moved]);
}

#[test]
fn plg_31_rewound_clock_discards_the_held_keys() {
    let pair = Pair::new();
    let idp = Idp::new(keys(&pair, &["k1"]));
    let cache = cache();
    get(&cache, &idp, "k1", 0).unwrap();
    get(&cache, &idp, "k1", 500_000).unwrap();
    assert_eq!(idp.sends(), 1);
    idp.set(Reply::Transport);
    // 戻った時刻では古い一覧を使わず、取り直す。
    for at in [300_000, 300_001] {
        assert_eq!(
            err(get(&cache, &idp, "k1", at)),
            PluginError::IdpUnavailable
        );
        assert_eq!(idp.sends(), 2);
    }
    idp.set(keys(&pair, &["k1"]));
    get(&cache, &idp, "k1", 330_000).unwrap();
    assert_eq!(idp.sends(), 3);
}

#[test]
fn plg_31_rewind_during_a_fetch_discards_its_result() {
    let pair = Pair::new();
    let idp = Idp::new(keys(&pair, &["k1"]));
    idp.close();
    let cache = cache();
    let fetcher = fetcher(&idp);
    let now = AtomicU64::new(100_000);
    let clock = || i64::try_from(now.load(Ordering::SeqCst)).unwrap();
    let mut leader = pin!(cache.keys_for("k1", &fetcher, &clock));
    assert!(poll(leader.as_mut(), &Arc::default()).is_pending());
    now.store(50_000, Ordering::SeqCst);
    let mut waiter = pin!(cache.keys_for("k1", &fetcher, &clock));
    assert!(poll(waiter.as_mut(), &Arc::default()).is_pending());
    // 完了の前に時刻が進み直しても、戻りをまたいだ結果は使わない。
    now.store(100_001, Ordering::SeqCst);
    idp.open();
    for task in [leader, waiter] {
        let Poll::Ready(r) = poll(task, &Arc::default()) else {
            panic!("still pending");
        };
        assert_eq!(err(r), PluginError::IdpUnavailable);
    }
    assert!(cache.state.lock().unwrap().held.is_none());
    get(&cache, &idp, "k1", 100_002).unwrap();
    assert_eq!(idp.sends(), 2);
}

#[test]
fn plg_31_rewind_waits_thirty_seconds_and_not_the_rewound_width() {
    let pair = Pair::new();
    let idp = Idp::new(keys(&pair, &["k1"]));
    let cache = cache();
    get(&cache, &idp, "k1", 1_000_000).unwrap();
    for at in [500_000, 529_999] {
        assert_eq!(
            err(get(&cache, &idp, "k1", at)),
            PluginError::IdpUnavailable
        );
        assert_eq!(idp.sends(), 1);
    }
    get(&cache, &idp, "k1", 530_000).unwrap();
    assert_eq!(idp.sends(), 2);
}

#[test]
fn plg_31_clock_going_backwards_is_rejected_without_a_fetch() {
    let pair = Pair::new();
    let idp = Idp::new(keys(&pair, &["k1"]));
    let cache = cache();
    get(&cache, &idp, "k1", 1_000_000).unwrap();
    for at in [999_999, 0, i64::MIN] {
        assert_eq!(
            err(get(&cache, &idp, "k1", at)),
            PluginError::IdpUnavailable
        );
    }
    assert_eq!(idp.sends(), 1);
    let low = ConnectionJwksCache::new(source("a", URI));
    get(&low, &idp, "k1", i64::MIN).unwrap();
    assert_eq!(
        err(get(&low, &idp, "k1", i64::MAX)),
        PluginError::IdpUnavailable
    );
    assert_eq!(idp.sends(), 2);
}

#[test]
fn plg_8_requested_kid_cache_and_signature_work_end_to_end() {
    let pair = Pair::new();
    let idp = Idp::new(keys(&pair, &["k1"]));
    let cache = cache();
    let id = ConnectionId::new("a").unwrap();
    let alg = ConnectionAlg::new("ES256").unwrap();
    let header = r#"{"alg":"ES256","kid":"k1"}"#;
    let check = |token: String| {
        let token = IdToken::new(SecretString::new(token)).unwrap();
        let input = SignatureInput::new(&id, &alg, &token);
        let kid = requested_kid(&input, &RingEs256)?;
        let jwks = get(&cache, &idp, &kid, 0)?;
        verify_id_token_signature(&input, &jwks, &RingEs256).map(drop)
    };
    check(pair.sign(header, PAYLOAD)).unwrap();
    assert_eq!(
        check(Pair::new().sign(header, PAYLOAD)).unwrap_err(),
        PluginError::Signature
    );
    assert_eq!(idp.sends(), 1);
}

#[test]
fn plg_38_debug_output_hides_keys_and_uri() {
    let pair = Pair::new();
    let uri = "https://idp.example/marker-uri";
    let cache = ConnectionJwksCache::new(source("a", uri));
    let idp = Idp::new(keys(&pair, &["marker-kid"]));
    get(&cache, &idp, "marker-kid", 0).unwrap();
    let e = err(get(&cache, &idp, "marker-unknown", 1));
    for shown in [format!("{cache:?}"), format!("{e:?} {e}")] {
        assert!(!shown.contains("marker"), "{shown}");
    }
}

#[test]
fn plg_21_cache_and_its_future_cross_threads() {
    fn send<T: Send>(_: &T) {}
    fn send_sync<T: Send + Sync>() {}
    send_sync::<ConnectionJwksCache>();
    let cache = cache();
    let idp = Idp::new(Reply::Transport);
    let fetcher = fetcher(&idp);
    let clock = || 0;
    send(&cache.keys_for("k1", &fetcher, &clock));
}

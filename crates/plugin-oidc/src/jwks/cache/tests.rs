//! JWKS の保持・期限・取り直し・束ねの試験。時刻と外向き通信は模擬で、実際には眠らない。
//! 模擬の合格は実物の通信の証拠ではない（`ACPT-7`）。

use core::future::{Future, poll_fn};
use core::pin::{Pin, pin};
use core::sync::atomic::{AtomicU64, Ordering};
use core::task::{Context, Poll, Waker};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex};
use std::task::Wake;

use fandhe_auth_core::external_assertion::AssertionIssuer;
use fandhe_auth_core::external_login::{ConnectionId, PluginError};
use fandhe_auth_core::outbound_http::{
    ConnectionOutbound, OutboundAllowlist, OutboundError, OutboundHttp, OutboundRequest,
    OutboundResponse,
};
use fandhe_auth_secret::SecretString;

use super::ConnectionJwksCache;
use crate::id_token::{
    ClockSkewTolerance, ConnectionAlg, ConnectionClientId, ConnectionIssuer, IdToken,
    SignatureInput,
};
use crate::id_token_verify::{IdTokenExpectation, verify_id_token};
use crate::jwks::{
    ConnectionJwks, ConnectionKeySource, JwksDocument, JwksFetch, JwksFetchLimits, JwksUri,
    OutboundJwksFetch,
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
        JwksUri::new(uri).unwrap(),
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
        assert_eq!(err(get(&cache, &idp, "k1", 600_001)), expected, "case {i}");
        assert_eq!(idp.sends(), 3, "case {i}");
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
fn plg_31_without_usable_keys_a_failed_fetch_is_retried_without_waiting() {
    let pair = Pair::new();
    let idp = Idp::new(Reply::Status(500));
    let cache = cache();
    assert_eq!(err(get(&cache, &idp, "k1", 0)), PluginError::IdpUnavailable);
    assert_eq!(err(get(&cache, &idp, "k1", 0)), PluginError::IdpUnavailable);
    assert_eq!(idp.sends(), 2);
    idp.set(keys(&pair, &["k1"]));
    get(&cache, &idp, "k1", 1).unwrap();
    assert_eq!(idp.sends(), 3);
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
        // 失敗した取り直しも 30 秒の起点に数える。
        assert_eq!(err(get(&cache, &idp, "k2", 59_999)), PluginError::Signature);
        get(&cache, &idp, "k1", 599_999).unwrap();
        assert_eq!(idp.sends(), 2, "case {i}");
        assert_eq!(err(get(&cache, &idp, "k1", 600_000)), expected, "case {i}");
        assert_eq!(idp.sends(), 3, "case {i}");
    }
}

/// 本文の上限に当たらないように広く取る（件数の検査だけを見る）。
struct Wide<'a>(&'a Idp);

impl JwksFetch for Wide<'_> {
    async fn fetch(&self, source: &ConnectionKeySource) -> Result<JwksDocument, PluginError> {
        let id = source.connection_id().clone();
        let allowlist = OutboundAllowlist::new(id, [source.jwks_uri().as_str()]).unwrap();
        let scoped = ConnectionOutbound::new(&allowlist, self.0);
        let limits = JwksFetchLimits::new(1 << 20);
        OutboundJwksFetch::new(&scoped, limits).fetch(source).await
    }
}

// 100 件を超える一覧は取り直しでも受けず、保持中の一覧は期限を延ばさずに期限の内だけ使う（`PLG-31`）。
#[test]
fn plg_31_an_oversized_refetch_keeps_only_the_unexpired_keys() {
    let pair = Pair::new();
    let listed = |count: usize| {
        let names: Vec<String> = (0..count).map(|i| format!("k{i}")).collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        keys(&pair, &names)
    };
    let idp = Idp::new(listed(100));
    let cache = cache();
    let at =
        |kid: &str, now_ms: i64| run(cache.keys_for(kid, &Wide(&idp), &move || now_ms)).map(drop);
    at("k0", 0).unwrap();
    idp.set(listed(101));
    // `k100` は 101 件の一覧にだけある。
    assert_eq!(at("k100", 30_000), Err(PluginError::InvalidResponse));
    assert_eq!(at("k100", 59_999), Err(PluginError::Signature));
    assert_eq!(at("k0", 599_999), Ok(()));
    assert_eq!(idp.sends(), 2);
    assert_eq!(at("k0", 600_000), Err(PluginError::InvalidResponse));
    assert_eq!(idp.sends(), 3);
}

#[test]
fn plg_31_expired_keys_are_refetched_without_waiting() {
    let pair = Pair::new();
    let idp = Idp::new(keys(&pair, &["k1"]));
    let cache = cache();
    get(&cache, &idp, "k1", 0).unwrap();
    idp.set(Reply::Transport);
    assert_eq!(
        err(get(&cache, &idp, "k2", 590_000)),
        PluginError::IdpUnavailable
    );
    // 直前の失敗から 30 秒以内でも取り直し、取れなければ拒否する。
    assert_eq!(
        err(get(&cache, &idp, "k1", 600_000)),
        PluginError::IdpUnavailable
    );
    assert_eq!(idp.sends(), 3);
    idp.set(keys(&pair, &["k1"]));
    get(&cache, &idp, "k1", 600_001).unwrap();
    assert_eq!(idp.sends(), 4);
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
        Ok(JwksDocument::new(self.0.to_owned(), &JwksFetchLimits::new(1 << 20)).unwrap())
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
    flight.progress.lock().unwrap().waiters.len()
}

fn in_flight(cache: &ConnectionJwksCache) -> bool {
    cache.state.lock().unwrap().flight.is_some()
}

#[test]
fn plg_31_cancelled_leader_is_taken_over_by_exactly_one_waiter() {
    let pair = Pair::new();
    let cases = [
        (keys(&pair, &["k1"]), None),
        (Reply::Status(500), Some(PluginError::IdpUnavailable)),
    ];
    for (reply, expected) in cases {
        let idp = Idp::new(reply);
        idp.close();
        let cache = cache();
        let fetcher = fetcher(&idp);
        let clock = || 0;
        let mut leader = Box::pin(cache.keys_for("k1", &fetcher, &clock));
        assert!(poll(leader.as_mut(), &Arc::default()).is_pending());
        let mut waiters: Vec<_> = (0..3)
            .map(|_| {
                (
                    Box::pin(cache.keys_for("k1", &fetcher, &clock)),
                    Arc::<Woken>::default(),
                )
            })
            .collect();
        for (task, woken) in &mut waiters {
            assert!(poll(task.as_mut(), woken).is_pending());
        }
        drop(leader);
        for (i, (_, woken)) in waiters.iter().enumerate() {
            assert_eq!(woken.0.load(Ordering::SeqCst), 1, "waiter {i}");
        }
        // 起きた順の最初の 1 つだけが取得し、ほかは同じ取得を待つ。
        for (task, woken) in waiters.iter_mut().rev() {
            assert!(poll(task.as_mut(), woken).is_pending());
            assert_eq!(idp.sends(), 2);
        }
        assert_eq!(waiter_count(&cache), 2);
        idp.open();
        // 引き継いだ側（末尾）を先に終えると、残りの待つ側が起こされる。
        for (i, (task, woken)) in waiters.iter_mut().enumerate().rev() {
            if i < 2 {
                assert_eq!(woken.0.load(Ordering::SeqCst), 2, "waiter {i}");
            }
            let Poll::Ready(r) = poll(task.as_mut(), woken) else {
                panic!("still pending");
            };
            assert_eq!(r.map(drop).err(), expected);
        }
        assert_eq!(idp.sends(), 2);
        assert!(!in_flight(&cache));
    }
}

#[test]
fn plg_31_cancelled_successor_is_taken_over_again() {
    let pair = Pair::new();
    let idp = Idp::new(keys(&pair, &["k1"]));
    idp.close();
    let cache = cache();
    let fetcher = fetcher(&idp);
    let clock = || 0;
    let task = || Box::pin(cache.keys_for("k1", &fetcher, &clock));
    let (mut a, mut b, mut c) = (task(), task(), task());
    for t in [&mut a, &mut b, &mut c] {
        assert!(poll(t.as_mut(), &Arc::default()).is_pending());
    }
    drop(a);
    assert!(poll(b.as_mut(), &Arc::default()).is_pending());
    let woken = Arc::<Woken>::default();
    assert!(poll(c.as_mut(), &woken).is_pending());
    drop(b);
    assert_eq!(woken.0.load(Ordering::SeqCst), 1);
    assert!(poll(c.as_mut(), &woken).is_pending());
    assert_eq!(idp.sends(), 3);
    idp.open();
    let Poll::Ready(r) = poll(c.as_mut(), &woken) else {
        panic!("still pending");
    };
    r.map(drop).unwrap();
    assert!(!in_flight(&cache));
}

#[test]
fn plg_8_takeover_ignores_the_interval_but_abandoned_fetch_keeps_it() {
    let pair = Pair::new();
    let idp = Idp::new(keys(&pair, &["k1"]));
    let cache = cache();
    get(&cache, &idp, "k1", 0).unwrap();
    idp.close();
    let fetcher = fetcher(&idp);
    let clock = || 30_000;
    let task = || Box::pin(cache.keys_for("k2", &fetcher, &clock));
    // 期限内の一覧があっても、引き継ぎは間隔を待たない。
    let (mut leader, mut waiter) = (task(), task());
    assert!(poll(leader.as_mut(), &Arc::default()).is_pending());
    assert!(poll(waiter.as_mut(), &Arc::default()).is_pending());
    drop(leader);
    assert!(poll(waiter.as_mut(), &Arc::default()).is_pending());
    assert_eq!(idp.sends(), 3);
    // 待つ側が居ない取り消しは取得を片付け、次の未知の `kid` には間隔が当たる。
    drop(waiter);
    assert!(!in_flight(&cache));
    assert_eq!(err(get(&cache, &idp, "k3", 59_999)), PluginError::Signature);
    assert_eq!(idp.sends(), 3);
}

#[test]
fn plg_31_fetch_is_cleared_when_all_waiters_leave_without_taking_over() {
    let pair = Pair::new();
    let idp = Idp::new(keys(&pair, &["k1"]));
    let cache = cache();
    get(&cache, &idp, "k1", 0).unwrap();
    idp.close();
    let fetcher = fetcher(&idp);
    let clock = || 30_000;
    let task = || Box::pin(cache.keys_for("k2", &fetcher, &clock));
    let (mut leader, mut b, mut c) = (task(), task(), task());
    for t in [&mut leader, &mut b, &mut c] {
        assert!(poll(t.as_mut(), &Arc::default()).is_pending());
    }
    drop(leader);
    drop(b);
    assert!(in_flight(&cache));
    drop(c);
    assert!(!in_flight(&cache));
    assert_eq!(err(get(&cache, &idp, "k2", 30_001)), PluginError::Signature);
    assert_eq!(idp.sends(), 2);
}

#[test]
fn plg_8_cancelled_sole_leader_clears_the_fetch_and_keeps_the_interval() {
    let pair = Pair::new();
    let idp = Idp::new(keys(&pair, &["k1"]));
    let cache = cache();
    get(&cache, &idp, "k1", 0).unwrap();
    idp.close();
    let fetcher = fetcher(&idp);
    let clock = || 30_000;
    let mut leader = Box::pin(cache.keys_for("k2", &fetcher, &clock));
    assert!(poll(leader.as_mut(), &Arc::default()).is_pending());
    drop(leader);
    assert!(!in_flight(&cache));
    assert_eq!(err(get(&cache, &idp, "k2", 59_999)), PluginError::Signature);
    assert_eq!(idp.sends(), 2);
}

/// 0 で取得した後、30,000 の未知の `kid` の取り直しを 45,000 に引き継いで終えた状態。
fn taken_over_at_45_000(idp: &Idp) -> ConnectionJwksCache {
    let cache = cache();
    get(&cache, idp, "k1", 0).unwrap();
    idp.close();
    let fetcher = fetcher(idp);
    let now = AtomicU64::new(30_000);
    let clock = || i64::try_from(now.load(Ordering::SeqCst)).unwrap();
    {
        let mut leader = Box::pin(cache.keys_for("k2", &fetcher, &clock));
        let mut waiter = pin!(cache.keys_for("k2", &fetcher, &clock));
        assert!(poll(leader.as_mut(), &Arc::default()).is_pending());
        assert!(poll(waiter.as_mut(), &Arc::default()).is_pending());
        now.store(45_000, Ordering::SeqCst);
        drop(leader);
        assert!(poll(waiter.as_mut(), &Arc::default()).is_pending());
        idp.open();
        let Poll::Ready(r) = poll(waiter.as_mut(), &Arc::default()) else {
            panic!("still pending");
        };
        assert_eq!(err(r), PluginError::Signature);
    }
    cache
}

#[test]
fn plg_31_takeover_moves_the_expiry_and_the_interval_to_its_own_start() {
    let pair = Pair::new();
    let idp = Idp::new(keys(&pair, &["k1"]));
    let cache = taken_over_at_45_000(&idp);
    assert_eq!(idp.sends(), 3);
    assert_eq!(err(get(&cache, &idp, "k3", 74_999)), PluginError::Signature);
    assert_eq!(idp.sends(), 3);
    assert_eq!(err(get(&cache, &idp, "k3", 75_000)), PluginError::Signature);
    assert_eq!(idp.sends(), 4);

    let idp = Idp::new(keys(&pair, &["k1"]));
    let cache = taken_over_at_45_000(&idp);
    get(&cache, &idp, "k1", 644_999).unwrap();
    assert_eq!(idp.sends(), 3);
    get(&cache, &idp, "k1", 645_000).unwrap();
    assert_eq!(idp.sends(), 4);
}

/// `fail` が真になるまで待ち、panic する取得の口。
struct Panics {
    fail: Mutex<bool>,
}

impl JwksFetch for Panics {
    async fn fetch(&self, _: &ConnectionKeySource) -> Result<JwksDocument, PluginError> {
        poll_fn(|_| {
            if *self.fail.lock().unwrap() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
        panic!("fetch failed")
    }
}

#[test]
fn plg_31_panicked_leader_rejects_waiters_without_a_takeover() {
    let cache = cache();
    let fetcher = Panics {
        fail: Mutex::new(false),
    };
    let clock = || 0;
    let task = || Box::pin(cache.keys_for("k1", &fetcher, &clock));
    let (mut leader, mut waiter) = (task(), task());
    assert!(poll(leader.as_mut(), &Arc::default()).is_pending());
    let woken = Arc::<Woken>::default();
    assert!(poll(waiter.as_mut(), &woken).is_pending());
    *fetcher.fail.lock().unwrap() = true;
    let panicked = catch_unwind(AssertUnwindSafe(move || {
        poll(leader.as_mut(), &Arc::default()).is_pending()
    }));
    assert!(panicked.is_err());
    assert_eq!(woken.0.load(Ordering::SeqCst), 1);
    let Poll::Ready(r) = poll(waiter.as_mut(), &woken) else {
        panic!("the waiter is still pending");
    };
    assert_eq!(err(r), PluginError::IdpUnavailable);
    assert!(!in_flight(&cache));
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
    assert_eq!((idp_a.sends(), idp_b.sends()), (1, 100));
    idp_b.set(keys(&pb, &["kb"]));
    let jwks = get(&b, &idp_b, "kb", 100).unwrap();
    assert_eq!(jwks.connection_id().as_str(), "b");
    assert_eq!(err(get(&a, &idp_a, "kb", 1_000)), PluginError::Signature);
    assert_eq!((idp_a.sends(), idp_b.sends()), (1, 101));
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
    let token_b = pb.sign(r#"{"alg":"ES256","kid":"k1"}"#, PAYLOAD);
    let token_b = IdToken::new(SecretString::new(token_b)).unwrap();
    let check = |connection_id: &str, jwks: &ConnectionJwks| {
        let id = ConnectionId::new(connection_id).unwrap();
        let alg = ConnectionAlg::new(id, "ES256").unwrap();
        let input = SignatureInput::new(&alg, &token_b);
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
    // 戻った時刻では古い一覧を使わず、待たずに取り直す。
    for (at, sends) in [(300_000, 2), (300_001, 3)] {
        assert_eq!(
            err(get(&cache, &idp, "k1", at)),
            PluginError::IdpUnavailable
        );
        assert_eq!(idp.sends(), sends);
    }
    idp.set(keys(&pair, &["k1"]));
    get(&cache, &idp, "k1", 300_002).unwrap();
    assert_eq!(idp.sends(), 4);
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
fn plg_31_rewind_refetches_at_once_and_restarts_the_interval() {
    let pair = Pair::new();
    let idp = Idp::new(keys(&pair, &["k1"]));
    let cache = cache();
    get(&cache, &idp, "k1", 1_000_000).unwrap();
    get(&cache, &idp, "k1", 500_000).unwrap();
    assert_eq!(idp.sends(), 2);
    assert_eq!(
        err(get(&cache, &idp, "k2", 529_999)),
        PluginError::Signature
    );
    assert_eq!(idp.sends(), 2);
    assert_eq!(
        err(get(&cache, &idp, "k2", 530_000)),
        PluginError::Signature
    );
    assert_eq!(idp.sends(), 3);
}

#[test]
fn plg_31_keys_are_not_used_when_the_clock_goes_backwards_or_overflows() {
    let pair = Pair::new();
    let idp = Idp::new(keys(&pair, &["k1"]));
    let cache = cache();
    get(&cache, &idp, "k1", 1_000_000).unwrap();
    let low = ConnectionJwksCache::new(source("a", URI));
    get(&low, &idp, "k1", i64::MIN).unwrap();
    idp.set(Reply::Transport);
    for at in [999_999, 0, i64::MIN] {
        assert_eq!(
            err(get(&cache, &idp, "k1", at)),
            PluginError::IdpUnavailable
        );
    }
    assert_eq!(
        err(get(&low, &idp, "k1", i64::MAX)),
        PluginError::IdpUnavailable
    );
    assert_eq!(idp.sends(), 6);
}

#[test]
fn plg_8_requested_kid_cache_and_signature_work_end_to_end() {
    let pair = Pair::new();
    let idp = Idp::new(keys(&pair, &["k1"]));
    let cache = cache();
    let id = ConnectionId::new("a").unwrap();
    let alg = ConnectionAlg::new(id, "ES256").unwrap();
    let header = r#"{"alg":"ES256","kid":"k1"}"#;
    let check = |token: String| {
        let token = IdToken::new(SecretString::new(token)).unwrap();
        let input = SignatureInput::new(&alg, &token);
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

const ISS: &str = "https://idp.example";

/// 入口（`id_token_verify`）に通す。接続は `a`。
fn verify_entry<F: JwksFetch>(
    cache: &ConnectionJwksCache,
    token: &str,
    fetcher: &F,
    now_unix_ms: &(impl Fn() -> i64 + Sync),
) -> Result<(), PluginError> {
    let id = ConnectionId::new("a").unwrap();
    let alg = ConnectionAlg::new(id.clone(), "ES256").unwrap();
    let issuer = ConnectionIssuer::new(id.clone(), AssertionIssuer::new(ISS).unwrap());
    let client_id = ConnectionClientId::new(id, "client-a").unwrap();
    let tolerance = ClockSkewTolerance::default();
    let expected = IdTokenExpectation {
        alg: &alg,
        issuer: &issuer,
        client_id: &client_id,
        tolerance: &tolerance,
    };
    let token = IdToken::new(SecretString::new(token)).unwrap();
    run(verify_id_token(
        &token,
        &expected,
        cache,
        &RingEs256,
        fetcher,
        now_unix_ms,
    ))
    .map(drop)
}

fn id_token(pair: &Pair, exp_s: i64) -> String {
    let payload = format!(r#"{{"iss":"{ISS}","aud":"client-a","exp":{exp_s},"iat":0}}"#);
    pair.sign(r#"{"alg":"ES256","kid":"k1"}"#, &payload)
}

/// 取得の間に時計を進める口。
struct Slow<'a> {
    idp: &'a Idp,
    clock: &'a Mutex<i64>,
    arrives_at_ms: i64,
}

impl JwksFetch for Slow<'_> {
    async fn fetch(&self, source: &ConnectionKeySource) -> Result<JwksDocument, PluginError> {
        *self.clock.lock().unwrap() = self.arrives_at_ms;
        Via(self.idp).fetch(source).await
    }
}

#[test]
fn plg_10_a_token_that_expires_during_the_key_fetch_is_rejected() {
    let pair = Pair::new();
    let idp = Idp::new(keys(&pair, &["k1"]));
    let clock = Mutex::new(0);
    let slow = Slow {
        idp: &idp,
        clock: &clock,
        arrives_at_ms: 20_000,
    };
    let now = || *clock.lock().unwrap();
    let got = verify_entry(&cache(), &id_token(&pair, 10), &slow, &now);
    assert_eq!(got, Err(PluginError::Claim));
    assert_eq!(idp.sends(), 1);
}

#[test]
fn plg_21_a_second_verification_uses_the_held_keys() {
    let pair = Pair::new();
    let idp = Idp::new(keys(&pair, &["k1"]));
    let cache = cache();
    let token = id_token(&pair, 3600);
    for _ in 0..2 {
        assert_eq!(
            verify_entry(&cache, &token, &fetcher(&idp), &|| 1_000),
            Ok(())
        );
    }
    assert_eq!(idp.sends(), 1);
}

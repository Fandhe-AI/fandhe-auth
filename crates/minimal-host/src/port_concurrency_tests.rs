//! 依存ポートの代替実装を、実スレッドから同時に呼ぶ（`HOST-24`・`HOST-25`。〔モック〕で、確定に数えない）。
//!
//! 見るのは、自分の呼び出しの結果が返ること・欠けと重複が無いこと・`clock` の値が減らないことだけ。スレッドの重なりは確率的で、
//! 合格は競合が無いことの証明ではない。プロセスをまたぐ原子性は見ない。
//! 定数を返す代替（`FixedClock`・`FixedAuthorizer`・`FixedHttp`）は混線を観測できないので流さない。
//! 回数は試験の値で、要件の値ではない。不合格の文に秘密値・接続 ID・URL を入れない（`SECR-23`）。

use std::collections::{BTreeSet, HashSet};
use std::hash::{BuildHasher, RandomState};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Barrier;
use std::sync::atomic::{AtomicI64, Ordering};
use std::thread;

use fandhe_auth_core::auth_event_sink::{AuthEvent, AuthEventSink};
use fandhe_auth_core::external_login::ConnectionId;
use fandhe_auth_core::host_authorizer::{
    ActorId, AdminAction, Decision, HostAuthorizer, ResourceId, authorize_admin_action_recorded,
};
use fandhe_auth_core::outbound_http::{OutboundHttp, OutboundMethod, OutboundRequest};
use fandhe_auth_core::ports::{Clock, Rng};
use fandhe_auth_core::secret_provider::SecretProvider;
use fandhe_auth_db_tests::contract::clock;
use fandhe_auth_db_tests::contract::host_authorizer::{AuthorizerOutcome, HostAuthorizerProbe};
use fandhe_auth_db_tests::contract::outbound_http::{OutboundHttpProbe, OutboundOutcome};
use fandhe_auth_db_tests::suite;
use fandhe_auth_secret::SecretString;

use crate::outbound::port_contract_tests::PortOutbound;
use crate::port_contract_tests::{Authorizer, block_on};
use crate::{FixedAuthorizer, FixedClock, FixedRng, MemorySink, SourceClock, StubSecrets};

const THREADS: usize = 64;
const ROUNDS: usize = 100;
/// 外向き通信は 1 要求ごとに実際の TLS とスレッドを使うので減らす。
const OUTBOUND_ROUNDS: usize = 4;
const DESTINATIONS: usize = 16;

/// 試行ごとに全スレッドをそろえてから `call(thread, round)` を呼び、全結果を返す。
///
/// # Errors
/// 呼び出しが panic したか、結果の件数が足りないとき。
fn race<T: Send>(rounds: usize, call: impl Fn(usize, usize) -> T + Sync) -> Result<Vec<T>, String> {
    let barrier = Barrier::new(THREADS);
    let (barrier, call) = (&barrier, &call);
    let results: Vec<Option<T>> = thread::scope(|scope| {
        let handles: Vec<_> = (0..THREADS)
            .map(|t| {
                scope.spawn(move || {
                    (0..rounds)
                        .map(|r| {
                            barrier.wait();
                            // 1 本の panic で残りが `Barrier` に止まらないようにする。
                            catch_unwind(AssertUnwindSafe(|| call(t, r))).ok()
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap_or_default())
            .collect()
    });
    let results: Option<Vec<T>> = results.into_iter().collect();
    match results {
        Some(all) if all.len() == THREADS * rounds => Ok(all),
        _ => Err("a call panicked or results are missing".to_owned()),
    }
}

fn require(ok: bool, reason: &str) -> Result<(), String> {
    ok.then_some(()).ok_or_else(|| reason.to_owned())
}

/// 全件が自分の結果であること。`None` は呼び出しの失敗。
fn all_own(results: Vec<Option<bool>>) -> Result<(), String> {
    let failed = results.iter().filter(|r| r.is_none()).count();
    let other = results.iter().filter(|r| **r == Some(false)).count();
    require(
        failed == 0 && other == 0,
        &format!("{other} calls got another result, {failed} calls failed"),
    )
}

/// 呼ぶたびに違う値（秘密値を固定で置かない。`SECR-26`）。
fn fresh() -> String {
    format!("{:016x}", RandomState::new().hash_one(0_u8))
}

fn clock_port() -> Result<(), String> {
    let next = AtomicI64::new(0);
    let source = SourceClock::new(move || Some(next.fetch_add(1, Ordering::SeqCst)));
    let case = clock::cases::<SourceClock>()
        .into_iter()
        .find(|c| c.id == "HOST-25/non-decreasing-concurrent")
        .ok_or("the contract case is missing")?;
    block_on((case.run)(&source))
}

fn rng_port() -> Result<(), String> {
    let rng = FixedRng::seeded(7);
    let outputs = race(ROUNDS, |_, _| {
        let mut buf = [0_u8; 16];
        rng.fill(&mut buf).map(|()| buf)
    })?;
    // 出力の一部だけが混ざる形も見えるよう、8 バイトごとに数える。
    let mut blocks = HashSet::new();
    for output in outputs {
        let output = output.map_err(|_| "a call failed")?;
        blocks.extend(output.as_chunks::<8>().0.iter().copied());
    }
    require(blocks.len() == THREADS * ROUNDS * 2, "duplicated output")
}

fn secret_provider_port() -> Result<(), String> {
    let rows: Vec<(ConnectionId, String)> = (0..THREADS)
        .map(|i| ConnectionId::new(format!("conn-p{i}")).map(|id| (id, fresh())))
        .collect::<Result<_, _>>()
        .map_err(|_| "invalid test connection id")?;
    let secrets = StubSecrets::new(Vec::new());
    secrets.replace_connections(rows.clone());
    all_own(race(ROUNDS, |t, r| {
        let (id, value) = &rows[(t + r) % THREADS];
        block_on(secrets.connection_secrets(id))
            .ok()
            .map(|got| got.connection_id() == id && got.client_secret().expose() == value)
    })?)
}

fn auth_event_sink_port() -> Result<(), String> {
    let sink = MemorySink::new(Ok(()));
    let deny = FixedAuthorizer::new(Ok(Decision::Deny));
    let actor = ActorId::new("actor").map_err(|_| "invalid test identifier")?;
    let resource = ResourceId::new("resource").map_err(|_| "invalid test identifier")?;
    let at = |t: usize, r: usize| i64::try_from(r * THREADS + t).unwrap_or(-1);
    let rejected = race(ROUNDS, |t, r| {
        let clock = FixedClock::new(at(t, r));
        block_on(authorize_admin_action_recorded(
            &deny,
            &sink,
            &clock,
            &actor,
            AdminAction::Invite,
            &resource,
        ))
        .is_err()
    })?;
    require(rejected.into_iter().all(|r| r), "a call was not rejected")?;
    let events = sink.events();
    let recorded: BTreeSet<i64> = events
        .iter()
        .filter_map(|e| match e {
            AuthEvent::AdminActionRejected { detail, .. } => Some(detail.at_ms()),
            _ => None,
        })
        .collect();
    let sent: BTreeSet<i64> = (0..THREADS)
        .flat_map(|t| (0..ROUNDS).map(move |r| at(t, r)))
        .collect();
    require(
        events.len() == sent.len() && recorded == sent,
        "events are missing or duplicated",
    )
}

fn host_authorizer_port() -> Result<(), String> {
    let authorizer = Authorizer::default();
    let mut asks = Vec::new();
    for i in 0..THREADS {
        let actor = ActorId::new(format!("actor-{i}")).map_err(|_| "invalid test identifier")?;
        let resource =
            ResourceId::new(format!("resource-{i}")).map_err(|_| "invalid test identifier")?;
        let decision = if i % 2 == 0 {
            Decision::Allow
        } else {
            Decision::Deny
        };
        block_on(authorizer.inject(
            &actor,
            AdminAction::Invite,
            &resource,
            AuthorizerOutcome::Decide(decision),
        ))
        .map_err(|_| "test setup failed")?;
        asks.push((actor, resource, decision));
    }
    all_own(race(ROUNDS, |t, r| {
        let (actor, resource, want) = &asks[(t + r) % THREADS];
        block_on(authorizer.authorize(actor, AdminAction::Invite, resource))
            .ok()
            .map(|got| got == *want)
    })?)
}

fn outbound_http_port() -> Result<(), String> {
    let outbound = PortOutbound::start();
    let urls: Vec<String> = (0..DESTINATIONS)
        .map(|d| format!("https://par-{d}.example/token"))
        .collect();
    for url in &urls {
        block_on(outbound.inject(url, OutboundOutcome::Echo)).map_err(|_| "test setup failed")?;
    }
    let tail = fresh();
    all_own(race(OUTBOUND_ROUNDS, |t, r| {
        let header = format!("hdr-{tail}-{t}-{r}");
        let body = format!("body-{tail}-{t}-{r}");
        let request = OutboundRequest::new(OutboundMethod::Post, &urls[t % DESTINATIONS])
            .with_header("x-own", SecretString::new(&header))
            .with_body(SecretString::new(&body));
        block_on(outbound.send(request)).ok().map(|got| {
            got.status() == 201
                && got.body().expose() == body
                && got
                    .headers()
                    .iter()
                    .any(|(n, v)| n.eq_ignore_ascii_case("x-own") && v.expose() == header)
        })
    })?)
}

type Port = (&'static str, fn() -> Result<(), String>);

const PORTS: [Port; 6] = [
    ("auth_event_sink", auth_event_sink_port),
    ("clock", clock_port),
    ("host_authorizer", host_authorizer_port),
    ("outbound_http", outbound_http_port),
    ("rng", rng_port),
    ("secret_provider", secret_provider_port),
];

/// 全ポートを流し、不合格をまとめて出す。ポートが増えたら名前の照合で落ちる。
#[test]
fn host25_substitute_ports_answer_each_concurrent_call() {
    let names: Vec<_> = PORTS.iter().map(|(name, _)| *name).collect();
    assert_eq!(names, suite::HOST_PORTS);
    let failures: Vec<String> = PORTS
        .iter()
        .filter_map(|(name, run)| run().err().map(|reason| format!("{name}: {reason}")))
        .collect();
    assert!(failures.is_empty(), "{failures:?}");
}

fn shared<T: Send + Sync + ?Sized>() {}

fn sendable<T: Send>(_: T) {}

/// trait が `Send + Sync` を求めること。境界が外れるとコンパイルできない。
fn ports_are_shared<C: Clock, R: Rng, S, E, H, O>()
where
    S: SecretProvider,
    E: AuthEventSink,
    H: HostAuthorizer,
    O: OutboundHttp,
{
    shared::<C>();
    shared::<R>();
    shared::<S>();
    shared::<E>();
    shared::<H>();
    shared::<O>();
}

/// 非同期の 4 ポートが返す future が `Send` であること。呼ぶだけで poll しない。
fn futures_are_send<S, E, H, O>(
    (secrets, connection): (&S, &ConnectionId),
    (sink, event): (&E, AuthEvent),
    (host, actor, resource): (&H, &ActorId, &ResourceId),
    (http, request): (&O, OutboundRequest),
) where
    S: SecretProvider,
    E: AuthEventSink,
    H: HostAuthorizer,
    O: OutboundHttp,
{
    sendable(secrets.connection_secrets(connection));
    sendable(sink.record(event));
    sendable(host.authorize(actor, AdminAction::Invite, resource));
    sendable(http.send(request));
}

#[test]
fn host25_ports_require_send_and_sync() {
    // 中身はコンパイル時の検査。参照して未使用にしない。
    ports_are_shared::<FixedClock, FixedRng, StubSecrets, MemorySink, Authorizer, PortOutbound>();
    let _ = futures_are_send::<StubSecrets, MemorySink, Authorizer, PortOutbound>;
}

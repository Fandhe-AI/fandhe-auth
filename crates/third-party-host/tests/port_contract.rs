//! 組込み先が自分の依存ポートの実装に、公開 API だけで契約テストを流す形（`HOST-24`・`LIB-11`。〔仮想〕で、確定に数えない）。
//!
//! 準備用の trait は db-tests のものなので、試験の側の型に実装する（孤児規則）。値は実行時に契約が渡す。
//! 外向き通信の実装は模擬で、TLS・ソケットは通らない。

use std::collections::hash_map::RandomState;
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::hash::BuildHasher;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::pin;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::auth_event_sink::{AuthEvent, AuthEventSink, SinkError};
use fandhe_auth_core::external_login::ConnectionId;
use fandhe_auth_core::host_authorizer::{
    ActorId, AdminAction, AuthorizeError, Decision, HostAuthorizer, ResourceId,
};
use fandhe_auth_core::outbound_http::{
    OutboundError, OutboundHttp, OutboundMethod, OutboundRequest, OutboundResponse,
    check_plugin_resolution,
};
use fandhe_auth_core::ports::{Clock, Rng, RngError};
use fandhe_auth_core::secret_provider::{ConnectionSecrets, SecretError, SecretProvider};
use fandhe_auth_db_tests::contract::auth_event_sink::{
    AuthEventSinkProbe, RecordedRejection, SinkOutcome,
};
use fandhe_auth_db_tests::contract::host_authorizer::{
    AuthorizerOutcome, DecisionScope, HostAuthorizerProbe,
};
use fandhe_auth_db_tests::contract::outbound_http::{OutboundHttpProbe, OutboundOutcome};
use fandhe_auth_db_tests::contract::port::ProbeFailed;
use fandhe_auth_db_tests::contract::rng::RngProbe;
use fandhe_auth_db_tests::contract::secret_provider::{SecretFault, SecretProviderProbe};
use fandhe_auth_db_tests::suite::{self, HostPortReports};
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

fn locked<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// 呼ぶたびに進む時計。
struct HostClock(AtomicI64);

impl Clock for HostClock {
    fn now(&self) -> i64 {
        self.0.fetch_add(1, Ordering::SeqCst)
    }
}

/// 通し番号を広げる模擬の乱数。始点は作るたびに変わる。予測できるので本番に使わない。
struct HostRng {
    next: AtomicU64,
    failure: Mutex<Option<RngError>>,
}

impl HostRng {
    fn new() -> Self {
        Self {
            next: AtomicU64::new(RandomState::new().hash_one(0_u8)),
            failure: Mutex::new(None),
        }
    }
}

impl Rng for HostRng {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        if let Some(e) = *locked(&self.failure) {
            return Err(e);
        }
        let call = self.next.fetch_add(1, Ordering::SeqCst);
        for (i, b) in buf.iter_mut().enumerate() {
            let at = (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
            let x = (call ^ at).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            *b = x.to_be_bytes()[i % 2];
        }
        Ok(())
    }
}

impl RngProbe for HostRng {
    fn inject(&self, fault: RngError) -> Result<(), ProbeFailed> {
        *locked(&self.failure) = Some(fault);
        Ok(())
    }

    fn another(&self) -> Self {
        Self::new()
    }
}

type Stored = (SecretString, Option<SecretFault>);

#[derive(Default)]
struct HostSecrets(Mutex<HashMap<ConnectionId, Stored>>);

impl SecretProvider for HostSecrets {
    async fn connection_secrets(
        &self,
        conn: &ConnectionId,
    ) -> Result<ConnectionSecrets, SecretError> {
        let rows = locked(&self.0);
        let (secret, fault) = rows.get(conn).ok_or(SecretError::Missing)?;
        match fault {
            Some(SecretFault::Fail(e)) => Err(*e),
            Some(SecretFault::NoResponse) => Err(SecretError::Timeout),
            None if secret.expose().is_empty() => Err(SecretError::Missing),
            None => Ok(ConnectionSecrets::new(conn.clone(), secret.clone())),
        }
    }
}

impl SecretProviderProbe for HostSecrets {
    async fn prepare(&self, rows: Vec<(ConnectionId, SecretString)>) -> Result<(), ProbeFailed> {
        *locked(&self.0) = rows.into_iter().map(|(c, s)| (c, (s, None))).collect();
        Ok(())
    }

    async fn inject(&self, conn: &ConnectionId, fault: SecretFault) -> Result<(), ProbeFailed> {
        locked(&self.0).get_mut(conn).ok_or(ProbeFailed)?.1 = Some(fault);
        Ok(())
    }

    async fn rotate(&self, conn: &ConnectionId, secret: SecretString) -> Result<(), ProbeFailed> {
        locked(&self.0).get_mut(conn).ok_or(ProbeFailed)?.0 = secret;
        Ok(())
    }

    fn wait_limit(&self) -> impl Future<Output = ()> + Send {
        std::future::ready(())
    }
}

type AuthKey = (ActorId, AdminAction, ResourceId);

#[derive(Default)]
struct HostAdmin(Mutex<HashMap<AuthKey, AuthorizerOutcome>>);

impl HostAuthorizer for HostAdmin {
    async fn authorize(
        &self,
        actor: &ActorId,
        action: AdminAction,
        resource: &ResourceId,
    ) -> Result<Decision, AuthorizeError> {
        let key = (actor.clone(), action, resource.clone());
        let found = locked(&self.0).get(&key).copied();
        match found.unwrap_or(AuthorizerOutcome::Decide(Decision::Deny)) {
            AuthorizerOutcome::Decide(decision) => Ok(decision),
            AuthorizerOutcome::Fail(e) => Err(e),
            AuthorizerOutcome::NoResponse => Err(AuthorizeError::Timeout),
        }
    }
}

impl HostAuthorizerProbe for HostAdmin {
    fn scope(&self) -> DecisionScope {
        DecisionScope {
            action: true,
            resource: true,
        }
    }

    async fn inject(
        &self,
        actor: &ActorId,
        action: AdminAction,
        resource: &ResourceId,
        outcome: AuthorizerOutcome,
    ) -> Result<(), ProbeFailed> {
        locked(&self.0).insert((actor.clone(), action, resource.clone()), outcome);
        Ok(())
    }

    fn wait_limit(&self) -> impl Future<Output = ()> + Send {
        std::future::ready(())
    }
}

/// 受け取った内容を自分の行の形で持つ送り先。扱えない種別は捨てずに失敗を返す。
#[derive(Default)]
struct HostSink {
    rows: Mutex<Vec<RecordedRejection>>,
    outcome: Mutex<Option<SinkOutcome>>,
}

impl AuthEventSink for HostSink {
    async fn record(&self, ev: AuthEvent) -> Result<(), SinkError> {
        match *locked(&self.outcome) {
            Some(SinkOutcome::Fail(e)) => return Err(e),
            Some(SinkOutcome::NoResponse) => return Err(SinkError::Timeout),
            Some(SinkOutcome::Accept) | None => {}
        }
        let AuthEvent::AdminActionRejected { detail, .. } = &ev else {
            return Err(SinkError::Unknown);
        };
        locked(&self.rows).push(RecordedRejection {
            operation: detail.operation().to_owned(),
            reason_code: detail.reason_code().to_owned(),
            at_ms: detail.at_ms(),
        });
        Ok(())
    }
}

impl AuthEventSinkProbe for HostSink {
    async fn inject(&self, outcome: SinkOutcome) -> Result<(), ProbeFailed> {
        *locked(&self.outcome) = Some(outcome);
        Ok(())
    }

    async fn recorded(&self) -> Result<Vec<RecordedRejection>, ProbeFailed> {
        Ok(locked(&self.rows).clone())
    }

    fn wait_limit(&self) -> impl Future<Output = ()> + Send {
        std::future::ready(())
    }
}

/// 送るたびに解決して検査し、再試行も接続の使い回しもしない模擬。
#[derive(Default)]
struct HostHttp {
    lookups: Mutex<HashMap<String, VecDeque<Vec<IpAddr>>>>,
    outcomes: Mutex<HashMap<String, OutboundOutcome>>,
    contacts: Mutex<Vec<(String, IpAddr)>>,
}

impl HostHttp {
    fn resolve(&self, url: &str) -> Vec<IpAddr> {
        let mut lookups = locked(&self.lookups);
        match lookups.get_mut(url) {
            Some(queue) if queue.len() > 1 => queue.pop_front().unwrap_or_default(),
            Some(queue) => queue.front().cloned().unwrap_or_default(),
            None => vec![IpAddr::V4(Ipv4Addr::new(11, 0, 0, 1))],
        }
    }
}

impl OutboundHttp for HostHttp {
    async fn send(&self, req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        let url = req.url();
        let outcome = locked(&self.outcomes)
            .get(url)
            .copied()
            .ok_or(OutboundError::Unavailable)?;
        if outcome == OutboundOutcome::Fail(OutboundError::Denied) {
            return Err(OutboundError::Denied);
        }
        let addrs = self.resolve(url);
        check_plugin_resolution(&addrs)?;
        let addr = *addrs.first().ok_or(OutboundError::Denied)?;
        locked(&self.contacts).push((url.to_owned(), addr));
        match outcome {
            OutboundOutcome::Respond { status, location } => {
                let headers = location
                    .map(|l| ("location".to_owned(), SecretString::new(l)))
                    .into_iter()
                    .collect();
                Ok(OutboundResponse::new(
                    status,
                    headers,
                    SecretString::new(""),
                ))
            }
            OutboundOutcome::Fail(e) => Err(e),
            OutboundOutcome::NoResponse => Err(OutboundError::Timeout),
            OutboundOutcome::Echo => {
                let status = match req.method() {
                    OutboundMethod::Post => 201,
                    _ => 200,
                };
                let body = req.body().cloned();
                Ok(OutboundResponse::new(
                    status,
                    req.headers().to_vec(),
                    body.unwrap_or_else(|| SecretString::new("")),
                ))
            }
        }
    }
}

impl OutboundHttpProbe for HostHttp {
    async fn script_resolutions(
        &self,
        url: &str,
        lookups: Vec<Vec<IpAddr>>,
    ) -> Result<(), ProbeFailed> {
        locked(&self.lookups).insert(url.to_owned(), lookups.into());
        Ok(())
    }

    async fn inject(&self, url: &str, outcome: OutboundOutcome) -> Result<(), ProbeFailed> {
        locked(&self.outcomes).insert(url.to_owned(), outcome);
        Ok(())
    }

    async fn contacts(&self) -> Result<Vec<(String, IpAddr)>, ProbeFailed> {
        Ok(locked(&self.contacts).clone())
    }

    fn wait_limit(&self) -> impl Future<Output = ()> + Send {
        std::future::ready(())
    }
}

/// 6 ポートの報告を束ねる。1 つでも流し忘れれば `assert_clean` が失敗する。
#[test]
fn lib11_host24_port_implementations_run_the_suites() {
    HostPortReports::new()
        .with(block_on(suite::auth_event_sink_report(
            "third-party",
            HostSink::default,
        )))
        .with(block_on(suite::clock_report("third-party", || {
            HostClock(AtomicI64::new(0))
        })))
        .with(block_on(suite::rng_report("third-party", HostRng::new)))
        .with(block_on(suite::secret_provider_report(
            "third-party",
            HostSecrets::default,
        )))
        .with(block_on(suite::host_authorizer_report(
            "third-party",
            HostAdmin::default,
        )))
        .with(block_on(suite::outbound_http_report(
            "third-party",
            HostHttp::default,
        )))
        .assert_clean();
}

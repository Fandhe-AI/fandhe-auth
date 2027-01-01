//! 依存ポートの代替実装に、公開の契約テストを流す（`HOST-24`・`LIB-7`・`LIB-11`。〔モック〕で、確定に数えない）。
//!
//! 応答なしは、時刻・乱数・秘密・認可・イベントでは包みが `Timeout` の失敗に写す。確かめるのは種別の対応だけで、
//! 実時間の打ち切りではない。
//! 外向き通信は、Plugin の口の中身を台本つきの受け口へ流す（`outbound::port_contract_tests`）。中身を crate の外へ
//! 出さないため、この試験は `src/` に置く。`FixedHttp`・`TestOutboundClient` は解決を差し替えられないため流さない。

use std::collections::HashMap;
use std::future::Future;
use std::pin::pin;
use std::sync::{Mutex, PoisonError};
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::auth_event_sink::{AuthEvent, AuthEventSink, SinkError};
use fandhe_auth_core::external_login::ConnectionId;
use fandhe_auth_core::host_authorizer::{
    ActorId, AdminAction, AuthorizeError, Decision, HostAuthorizer, ResourceId,
};
use fandhe_auth_core::ports::{Rng, RngError};
use fandhe_auth_core::secret_provider::{ConnectionSecrets, SecretError, SecretProvider};
use fandhe_auth_db_tests::contract::auth_event_sink::{
    AuthEventSinkProbe, RecordedRejection, SinkOutcome,
};
use fandhe_auth_db_tests::contract::host_authorizer::{
    AuthorizerOutcome, DecisionScope, HostAuthorizerProbe,
};
use fandhe_auth_db_tests::contract::port::ProbeFailed;
use fandhe_auth_db_tests::contract::rng::RngProbe;
use fandhe_auth_db_tests::contract::secret_provider::{SecretFault, SecretProviderProbe};
use fandhe_auth_db_tests::suite::{self, HostPortReports};

use crate::outbound::port_contract_tests::PortOutbound;
use crate::{FixedAuthorizer, FixedClock, FixedRng, MemorySink, SourceClock, StubSecrets};
use fandhe_auth_secret::SecretString;

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
        // 受け口の応答と打ち切りを待つ間、空回りしない。
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

/// 代替は種を呼び出し側が渡す作りなので、別のインスタンスには別の種を渡すのが正しい使い方である。
struct HostRng {
    rng: Mutex<FixedRng>,
    seed: u64,
}

impl HostRng {
    fn seeded(seed: u64) -> Self {
        Self {
            rng: Mutex::new(FixedRng::seeded(seed)),
            seed,
        }
    }
}

impl Rng for HostRng {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        self.rng
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .fill(buf)
    }
}

impl RngProbe for HostRng {
    fn inject(&self, fault: RngError) -> Result<(), ProbeFailed> {
        *self.rng.lock().map_err(|_| ProbeFailed)? = FixedRng::failing(fault);
        Ok(())
    }

    fn another(&self) -> Self {
        Self::seeded(self.seed.wrapping_add(1))
    }
}

struct Secrets(StubSecrets);

impl SecretProvider for Secrets {
    fn connection_secrets(
        &self,
        conn: &ConnectionId,
    ) -> impl Future<Output = Result<ConnectionSecrets, SecretError>> + Send {
        self.0.connection_secrets(conn)
    }
}

fn registered(found: bool) -> Result<(), ProbeFailed> {
    found.then_some(()).ok_or(ProbeFailed)
}

impl SecretProviderProbe for Secrets {
    async fn prepare(&self, rows: Vec<(ConnectionId, SecretString)>) -> Result<(), ProbeFailed> {
        let rows = rows
            .into_iter()
            .map(|(conn, secret)| (conn, secret.expose().to_owned()))
            .collect();
        self.0.replace_connections(rows);
        Ok(())
    }

    async fn inject(&self, conn: &ConnectionId, fault: SecretFault) -> Result<(), ProbeFailed> {
        let failure = match fault {
            SecretFault::Fail(e) => e,
            SecretFault::NoResponse => SecretError::Timeout,
        };
        registered(self.0.set_failure(conn, failure))
    }

    async fn rotate(&self, conn: &ConnectionId, secret: SecretString) -> Result<(), ProbeFailed> {
        registered(self.0.set_secret(conn, secret.expose().to_owned()))
    }

    fn wait_limit(&self) -> impl Future<Output = ()> + Send {
        std::future::ready(())
    }
}

type AuthKey = (ActorId, AdminAction, ResourceId);

/// 組ごとの固定の認可。引数で引き分けるのはこの包みで、`FixedAuthorizer` 自体は引数を見ない。
#[derive(Default)]
struct Authorizer(Mutex<HashMap<AuthKey, FixedAuthorizer>>);

impl HostAuthorizer for Authorizer {
    async fn authorize(
        &self,
        actor: &ActorId,
        action: AdminAction,
        resource: &ResourceId,
    ) -> Result<Decision, AuthorizeError> {
        let key = (actor.clone(), action, resource.clone());
        let current = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key)
            .copied()
            .unwrap_or_else(|| FixedAuthorizer::new(Ok(Decision::Deny)));
        current.authorize(actor, action, resource).await
    }
}

impl HostAuthorizerProbe for Authorizer {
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
        let result = match outcome {
            AuthorizerOutcome::Decide(decision) => Ok(decision),
            AuthorizerOutcome::Fail(e) => Err(e),
            AuthorizerOutcome::NoResponse => Err(AuthorizeError::Timeout),
        };
        self.0.lock().map_err(|_| ProbeFailed)?.insert(
            (actor.clone(), action, resource.clone()),
            FixedAuthorizer::new(result),
        );
        Ok(())
    }

    fn wait_limit(&self) -> impl Future<Output = ()> + Send {
        std::future::ready(())
    }
}

/// 応答なしは、この包みが `Timeout` の失敗に写す。読み戻しは代替が積んだ事象から作る。
struct Sink(MemorySink);

impl AuthEventSink for Sink {
    fn record(&self, ev: AuthEvent) -> impl Future<Output = Result<(), SinkError>> + Send {
        self.0.record(ev)
    }
}

impl AuthEventSinkProbe for Sink {
    async fn inject(&self, outcome: SinkOutcome) -> Result<(), ProbeFailed> {
        self.0.set_result(match outcome {
            SinkOutcome::Accept => Ok(()),
            SinkOutcome::Fail(e) => Err(e),
            SinkOutcome::NoResponse => Err(SinkError::Timeout),
        });
        Ok(())
    }

    async fn recorded(&self) -> Result<Vec<RecordedRejection>, ProbeFailed> {
        self.0
            .events()
            .iter()
            .map(|event| match event {
                AuthEvent::AdminActionRejected { detail, .. } => Ok(RecordedRejection {
                    operation: detail.operation().to_owned(),
                    reason_code: detail.reason_code().to_owned(),
                    at_ms: detail.at_ms(),
                }),
                _ => Err(ProbeFailed),
            })
            .collect()
    }

    fn wait_limit(&self) -> impl Future<Output = ()> + Send {
        std::future::ready(())
    }
}

#[test]
fn lib7_host24_substitute_authorizer_passes_the_port_contract() {
    block_on(suite::host_authorizer("minimal-host", Authorizer::default));
}

/// 枠に載せたポートだけが欠けから消える。全ポートは載せていないので、束の `assert_clean` は呼ばず報告ごとに見る。
/// ポートを載せる段は、`missing` の期待を減らす（`HOST-24`）。
#[test]
fn lib7_host24_substitute_ports_go_into_the_port_bundle() {
    let bundle = HostPortReports::new()
        .with(block_on(suite::auth_event_sink_report(
            "minimal-host",
            || Sink(MemorySink::new(Ok(()))),
        )))
        .with(block_on(suite::clock_report("minimal-host", || {
            FixedClock::new(1_000)
        })))
        // ずれない源だけを流す。ずらした時計は非減少を破るので合格例にしない（`HOST-1`）。
        .with(block_on(suite::clock_report("minimal-host-source", || {
            SourceClock::new(|| Some(1_000))
        })))
        .with(block_on(suite::rng_report("minimal-host", || {
            HostRng::seeded(1)
        })))
        .with(block_on(suite::secret_provider_report(
            "minimal-host",
            || Secrets(StubSecrets::new(Vec::new())),
        )))
        .with(block_on(suite::outbound_http_report(
            "minimal-host",
            PortOutbound::start,
        )));
    for report in bundle.reports() {
        report.assert_clean();
    }
    assert_eq!(bundle.missing(), ["host_authorizer"]);
    // 同じポートの 2 件目の流し忘れと、ポートでない報告の混入は `missing` に出ないので、載せた組を照合する。
    let loaded: Vec<_> = bundle
        .reports()
        .iter()
        .map(|r| (r.contract(), r.implementation()))
        .collect();
    assert_eq!(
        loaded,
        [
            ("auth_event_sink", "minimal-host"),
            ("clock", "minimal-host"),
            ("clock", "minimal-host-source"),
            ("rng", "minimal-host"),
            ("secret_provider", "minimal-host"),
            ("outbound_http", "minimal-host"),
        ]
    );
}

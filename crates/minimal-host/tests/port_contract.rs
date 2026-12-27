//! 依存ポートの代替実装に、公開の契約テストを流す（`HOST-24`・`LIB-7`・`LIB-11`。〔モック〕で、確定に数えない）。
//!
//! 応答なしは、包みが `Timeout` の失敗に写す。確かめるのは種別の対応だけで、実時間の打ち切りではない。
//! `OutboundHttp` の代替（`FixedHttp`・`TestOutboundClient`）は解決を差し替えられないため流さない。

use std::future::Future;
use std::pin::pin;
use std::sync::{Mutex, PoisonError};
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::external_login::ConnectionId;
use fandhe_auth_core::host_authorizer::{
    ActorId, AdminAction, AuthorizeError, Decision, HostAuthorizer, ResourceId,
};
use fandhe_auth_core::ports::{Rng, RngError};
use fandhe_auth_core::secret_provider::{ConnectionSecrets, SecretError, SecretProvider};
use fandhe_auth_db_tests::contract::host_authorizer::{AuthorizerOutcome, HostAuthorizerProbe};
use fandhe_auth_db_tests::contract::port::ProbeFailed;
use fandhe_auth_db_tests::contract::rng::RngTimeoutProbe;
use fandhe_auth_db_tests::contract::secret_provider::{SecretFault, SecretProviderProbe};
use fandhe_auth_db_tests::suite;
use fandhe_auth_minimal_host::{FixedAuthorizer, FixedClock, FixedRng, StubSecrets};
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

struct HostRng(FixedRng);

impl Rng for HostRng {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        self.0.fill(buf)
    }
}

impl RngTimeoutProbe for HostRng {
    fn timed_out(&self) -> Box<dyn Rng> {
        Box::new(FixedRng::failing(RngError::Timeout))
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
    async fn prepare(
        &self,
        mut rows: Vec<(ConnectionId, SecretString)>,
    ) -> Result<(), ProbeFailed> {
        // 空の秘密は登録できない扱いで省く。
        rows.retain(|(_, secret)| !secret.expose().is_empty());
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
        registered(self.0.set_secret(conn, secret))
    }

    fn wait_limit(&self) -> impl Future<Output = ()> + Send {
        std::future::ready(())
    }
}

struct Authorizer(Mutex<FixedAuthorizer>);

impl HostAuthorizer for Authorizer {
    async fn authorize(
        &self,
        actor: &ActorId,
        action: AdminAction,
        resource: &ResourceId,
    ) -> Result<Decision, AuthorizeError> {
        let current = *self.0.lock().unwrap_or_else(PoisonError::into_inner);
        current.authorize(actor, action, resource).await
    }
}

impl HostAuthorizerProbe for Authorizer {
    async fn inject(&self, outcome: AuthorizerOutcome) -> Result<(), ProbeFailed> {
        let result = match outcome {
            AuthorizerOutcome::Decide(decision) => Ok(decision),
            AuthorizerOutcome::Fail(e) => Err(e),
            AuthorizerOutcome::NoResponse => Err(AuthorizeError::Timeout),
        };
        *self.0.lock().map_err(|_| ProbeFailed)? = FixedAuthorizer::new(result);
        Ok(())
    }

    fn wait_limit(&self) -> impl Future<Output = ()> + Send {
        std::future::ready(())
    }
}

#[test]
fn lib7_host24_substitutes_pass_the_port_contracts() {
    block_on(suite::clock("minimal-host", || FixedClock::new(1_000)));
    block_on(suite::rng("minimal-host", || HostRng(FixedRng::seeded(1))));
    block_on(suite::secret_provider("minimal-host", || {
        Secrets(StubSecrets::new(Vec::new()))
    }));
    block_on(suite::host_authorizer("minimal-host", || {
        Authorizer(Mutex::new(FixedAuthorizer::new(Ok(Decision::Deny))))
    }));
}

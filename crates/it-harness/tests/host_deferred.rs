//! TASK-716 (#7888): Host を起動時に組み立てる口の試験。Docker・ネットワークなし。
//! 結果は〔仮想〕〔モック〕で、確定に数えない（`ACPT-7`）。

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use fandhe_auth_it_harness::{
    Component, ComponentKind, Database, DatabaseConfig, HarnessErrorKind, HostComponent,
};
use fandhe_auth_minimal_host::{
    AuthConfig, Decision, FixedAuthorizer, FixedClock, FixedHttp, FixedRng, HostPorts, MemorySink,
    MinimalHost, StubSecrets,
};

const MINUTE: Duration = Duration::from_secs(60);

/// 保存先の型は何でもよい（`Debug`・`Clone`・`Default` を持たない型で組める）。
struct Store;

fn host() -> Option<MinimalHost<Store>> {
    let config = AuthConfig::new()
        .with_max_partition(MINUTE)
        .with_first_passkey_grant_ttl(MINUTE * 10)
        .with_status_probe_interval(MINUTE)
        .with_status_snapshot_max_age(MINUTE * 2)
        .with_external_login_flow_ttl(MINUTE * 5)
        .with_outbox_lease(MINUTE)
        .with_rp_iat_future_tolerance(MINUTE)
        .with_client_assertion_max_lifetime(MINUTE)
        .with_provider_issuer("https://issuer.example.test");
    let ports = HostPorts::new(
        FixedClock::new(1),
        FixedRng::seeded(1),
        FixedHttp::new(Ok(200)),
        StubSecrets::new(Vec::new()),
        MemorySink::new(Ok(())),
        FixedAuthorizer::new(Ok(Decision::Deny)),
    );
    MinimalHost::with_store(&config, ports, Store).ok()
}

#[test]
fn build_runs_once_and_only_on_start() {
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = calls.clone();
    let mut component = HostComponent::deferred(move || {
        counted.fetch_add(1, Ordering::SeqCst);
        host()
    });
    let handle = component.handle();
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    component.start().unwrap();
    assert!(handle.is_running());
    assert!(component.start().is_err());
    component.stop().unwrap();
    assert!(component.start().is_err());
    assert!(!handle.is_running());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn build_returning_none_fails_start() {
    let mut component = HostComponent::<Store>::deferred(|| None);
    let handle = component.handle();
    let err = component.start().unwrap_err();
    assert_eq!(err.kind(), HarnessErrorKind::StartFailed);
    assert_eq!(err.component(), ComponentKind::Host);
    assert!(!handle.is_running());
}

#[test]
fn build_waiting_for_a_database_that_is_not_running_fails_start() {
    let endpoint = Database::new(DatabaseConfig::new()).endpoint_handle();
    let mut component = HostComponent::deferred(move || {
        endpoint.get()?;
        host()
    });
    let err = component.start().unwrap_err();
    assert_eq!(err.kind(), HarnessErrorKind::StartFailed);
    assert!(!component.handle().is_running());
}

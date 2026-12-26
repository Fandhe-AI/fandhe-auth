//! TASK-716 (#7886): 最小の組込み先をハーネスから起動・停止し、実行の記録に残ることの試験。
//! Docker・ネットワークなし。設定の値は試験の中だけの仮の値で、要件の値でも推奨値でもない。
//! 結果は〔仮想〕〔モック〕で、確定に数えない（`ACPT-7`）。

use std::time::Duration;

use fandhe_auth_it_harness::{
    Component, ComponentKind, Harness, HarnessConfig, HarnessErrorKind, HostComponent, HostHandle,
    RpStubComponent, RunningHarness, VersionInfo,
};
use fandhe_auth_minimal_host::{
    AssertionIssuer, AuthConfig, Decision, ExternalSubject, FixedAuthorizer, FixedClock, FixedHttp,
    FixedRng, HostPorts, HostState, MemorySink, MinimalHost, MockPlugin, PluginError, PluginId,
    StubSecrets,
};
use fandhe_auth_rp_stub::config::{RpStubConfig, StubValue};

const NOW_MS: i64 = 1_234_567;
const MINUTE: Duration = Duration::from_secs(60);
const REV: &str = "0123456789abcdef0123456789abcdef01234567";

fn minimal_host() -> MinimalHost {
    let config = AuthConfig::new()
        .with_max_partition(MINUTE)
        .with_first_passkey_grant_ttl(MINUTE * 10)
        .with_status_probe_interval(MINUTE)
        .with_status_snapshot_max_age(MINUTE * 2)
        .with_external_login_flow_ttl(MINUTE * 5)
        .with_outbox_lease(MINUTE)
        .with_rp_iat_future_tolerance(MINUTE)
        .with_client_assertion_max_lifetime(MINUTE);
    let ports = HostPorts::new(
        FixedClock::new(NOW_MS),
        FixedRng::seeded(1),
        FixedHttp::new(Ok(200)),
        StubSecrets::new(Vec::new()),
        MemorySink::new(Ok(())),
        FixedAuthorizer::new(Ok(Decision::Deny)),
    );
    MinimalHost::new(&config, ports).expect("test config is valid")
}

fn rp_config() -> RpStubConfig {
    RpStubConfig {
        client_id: StubValue::test("client.test".to_owned()),
        public_host: StubValue::test("rp.example.test".to_owned()),
        jwks_uri: StubValue::test("https://rp.example.test/jwks".to_owned()),
        logout_receiver_uri: StubValue::test("https://rp.example.test/logout".to_owned()),
        jwks_max_age: StubValue::test(Duration::from_secs(1)),
        jwks_fetch_min_interval: StubValue::test(Duration::from_secs(2)),
        jwks_cache_max: StubValue::test(Duration::from_secs(3)),
        jwks_stale_max: StubValue::test(Duration::from_secs(6)),
        assertion_max_lifetime: StubValue::test(Duration::from_secs(300)),
        feed_fetch_min_interval: StubValue::test(Duration::from_secs(5)),
        heartbeat_loss_threshold: StubValue::test(Duration::from_secs(10)),
    }
}

fn record_text(running: &RunningHarness) -> String {
    let version = VersionInfo::new("0.0.0", REV, false, REV, "rustc 1.100.0").unwrap();
    running.run_record(version).unwrap().to_string()
}

#[test]
fn host_changes_record_from_not_started_to_started() {
    let without = Harness::start(HarnessConfig::new()).unwrap();
    assert!(record_text(&without).contains("component: Host not_started\n"));
    without.stop().unwrap();

    let component = HostComponent::new(minimal_host());
    let running = Harness::start(HarnessConfig::new().with(Box::new(component))).unwrap();
    assert_eq!(running.kinds(), vec![ComponentKind::Host]);
    assert!(!running.composition_record().entries[0].stub);
    assert!(record_text(&running).contains("component: Host started real\n"));
    running.stop().unwrap();
}

#[test]
fn handle_answers_only_while_running() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<HostHandle>();

    let component = HostComponent::new(minimal_host());
    let handle = component.handle();
    assert!(!handle.is_running());
    assert!(handle.with(|_| ()).is_none());

    let running = Harness::start(HarnessConfig::new().with(Box::new(component))).unwrap();
    assert_eq!(
        handle.with(|h| (h.state(), h.ports().clock().now_ms())),
        Some((HostState::Accepting, NOW_MS))
    );

    running.stop().unwrap();
    assert!(!handle.is_running());
    assert!(handle.with(|_| ()).is_none());
}

#[test]
fn registered_mock_plugin_is_visible_through_handle() {
    let id = PluginId::new("mock.test").unwrap();
    let outcome: Result<(), PluginError> = Ok(());
    let plugin = MockPlugin::oidc(
        id.clone(),
        AssertionIssuer::new("https://idp.example").unwrap(),
        ExternalSubject::new("subject.test").unwrap(),
        outcome,
    );
    let mut host = minimal_host();
    host.register_plugin(plugin).unwrap();

    let component = HostComponent::new(host);
    let handle = component.handle();
    let running = Harness::start(HarnessConfig::new().with(Box::new(component))).unwrap();
    assert_eq!(handle.with(|h| h.plugin(&id).is_some()), Some(true));
    running.stop().unwrap();
}

#[test]
fn host_runs_with_rp_stub_and_both_stop() {
    let host = HostComponent::new(minimal_host());
    let host_handle = host.handle();
    let rp = RpStubComponent::new(rp_config());
    let rp_handle = rp.handle();
    let running =
        Harness::start(HarnessConfig::new().with(Box::new(rp)).with(Box::new(host))).unwrap();
    assert_eq!(
        running.kinds(),
        vec![ComponentKind::Host, ComponentKind::RpStub]
    );
    running.stop().unwrap();
    assert!(!host_handle.is_running());
    assert!(!rp_handle.is_running());
}

#[test]
fn double_start_fails_and_keeps_running_host() {
    let mut component = HostComponent::new(minimal_host());
    let handle = component.handle();
    component.start().unwrap();
    let err = component.start().unwrap_err();
    assert_eq!(err.kind(), HarnessErrorKind::StartFailed);
    assert_eq!(err.component(), ComponentKind::Host);
    assert!(handle.is_running());
    component.stop().unwrap();
}

#[test]
fn stop_is_idempotent_and_restart_fails() {
    let mut component = HostComponent::new(minimal_host());
    component.stop().unwrap();
    component.start().unwrap();
    component.stop().unwrap();
    component.stop().unwrap();
    let err = component.start().unwrap_err();
    assert_eq!(err.kind(), HarnessErrorKind::StartFailed);
}

#[test]
fn already_started_host_is_rejected() {
    let mut host = minimal_host();
    host.start().unwrap();
    let mut component = HostComponent::new(host);
    let handle = component.handle();
    let err = component.start().unwrap_err();
    assert_eq!(err.kind(), HarnessErrorKind::StartFailed);
    assert!(!handle.is_running());
}

#[test]
fn debug_shows_running_flag_only() {
    let mut component = HostComponent::new(minimal_host());
    let handle = component.handle();
    assert_eq!(format!("{component:?}"), "HostComponent { running: false }");
    component.start().unwrap();
    assert_eq!(format!("{component:?}"), "HostComponent { running: true }");
    assert_eq!(format!("{handle:?}"), "HostHandle { running: true }");
    component.stop().unwrap();
}

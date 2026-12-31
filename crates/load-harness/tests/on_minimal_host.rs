//! TASK-716 (#7891): 結合試験のハーネスの上の `minimal-host` を並行に呼ぶ試験。
//!
//! 呼び出し元は試験ビルドだけ。Docker・ネットワークなしで、`make test` で流れる。
//! 測るのはメモリの保存先の認証の操作で、通信と DB を含まない。件数だけを見て、時間の値は判定も記録もしない。
//! 結果は〔仮想〕〔モック〕で、`LIB-4`〜`LIB-7` を確定にしない（`ACPT-7`）。区間名は仮置き。

use std::time::Duration;

use fandhe_auth_it_harness::{
    ComponentKind, Harness, HarnessConfig, HostComponent, HostHandle, RunningHarness,
};
use fandhe_auth_load_harness::{
    CallResult, ComponentConditions, ConditionComponent, IntervalName, LoadConfig, LoopModel,
    MeasurementConditions, StdMonotonicClock, TargetName, TargetRun, TargetSpec, run_target,
};
use fandhe_auth_minimal_host::{
    AuthConfig, Decision, FixedAuthorizer, FixedClock, FixedHttp, FixedRng, HostPorts, MemorySink,
    MinimalHost, SessionCall, SessionCallOutcome, SessionOperation, SessionStoreFailure,
    StubSecrets,
};

const MINUTE: Duration = Duration::from_secs(60);

fn minimal_host(seed: u64) -> MinimalHost {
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
        FixedClock::new(1_234_567),
        FixedRng::seeded(seed),
        FixedHttp::new(Ok(200)),
        StubSecrets::new(Vec::new()),
        MemorySink::new(Ok(())),
        FixedAuthorizer::new(Ok(Decision::Deny)),
    );
    MinimalHost::new(&config, ports).expect("test config is valid")
}

fn start() -> (HostHandle, RunningHarness, SessionCall) {
    let component = HostComponent::new(minimal_host(1));
    let handle = component.handle();
    let running = Harness::start(HarnessConfig::new().with(Box::new(component))).unwrap();
    let call = handle
        .with(|h| h.prepare_session_call())
        .expect("host is running")
        .unwrap();
    (handle, running, call)
}

fn load(handle: &HostHandle, call: &SessionCall) -> TargetRun {
    let spec = TargetSpec::new(
        TargetName::new("host_session_authenticate").unwrap(),
        IntervalName::new("host_session_authenticate").unwrap(),
    );
    let config = LoadConfig::new(4, 40, 4).unwrap();
    run_target(
        Box::new(StdMonotonicClock::new()),
        &spec,
        &config,
        || match handle.with(|h| h.authenticate_session_call(call)) {
            Some(SessionCallOutcome::Authenticated) => CallResult::Ok,
            Some(SessionCallOutcome::NotAuthenticated) => CallResult::Rejected,
            Some(SessionCallOutcome::Unavailable) | None => CallResult::Unavailable,
        },
    )
    .unwrap()
}

/// （成功・失敗・除外）の件数と、失敗の種類ごとの件数。
fn counts(r: &TargetRun) -> ((u64, u64, u64), Vec<(String, u64)>) {
    let s = &r.run.samples;
    let kinds = s
        .failure_kinds
        .iter()
        .map(|(k, n)| (k.as_str().to_owned(), *n))
        .collect();
    ((s.success, s.failure, s.excluded), kinds)
}

fn all_failed(kind: &str) -> ((u64, u64, u64), Vec<(String, u64)>) {
    ((0, 40, 4), vec![(kind.to_owned(), 40)])
}

#[test]
fn host_values_can_be_shared_across_workers() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<MinimalHost>();
    assert_send_sync::<HostHandle>();
    assert_send_sync::<SessionCall>();
}

#[test]
fn loads_session_authentication_on_minimal_host() {
    let (handle, running, call) = start();
    let r = load(&handle, &call);
    assert_eq!(counts(&r), ((40, 0, 4), Vec::new()));
    assert_eq!(r.run.samples.executed, 40);
    assert!((1..=4).contains(&r.run.samples.max_in_flight));
    running.stop().unwrap();
    assert_eq!(counts(&load(&handle, &call)), all_failed("unavailable"));
}

#[test]
fn every_trial_goes_through_the_store() {
    let (handle, running, call) = start();
    handle
        .with(|h| {
            h.store().fail_session_operation(
                SessionOperation::AuthenticateSession,
                SessionStoreFailure::Unknown,
            );
        })
        .unwrap();
    assert_eq!(counts(&load(&handle, &call)), all_failed("unavailable"));
    handle.with(|h| h.store().clear_session_failures()).unwrap();
    assert_eq!(counts(&load(&handle, &call)).0, (40, 0, 4));
    running.stop().unwrap();
}

#[test]
fn value_from_another_host_is_rejected() {
    let (handle, running, _) = start();
    let mut other = minimal_host(1_000);
    other.start().unwrap();
    let foreign = other.prepare_session_call().unwrap();
    assert_eq!(counts(&load(&handle, &foreign)), all_failed("rejected"));
    running.stop().unwrap();
}

#[test]
fn conditions_of_running_host_state_the_measured_scope() {
    let (_, running, _) = start();
    let started: Vec<(ConditionComponent, bool)> = running
        .composition_record()
        .entries
        .iter()
        .map(|e| {
            let kind = match e.kind {
                ComponentKind::Database => ConditionComponent::Database,
                ComponentKind::Host => ConditionComponent::Host,
                ComponentKind::RpStub => ConditionComponent::RpStub,
                ComponentKind::ConsoleStub => ConditionComponent::ConsoleStub,
            };
            (kind, e.stub)
        })
        .collect();
    let out = MeasurementConditions::detect(
        ComponentConditions::new(&started).unwrap(),
        LoopModel::Closed,
    )
    .unwrap()
    .to_string();
    assert!(out.contains("condition_component: Host started real "));
    assert_eq!(out.matches("note:").count(), 1);
    assert!(out.contains("network and database are not included\n"));
    assert!(!out.contains("stub results"));
    running.stop().unwrap();
}

//! TASK-716 (#7887): 注入した時計のずれが、起動中の最小の組込み先の判定に現れることの試験。
//! Docker・ネットワーク・sleep なし。保存先はメモリで、時刻と設定は試験の中だけの仮の値。
//! 結果は〔仮想〕〔モック〕で、`AVLB-31` を確定にしない（`ACPT-7`）。根拠: `HOST-1`・`AUDB-16`。

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fandhe_auth_it_harness::fault::{ClockSkewError, ClockSkewInjector};
use fandhe_auth_it_harness::record::UtcTimestamp;
use fandhe_auth_it_harness::{
    FaultTimeline, Harness, HarnessConfig, HostClock, HostComponent, HostHandle, RunningHarness,
};
use fandhe_auth_minimal_host::{
    AuthConfig, Decision, FixedAuthorizer, FixedHttp, FixedRng, HostPorts, MemorySink, MinimalHost,
    SessionCall, SessionCallOutcome, StubSecrets,
};

const BASE_SECS: u64 = 1_000_000;
const BASE_MS: i64 = 1_000_000_000;
const MINUTE: Duration = Duration::from_secs(60);

/// 基準の時計は秒の値を試験が動かせる固定の時計。
fn injector() -> (ClockSkewInjector, Arc<AtomicU64>) {
    let secs = Arc::new(AtomicU64::new(BASE_SECS));
    let read = Arc::clone(&secs);
    let inj = ClockSkewInjector::with_base_clock(move || {
        UNIX_EPOCH + Duration::from_secs(read.load(Ordering::SeqCst))
    });
    (inj, secs)
}

fn timeline() -> FaultTimeline {
    FaultTimeline::start(Instant::now(), SystemTime::now()).unwrap()
}

fn minimal_host(clock: &HostClock) -> MinimalHost {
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
        clock.port(),
        FixedRng::seeded(1),
        FixedHttp::new(Ok(200)),
        StubSecrets::new(Vec::new()),
        MemorySink::new(Ok(())),
        FixedAuthorizer::new(Ok(Decision::Deny)),
    );
    MinimalHost::new(&config, ports).expect("test config is valid")
}

fn start(clock: &HostClock) -> (RunningHarness, HostHandle) {
    let component = HostComponent::new(minimal_host(clock));
    let handle = component.handle();
    let running = Harness::start(HarnessConfig::new().with(Box::new(component))).unwrap();
    (running, handle)
}

fn prepare(clock: &HostClock, handle: &HostHandle) -> SessionCall {
    clock
        .judge(|| handle.with(|h| h.prepare_session_call().unwrap()))
        .unwrap()
        .unwrap()
}

fn authenticate(
    clock: &HostClock,
    handle: &HostHandle,
    call: &SessionCall,
) -> Result<Option<SessionCallOutcome>, ClockSkewError> {
    clock.judge(|| handle.with(|h| h.authenticate_session_call(call)))
}

fn now_ms(handle: &HostHandle) -> i64 {
    handle.with(|h| h.ports().clock().now()).unwrap()
}

fn idle_ms(handle: &HostHandle) -> i64 {
    let idle = handle
        .with(|h| h.config().config().session_idle_timeout())
        .unwrap();
    i64::try_from(idle.as_millis()).unwrap()
}

#[test]
fn audb16_skew_changes_session_judgement_of_running_host() {
    let (mut inj, _) = injector();
    let mut tl = timeline();
    let clock = HostClock::new(inj.clock());
    let (running, handle) = start(&clock);
    let call = prepare(&clock, &handle);
    let idle = idle_ms(&handle);
    let authenticated = Ok(Some(SessionCallOutcome::Authenticated));
    assert_eq!(authenticate(&clock, &handle, &call), authenticated);

    inj.apply(&mut tl, idle - 1).unwrap();
    assert_eq!(authenticate(&clock, &handle, &call), authenticated);
    // 段の変更は次の読み取りから反映される。
    inj.step(&mut tl, idle).unwrap();
    assert_eq!(
        authenticate(&clock, &handle, &call),
        Ok(Some(SessionCallOutcome::NotAuthenticated))
    );
    inj.release(&mut tl).unwrap();
    assert_eq!(authenticate(&clock, &handle, &call), authenticated);

    running.stop().unwrap();
    let at = UtcTimestamp::from_system_time(SystemTime::now()).unwrap();
    assert_eq!(inj.finish(tl, at).unwrap().unreleased_count(), 0);
}

#[test]
fn avlb31_skew_reaches_only_the_skewed_host() {
    let (mut inj, _) = injector();
    let (other_inj, _) = injector();
    let mut tl = timeline();
    let clock = HostClock::new(inj.clock());
    let other_clock = HostClock::new(other_inj.clock());
    let (running, handle) = start(&clock);
    let (other_running, other) = start(&other_clock);
    let call = prepare(&clock, &handle);
    let other_call = prepare(&other_clock, &other);

    inj.apply(&mut tl, idle_ms(&handle)).unwrap();
    assert_eq!(
        authenticate(&clock, &handle, &call),
        Ok(Some(SessionCallOutcome::NotAuthenticated))
    );
    assert_eq!(
        authenticate(&other_clock, &other, &other_call),
        Ok(Some(SessionCallOutcome::Authenticated))
    );
    // 負の向きも時刻に届く。
    inj.step(&mut tl, -1_500).unwrap();
    assert_eq!(now_ms(&handle), BASE_MS - 1_500);
    assert_eq!(now_ms(&other), BASE_MS);

    inj.release(&mut tl).unwrap();
    running.stop().unwrap();
    other_running.stop().unwrap();
}

#[test]
fn avlb31_negative_skew_delays_idle_expiry() {
    let (mut inj, secs) = injector();
    let mut tl = timeline();
    let clock = HostClock::new(inj.clock());
    let (running, handle) = start(&clock);
    let call = prepare(&clock, &handle);
    let idle = u64::try_from(idle_ms(&handle)).unwrap();
    assert_eq!(idle % 1_000, 0);
    let expired = Ok(Some(SessionCallOutcome::NotAuthenticated));

    secs.store(BASE_SECS + idle / 1_000, Ordering::SeqCst);
    assert_eq!(authenticate(&clock, &handle, &call), expired);
    // 遅れた時計の Host は、期限ちょうどのセッションをまだ受ける。
    inj.apply(&mut tl, -1).unwrap();
    assert_eq!(
        authenticate(&clock, &handle, &call),
        Ok(Some(SessionCallOutcome::Authenticated))
    );
    inj.release(&mut tl).unwrap();
    assert_eq!(authenticate(&clock, &handle, &call), expired);
    running.stop().unwrap();
}

#[test]
fn audb16_time_over_i64_millis_is_not_comparable() {
    let (mut inj, _) = injector();
    let mut tl = timeline();
    let clock = HostClock::new(inj.clock());
    let (running, handle) = start(&clock);
    let call = prepare(&clock, &handle);

    // `SystemTime` では表せるが、UTC ミリ秒の `i64` では表せない。
    inj.apply(&mut tl, i64::MAX).unwrap();
    assert_eq!(
        authenticate(&clock, &handle, &call),
        Err(ClockSkewError::OutOfRange)
    );
    inj.release(&mut tl).unwrap();
    running.stop().unwrap();
}

#[test]
fn audb16_time_before_epoch_is_not_comparable() {
    let (mut inj, secs) = injector();
    let mut tl = timeline();
    let clock = HostClock::new(inj.clock());
    let (running, handle) = start(&clock);
    let call = prepare(&clock, &handle);

    inj.apply(&mut tl, -500_000).unwrap();
    // 適用の後に基準の時計が後退し、読み取りが紀元より前になる。
    secs.store(1, Ordering::SeqCst);
    assert_eq!(
        authenticate(&clock, &handle, &call),
        Err(ClockSkewError::OutOfRange)
    );
    inj.release(&mut tl).unwrap();
    running.stop().unwrap();
}

#[test]
#[should_panic(expected = "unrelated failure")]
fn judge_propagates_unrelated_panic() {
    let (inj, _) = injector();
    let clock = HostClock::new(inj.clock());
    let _ = clock.judge(|| panic!("unrelated failure"));
}

#[test]
fn host_clock_debug_has_no_value_and_handle_is_send_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<HostHandle>();
    let (mut inj, _) = injector();
    let mut tl = timeline();
    inj.apply(&mut tl, 123_457).unwrap();
    let clock = HostClock::new(inj.clock());
    assert_eq!(format!("{clock:?}"), "HostClock { .. }");
}

//! 依存ポートの報告を束ねる枠の陽性対照と、落ちるべき形（`HOST-24`・`LIB-13`。〔モック〕で確定に数えない）。

use std::panic::{AssertUnwindSafe, catch_unwind};

use fandhe_auth_db_tests::mock::FixedClock;
use fandhe_auth_db_tests::suite::{self, HOST_PORTS, HostPortReports, Report};

use crate::block_on;
use crate::mock::{
    AuthorizerMode, ClockMode, HttpMode, PANIC_MARK, RngMode, SecretMode, SinkMode, TestAuthorizer,
    TestClock, TestHttp, TestRng, TestSecrets, TestSink,
};

fn clock(mode: ClockMode) -> Report {
    block_on(suite::clock_report("bundle", || TestClock::new(mode)))
}

fn rng(mode: RngMode) -> Report {
    block_on(suite::rng_report("bundle", || TestRng::new(mode)))
}

/// 正しい実装の報告を、6 ポートの分だけ作る。
fn sound() -> Vec<Report> {
    vec![
        block_on(suite::auth_event_sink_report("bundle", || {
            TestSink::new(SinkMode::Sound)
        })),
        block_on(suite::clock_report("bundle", || FixedClock::new(1_000))),
        block_on(suite::host_authorizer_report("bundle", || {
            TestAuthorizer::new(AuthorizerMode::Sound)
        })),
        block_on(suite::outbound_http_report("bundle", || {
            TestHttp::new(HttpMode::Sound)
        })),
        rng(RngMode::Sound),
        block_on(suite::secret_provider_report("bundle", || {
            TestSecrets::new(SecretMode::Sound)
        })),
    ]
}

fn bundle(reports: impl IntoIterator<Item = Report>) -> HostPortReports {
    reports
        .into_iter()
        .fold(HostPortReports::new(), HostPortReports::with)
}

/// 束が失敗することを確かめ、失敗の文言を返す。
fn failure_of(bundle: &HostPortReports) -> String {
    let caught = catch_unwind(AssertUnwindSafe(|| bundle.assert_clean()));
    let panic = caught.expect_err("the bundle passed");
    panic
        .downcast_ref::<String>()
        .cloned()
        .expect("panic message")
}

#[test]
fn host24_bundle_of_every_sound_port_passes() {
    let reports = sound();
    let executed: usize = reports.iter().map(Report::executed).sum();
    let all = bundle(reports);
    all.assert_clean();
    assert!(all.missing().is_empty());
    assert!(executed > 0);
    assert_eq!(all.executed(), executed);
    assert_eq!(all.failed(), 0);
}

#[test]
fn host24_bundle_without_reports_fails_for_every_port() {
    let none = HostPortReports::new();
    assert_eq!(none.missing(), HOST_PORTS);
    let message = failure_of(&none);
    for port in HOST_PORTS {
        assert!(message.contains(port), "{port}");
    }
}

#[test]
fn host24_bundle_missing_one_port_names_only_that_port() {
    let reports = sound();
    for port in HOST_PORTS {
        let partial = bundle(reports.iter().filter(|r| r.contract() != *port).cloned());
        assert_eq!(partial.missing(), [*port]);
        assert_eq!(
            failure_of(&partial),
            format!("host port contracts failed: missing ports: [\"{port}\"]")
        );
    }
}

#[test]
fn host24_bundle_with_one_broken_port_names_the_contract_and_case() {
    let reports = sound();
    let others = reports.into_iter().filter(|r| r.contract() != "clock");
    let broken = bundle(others).with(clock(ClockMode::Rewinding));
    assert!(broken.missing().is_empty());
    assert!(broken.failed() > 0);
    let message = failure_of(&broken);
    assert!(message.contains("contract clock failed"));
    assert!(message.contains("HOST-1/non-decreasing"));
    assert!(!message.contains("contract rng failed"));
}

#[test]
fn host24_bundle_reports_every_broken_port_at_once() {
    let message = failure_of(&bundle([
        clock(ClockMode::Rewinding),
        rng(RngMode::Constant),
    ]));
    for expected in [
        "contract clock failed",
        "contract rng failed",
        "missing ports",
    ] {
        assert!(message.contains(expected), "{expected}");
    }
}

#[test]
fn host24_bundle_requires_every_report_of_the_same_port_to_pass() {
    let mixed = bundle(sound()).with(clock(ClockMode::Rewinding));
    assert!(mixed.missing().is_empty());
    assert!(failure_of(&mixed).contains("contract clock failed"));
}

#[test]
fn host24_bundle_failure_message_hides_secrets_ids_urls_and_panics() {
    let message = failure_of(&bundle([
        block_on(suite::auth_event_sink_report("bundle", || {
            TestSink::new(SinkMode::Panics)
        })),
        clock(ClockMode::Panics),
        block_on(suite::host_authorizer_report("bundle", || {
            TestAuthorizer::new(AuthorizerMode::Panics)
        })),
        block_on(suite::outbound_http_report("bundle", || {
            TestHttp::new(HttpMode::Panics)
        })),
        rng(RngMode::Panics),
        block_on(suite::secret_provider_report("bundle", || {
            TestSecrets::new(SecretMode::PanicOnCall)
        })),
    ]));
    for hidden in [PANIC_MARK, "val-", "conn-", "://", "dummy"] {
        assert!(!message.contains(hidden), "{hidden}");
    }
}

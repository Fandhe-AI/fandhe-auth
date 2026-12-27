//! 依存ポートの契約テストの陽性対照と、壊した実装の検知（`HOST-24`・`LIB-13`。〔モック〕で確定に数えない）。
//!
//! 変異は公開しない。網羅の一覧はここでは作らない。

mod mock;

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::external_login::ConnectionId;
use fandhe_auth_core::secret_provider::{SecretError, SecretProvider};
use fandhe_auth_db_tests::mock::{FixedClock, FixedSecrets};
use fandhe_auth_db_tests::suite::{self, Report};
use fandhe_auth_secret::SecretString;

use mock::{
    AuthorizerMode, ClockMode, HttpMode, PANIC_MARK, RngMode, SecretMode, TestAuthorizer,
    TestClock, TestHttp, TestRng, TestSecrets,
};

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

/// 不合格のケースが `expected` のとおりで、理由に目印・秘密値・接続 ID・URL が出ない。
fn expect_failed(report: &Report, expected: &[&str], mode: &str) {
    assert!(report.executed() > 0, "{mode}");
    let outcomes = report.tables().iter().flat_map(|(_, run)| run.outcomes());
    let failed: BTreeSet<&str> = outcomes
        .clone()
        .filter(|o| o.failure().is_some())
        .map(|o| o.id())
        .collect();
    assert_eq!(failed, expected.iter().copied().collect(), "{mode}");
    for reason in outcomes.filter_map(|o| o.failure()) {
        for hidden in [PANIC_MARK, "val-", "conn-", "://", "dummy"] {
            assert!(!reason.contains(hidden), "{mode}");
        }
    }
}

#[test]
fn host1_clock_contract_passes_and_detects() {
    block_on(suite::clock("fixed", || FixedClock::new(1_700_000_000_123)));
    block_on(suite::clock("ticking", || {
        TestClock::new(ClockMode::Ticking)
    }));
    let all = ["HOST-1/non-decreasing", "HOST-25/non-decreasing-concurrent"];
    for (mode, expected) in [
        (ClockMode::Rewinding, &all[..]),
        (ClockMode::PerThread, &all[1..]),
        (ClockMode::Panics, &all[..]),
    ] {
        let report = block_on(suite::clock_report("mutant", || TestClock::new(mode)));
        expect_failed(&report, expected, &format!("{mode:?}"));
    }
}

#[test]
fn host2_rng_contract_passes_and_detects() {
    block_on(suite::rng("fixed", || TestRng::new(RngMode::Sound)));
    let fill = "HOST-2/fills-whole-buffer";
    let concurrent = "HOST-25/unique-concurrent";
    let timeout = "HOST-24/timeout";
    for (mode, expected) in [
        (RngMode::Constant, &[fill, concurrent][..]),
        (RngMode::PerThreadSeed, &[concurrent][..]),
        (RngMode::Panics, &[fill, concurrent][..]),
        (RngMode::ExpiryIsSuccess, &[timeout][..]),
        (RngMode::ExpiryIsOtherKind, &[timeout][..]),
    ] {
        let report = block_on(suite::rng_report("mutant", || TestRng::new(mode)));
        expect_failed(&report, expected, &format!("{mode:?}"));
    }
}

#[test]
fn host24_secret_provider_contract_passes_and_detects() {
    for mode in [SecretMode::Sound, SecretMode::SoundLazy] {
        block_on(suite::secret_provider("sound", || TestSecrets::new(mode)));
    }
    let own = "HOST-3/own-secret";
    let unknown = "HOST-3/unregistered-and-empty";
    let kinds = "HOST-5/failure-kinds";
    let silent = "HOST-24/no-response";
    let rotation = "HOST-6/rotation";
    let concurrent = "HOST-25/concurrent";
    let all = [own, unknown, kinds, silent, rotation, concurrent];
    for (mode, expected) in [
        (
            SecretMode::FirstSecret,
            &[own, kinds, silent, rotation, concurrent][..],
        ),
        (SecretMode::AcceptUnknown, &[unknown][..]),
        (SecretMode::UnknownIsUnavailable, &[unknown][..]),
        (SecretMode::AcceptEmpty, &[unknown][..]),
        (SecretMode::CollapseKinds, &[kinds, silent][..]),
        (SecretMode::HideFailure, &[kinds, rotation][..]),
        (SecretMode::NoResponseIsOk, &[silent][..]),
        (SecretMode::Hangs, &[silent][..]),
        (SecretMode::CacheFirst, &[kinds, silent, rotation][..]),
        (SecretMode::SharedSlot, &[concurrent][..]),
        (SecretMode::SpreadFailure, &[kinds, silent, rotation][..]),
        (SecretMode::PanicOnCall, &all[..]),
        (SecretMode::PanicOnPoll, &all[..]),
    ] {
        let report = block_on(suite::secret_provider_report("mutant", || {
            TestSecrets::new(mode)
        }));
        expect_failed(&report, expected, &format!("{mode:?}"));
    }
}

#[test]
fn host14_host15_authorizer_contract_passes_and_detects() {
    block_on(suite::host_authorizer("sound", || {
        TestAuthorizer::new(AuthorizerMode::Sound)
    }));
    let decision = "HOST-14/decision";
    let kinds = "HOST-15/failure-kinds";
    let silent = "HOST-24/no-response";
    let all = [decision, kinds, silent];
    for (mode, expected) in [
        (AuthorizerMode::AllowOnFailure, &[kinds][..]),
        (AuthorizerMode::AllowOnNoResponse, &[silent][..]),
        (AuthorizerMode::Hangs, &[silent][..]),
        (AuthorizerMode::KeepAllow, &all[..]),
        (AuthorizerMode::CollapseKinds, &[kinds, silent][..]),
        (AuthorizerMode::Panics, &all[..]),
    ] {
        let report = block_on(suite::host_authorizer_report("mutant", || {
            TestAuthorizer::new(mode)
        }));
        expect_failed(&report, expected, &format!("{mode:?}"));
    }
}

#[test]
fn host7_host8_outbound_contract_passes_and_detects() {
    block_on(suite::outbound_http("sound", || {
        TestHttp::new(HttpMode::Sound)
    }));
    let resolved = "HOST-8/resolved-addresses";
    let rebinding = "HOST-8/rebinding";
    let retry = "HOST-8/retry";
    let kinds = "HOST-7/failure-kinds";
    let silent = "HOST-24/no-response";
    let redirect = "HOST-7/redirect";
    let all = [resolved, rebinding, retry, kinds, silent, redirect];
    for (mode, expected) in [
        (HttpMode::NoCheck, &[resolved, rebinding, retry][..]),
        (HttpMode::FirstOnly, &[resolved, retry][..]),
        (HttpMode::Ipv4Only, &[resolved][..]),
        (HttpMode::StdPredicates, &[resolved][..]),
        (HttpMode::ResolveAgain, &[rebinding, retry][..]),
        (HttpMode::RetryNoCheck, &[retry][..]),
        (HttpMode::LaterSendNoCheck, &[rebinding][..]),
        (HttpMode::FollowRedirect, &[redirect][..]),
        (HttpMode::RedirectAsError, &[redirect][..]),
        (HttpMode::CollapseKinds, &[kinds][..]),
        (HttpMode::FailureIsOk, &[retry, kinds][..]),
        (HttpMode::Hangs, &[silent][..]),
        (HttpMode::NoResponseIsOk, &[silent][..]),
        (HttpMode::SpreadFailure, &[kinds][..]),
        (HttpMode::Panics, &all[..]),
    ] {
        let report = block_on(suite::outbound_http_report("mutant", || {
            TestHttp::new(mode)
        }));
        expect_failed(&report, expected, &format!("{mode:?}"));
    }
}

#[test]
fn host3_fixed_secrets_mock_returns_only_registered_nonempty() {
    let id = |v: &str| ConnectionId::new(v).unwrap();
    let mock = FixedSecrets::new(vec![
        (id("a"), SecretString::new(format!("val-{}", 1))),
        (id("e"), SecretString::new(String::new())),
    ]);
    let got = block_on(mock.connection_secrets(&id("a"))).unwrap();
    assert_eq!(got.connection_id(), &id("a"));
    for conn in ["e", "z"] {
        let got = block_on(mock.connection_secrets(&id(conn)));
        assert_eq!(got.err(), Some(SecretError::Missing));
    }
}

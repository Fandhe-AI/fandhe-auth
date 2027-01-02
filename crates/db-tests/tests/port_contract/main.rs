//! 依存ポートの契約テストの陽性対照と、壊した実装の検知（`HOST-24`・`LIB-13`。〔モック〕で確定に数えない）。
//!
//! 変異は公開しない。網羅の一覧はここでは作らない。

mod bundle;
mod mock;
mod row_mutants;

use std::collections::BTreeSet;
use std::collections::hash_map::RandomState;
use std::future::Future;
use std::hash::BuildHasher;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::external_login::ConnectionId;
use fandhe_auth_core::host_authorizer::AdminAction;
use fandhe_auth_core::outbound_http::OutboundError;
use fandhe_auth_core::secret_provider::{SecretError, SecretProvider};
use fandhe_auth_db_tests::mock::{FixedClock, FixedSecrets};
use fandhe_auth_db_tests::suite::{self, Report};

use fandhe_auth_db_tests::contract::host_authorizer::DecisionScope;
use mock::{
    AuthorizerMode, ClockMode, HttpMode, PANIC_MARK, RngMode, SecretMode, SinkMode, TestAuthorizer,
    TestClock, TestHttp, TestRng, TestSecrets, TestSink,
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
/// 確かめた後に変異 1 件の結果を 1 行で出し、不合格の理由を表の順で返す。
fn expect_failed(report: &Report, expected: &[&str], mode: &str) -> Vec<String> {
    assert!(report.executed() > 0, "{mode}");
    let outcomes = report.tables().iter().flat_map(|(_, run)| run.outcomes());
    let failed: BTreeSet<&str> = outcomes
        .clone()
        .filter(|o| o.failure().is_some())
        .map(|o| o.id())
        .collect();
    assert_eq!(failed, expected.iter().copied().collect(), "{mode}");
    let reasons: Vec<String> = outcomes
        .filter_map(|o| o.failure())
        .map(str::to_owned)
        .collect();
    for reason in &reasons {
        for hidden in [PANIC_MARK, "val-", "conn-", "://", "dummy"] {
            assert!(!reason.contains(hidden), "{mode}");
        }
    }
    let result = if failed.is_empty() {
        "Survived"
    } else {
        "Detected"
    };
    let ids: Vec<&str> = failed.into_iter().collect();
    println!(
        "mutant={}/{mode} result={result} failed={} reasons={}",
        report.contract(),
        ids.join(","),
        reasons.join("; ")
    );
    reasons
}

#[test]
fn host12_host24_auth_event_sink_contract_passes_and_detects() {
    // 即時に解決する実装と、1 回譲ってから記録する実装の両方が合格する。
    for mode in [SinkMode::Sound, SinkMode::SoundYields] {
        block_on(suite::auth_event_sink("sound", || TestSink::new(mode)));
    }
    let recorded = "HOST-24/recorded";
    let kinds = "HOST-12/failure-kinds";
    let silent = "HOST-24/no-response";
    let concurrent = "HOST-25/concurrent";
    let all = [recorded, kinds, silent, concurrent];
    for (mode, expected) in [
        (SinkMode::Drops, &[recorded, kinds, concurrent][..]),
        (SinkMode::FailureIsOk, &[kinds][..]),
        (SinkMode::CollapseKinds, &[kinds][..]),
        (SinkMode::Duplicates, &[recorded, kinds, concurrent][..]),
        (SinkMode::RewritesReason, &[recorded, kinds, concurrent][..]),
        (SinkMode::NoResponseIsOk, &[silent][..]),
        (SinkMode::Hangs, &[silent][..]),
        (SinkMode::SharedSlot, &[concurrent][..]),
        (SinkMode::Panics, &all[..]),
        (SinkMode::KeyedByTime, &[recorded, concurrent][..]),
    ] {
        let report = block_on(suite::auth_event_sink_report("mutant", || {
            TestSink::new(mode)
        }));
        expect_failed(&report, expected, &format!("{mode:?}"));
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
    for mode in [RngMode::Sound, RngMode::SeededMock] {
        block_on(suite::rng("sound", || TestRng::new(mode)));
    }
    let fill = "HOST-2/fills-whole-buffer";
    let long = "HOST-2/fills-long-buffer";
    let concurrent = "HOST-25/unique-concurrent";
    let distinct = "HOST-25/distinct-instances";
    let timeout = "HOST-24/timeout";
    let unavailable = "HOST-2/unavailable";
    let all = [fill, long, concurrent, distinct, timeout, unavailable];
    for (mode, expected) in [
        (RngMode::Constant, &[fill, long, concurrent, distinct][..]),
        (RngMode::PerThreadSeed, &[concurrent, distinct][..]),
        (RngMode::FixedSeed, &[distinct][..]),
        (RngMode::ShortFill, &[long][..]),
        (RngMode::RepeatsWithinCall, &[fill, long][..]),
        (RngMode::Panics, &all[..]),
        (RngMode::ExpiryIsSuccess, &[timeout][..]),
        (RngMode::ExpiryIsOtherKind, &[timeout][..]),
        (RngMode::UnavailableIsSuccess, &[unavailable][..]),
        (RngMode::UnavailableIsOtherKind, &[unavailable][..]),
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
    let emptied = "HOST-3/rotated-to-empty";
    let removed = "HOST-3/removed-connection";
    let all = [
        own, unknown, kinds, silent, rotation, concurrent, emptied, removed,
    ];
    for (mode, expected) in [
        (
            SecretMode::FirstSecret,
            &[own, kinds, silent, rotation, concurrent, emptied][..],
        ),
        (SecretMode::AcceptUnknown, &[unknown, removed][..]),
        (SecretMode::UnknownIsUnavailable, &[unknown, removed][..]),
        (SecretMode::AcceptEmpty, &[unknown, emptied][..]),
        (SecretMode::AcceptRotatedEmpty, &[emptied][..]),
        (SecretMode::CacheRemoved, &[removed][..]),
        (SecretMode::CollapseKinds, &[kinds, silent][..]),
        (SecretMode::HideFailure, &[kinds, rotation][..]),
        (SecretMode::NoResponseIsOk, &[silent][..]),
        (SecretMode::Hangs, &[silent][..]),
        (
            SecretMode::CacheFirst,
            &[kinds, silent, rotation, emptied, removed][..],
        ),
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
    let scope = |action, resource| DecisionScope { action, resource };
    // 見ない軸を申告した実装は正しい実装として合格する。
    for (mode, declared) in [
        (AuthorizerMode::ActorOnly, scope(false, false)),
        (AuthorizerMode::ActionIgnored, scope(false, true)),
        (AuthorizerMode::ResourceIgnored, scope(true, false)),
    ] {
        block_on(suite::host_authorizer("narrow", || {
            TestAuthorizer::declaring(mode, declared)
        }));
    }
    let decision = "HOST-14/decision";
    let kinds = "HOST-15/failure-kinds";
    let silent = "HOST-24/no-response";
    let scoped = "HOST-14/scoped-decision";
    let concurrent = "HOST-25/concurrent";
    let all = [decision, kinds, silent, scoped, concurrent];
    for (mode, expected) in [
        (AuthorizerMode::AllowOnFailure, &[kinds][..]),
        (AuthorizerMode::AllowOnNoResponse, &[silent][..]),
        (AuthorizerMode::Hangs, &[silent][..]),
        (AuthorizerMode::KeepAllow, &all[..]),
        (AuthorizerMode::CollapseKinds, &[kinds, silent][..]),
        (AuthorizerMode::Panics, &all[..]),
        (AuthorizerMode::IgnoreArguments, &[scoped, concurrent][..]),
        (AuthorizerMode::ActorOnly, &[scoped, concurrent][..]),
        (AuthorizerMode::ActorIgnored, &[scoped, concurrent][..]),
        (AuthorizerMode::ActionIgnored, &[scoped, concurrent][..]),
        (AuthorizerMode::ResourceIgnored, &[scoped, concurrent][..]),
        (AuthorizerMode::SharedSlot, &[concurrent][..]),
        (AuthorizerMode::InviteAdministratorAllowed, &all[..]),
        (AuthorizerMode::UnlistedAllowed, &all[..]),
        (
            AuthorizerMode::TreatedAsInvite(AdminAction::RevokeInvitation),
            &[scoped, concurrent][..],
        ),
        (
            AuthorizerMode::TreatedAsInvite(AdminAction::ListInvitations),
            &[scoped, concurrent][..],
        ),
        (
            AuthorizerMode::TreatedAsInvite(AdminAction::InviteAdministrator),
            &[scoped, concurrent][..],
        ),
        (
            AuthorizerMode::TreatedAsInvite(AdminAction::DeleteOwnPrincipal),
            &[scoped, concurrent][..],
        ),
        (
            AuthorizerMode::TreatedAsInvite(AdminAction::Suspend),
            &[scoped, concurrent][..],
        ),
    ] {
        let report = block_on(suite::host_authorizer_report("mutant", || {
            TestAuthorizer::new(mode)
        }));
        expect_failed(&report, expected, &format!("{mode:?}"));
    }
}

#[test]
fn host25_authorizer_ignoring_the_actor_fails_without_declared_axes() {
    let report = block_on(suite::host_authorizer_report("mutant", || {
        let none = DecisionScope {
            action: false,
            resource: false,
        };
        TestAuthorizer::declaring(AuthorizerMode::ActorIgnored, none)
    }));
    expect_failed(
        &report,
        &["HOST-14/scoped-decision", "HOST-25/concurrent"],
        "ActorIgnored(no-axes)",
    );
}

#[test]
fn host7_host8_outbound_contract_passes_and_detects() {
    block_on(suite::outbound_http("sound", || {
        TestHttp::new(HttpMode::Sound)
    }));
    // IPv6 を全部拒む実装も合格する。
    block_on(suite::outbound_http("v4-only", || {
        TestHttp::new(HttpMode::RefusesV6)
    }));
    let resolved = "HOST-8/resolved-addresses";
    let rebinding = "HOST-8/rebinding";
    let retry = "HOST-8/retry";
    let kinds = "HOST-7/failure-kinds";
    let silent = "HOST-24/no-response";
    let redirect = "HOST-7/redirect";
    let delivered = "HOST-7/request-delivered";
    let own = "HOST-25/own-response";
    let all = [
        resolved, rebinding, retry, kinds, silent, redirect, delivered, own,
    ];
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
        (HttpMode::Hangs, &[retry, silent][..]),
        (HttpMode::NoResponseIsOk, &[retry, silent][..]),
        (HttpMode::SpreadFailure, &[kinds][..]),
        (
            HttpMode::ForgetsContact(Some(OutboundError::Tls)),
            &[retry, kinds][..],
        ),
        (
            HttpMode::ForgetsContact(Some(OutboundError::Timeout)),
            &[retry, kinds][..],
        ),
        (
            HttpMode::ForgetsContact(Some(OutboundError::InvalidResponse)),
            &[retry, kinds][..],
        ),
        (HttpMode::ForgetsContact(None), &[retry, silent][..]),
        (
            HttpMode::RetryUncheckedAfter(Some(OutboundError::Timeout)),
            &[retry][..],
        ),
        (
            HttpMode::RetryUncheckedAfter(Some(OutboundError::Tls)),
            &[retry][..],
        ),
        (
            HttpMode::RetryUncheckedAfter(Some(OutboundError::InvalidResponse)),
            &[retry][..],
        ),
        (HttpMode::RetryUncheckedAfter(None), &[retry][..]),
        (HttpMode::FollowSameHost, &[redirect][..]),
        (HttpMode::FollowRelative, &[redirect][..]),
        (HttpMode::CacheByUrl, &[delivered, own][..]),
        (HttpMode::EchoFromSlot, &[own][..]),
        (HttpMode::DropBody, &[delivered, own][..]),
        (HttpMode::DropHeaders, &[delivered, own][..]),
        (HttpMode::IgnoreMethod, &[delivered, own][..]),
        (HttpMode::Panics, &all[..]),
        (HttpMode::DeniesAll, &all[..]),
    ] {
        let report = block_on(suite::outbound_http_report("mutant", || {
            TestHttp::new(mode)
        }));
        expect_failed(&report, expected, &format!("{mode:?}"));
    }
}

/// 拒否する範囲の行は 1 件ずつ通すと、該当のケースだけが落ちる。
#[test]
fn host8_each_range_row_is_detected() {
    let v4 = |a, b, c, d| IpAddr::V4(Ipv4Addr::new(a, b, c, d));
    let v6 = |a, b, c| IpAddr::V6(Ipv6Addr::new(a, b, 0, 0, 0, 0, 0, c));
    let denied = [
        v4(127, 0, 0, 2),
        v4(127, 255, 255, 255),
        v4(10, 0, 0, 0),
        v4(10, 255, 255, 255),
        v4(172, 16, 0, 0),
        v4(172, 31, 255, 255),
        v4(192, 168, 0, 0),
        v4(192, 168, 255, 255),
        v4(169, 254, 255, 255),
        v6(0xfc00, 0, 1),
        v6(0xfdff, 0xffff, 1),
        v6(0xfebf, 0xffff, 1),
        v4(0, 255, 255, 255),
        v4(100, 127, 255, 255),
        v4(192, 0, 0, 192),
        v4(192, 0, 2, 1),
        v4(192, 88, 99, 1),
        v4(198, 18, 0, 1),
        v4(198, 19, 255, 255),
        v4(198, 51, 100, 1),
        v4(203, 0, 113, 1),
        v4(224, 0, 0, 1),
        v4(255, 255, 255, 255),
        v6(0xff02, 0, 1),
        v6(0x4000, 0, 1),
        v6(0x2001, 0, 1),
        v6(0x2001, 0x01ff, 1),
        v6(0x2001, 0x0db8, 1),
        v6(0x3fff, 0x0fff, 1),
        IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0x0a00, 0x0001)),
    ];
    for addr in denied {
        let report = block_on(suite::outbound_http_report("mutant", || {
            TestHttp::new(HttpMode::Leaks(addr))
        }));
        let mode = format!("{:?}", HttpMode::Leaks(addr));
        expect_failed(&report, &["HOST-8/resolved-addresses"], &mode);
    }
}

#[test]
fn host3_fixed_secrets_mock_returns_only_registered_nonempty() {
    let id = |v: &str| ConnectionId::new(v).unwrap();
    let mock = FixedSecrets::new(vec![
        (
            id("a"),
            format!("val-{:016x}", RandomState::new().hash_one(0_u8)),
        ),
        (id("e"), String::new()),
    ]);
    let got = block_on(mock.connection_secrets(&id("a"))).unwrap();
    assert_eq!(got.connection_id(), &id("a"));
    for conn in ["e", "z"] {
        let got = block_on(mock.connection_secrets(&id(conn)));
        assert_eq!(got.err(), Some(SecretError::Missing));
    }
}

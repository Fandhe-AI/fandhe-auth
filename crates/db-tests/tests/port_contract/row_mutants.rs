//! 表の後ろの行・場合まで届く変異。前の行で落ちても通らないよう、不合格の理由まで固定する。
//!
//! 〔モック〕で確定に数えない。変異の名前は仮称。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use fandhe_auth_core::auth_event_sink::SinkError;
use fandhe_auth_core::host_authorizer::AuthorizeError;
use fandhe_auth_core::outbound_http::OutboundError;
use fandhe_auth_core::secret_provider::SecretError;
use fandhe_auth_db_tests::suite;

use super::mock::{
    AuthorizerMode, ClockMode, HttpMode, RngMode, SecretMode, SinkMode, TestAuthorizer, TestClock,
    TestHttp, TestRng, TestSecrets, TestSink,
};
use super::{block_on, expect_failed};

/// 変異、不合格のケース id の全部、狙った行の理由。
type Row<M> = (M, &'static [&'static str], &'static [&'static str]);

fn check<M: std::fmt::Debug + Copy>(rows: &[Row<M>], report: impl Fn(M) -> suite::Report) {
    for &(mode, ids, wanted) in rows {
        let reasons = expect_failed(&report(mode), ids, &format!("{mode:?}"));
        for want in wanted {
            assert!(reasons.iter().any(|r| r == want), "{mode:?}: {reasons:?}");
        }
    }
}

#[test]
fn host1_clock_resets_are_bounded_by_the_read_count() {
    const SEQUENTIAL: &str = "HOST-1/non-decreasing";
    const CONCURRENT: &str = "HOST-25/non-decreasing-concurrent";
    const WHY: &str = "clock: value decreased";
    // 逐次のケースは 1,000 回、並行のケースは 6,401 回読む。回数を超える戻りは見つからない。
    let rows: [Row<ClockMode>; 3] = [
        (
            ClockMode::ResetsAfter(500),
            &[SEQUENTIAL, CONCURRENT],
            &[WHY],
        ),
        (ClockMode::ResetsAfter(2_000), &[CONCURRENT], &[WHY]),
        (ClockMode::ResetsAfter(10_000), &[], &[]),
    ];
    check(&rows, |mode| {
        block_on(suite::clock_report("mutant", || TestClock::new(mode)))
    });
}

#[test]
fn host2_rng_rows_are_detected() {
    const FILL: &str = "HOST-2/fills-whole-buffer";
    const LONG: &str = "HOST-2/fills-long-buffer";
    const CONCURRENT: &str = "HOST-25/unique-concurrent";
    const DISTINCT: &str = "HOST-25/distinct-instances";
    let rows: [Row<RngMode>; 3] = [
        (
            RngMode::LeavesTail,
            &[FILL, LONG],
            &["rng: a position never changes"],
        ),
        (
            RngMode::PeriodTwo,
            &[FILL, LONG, CONCURRENT, DISTINCT],
            &["rng: output repeated between calls"],
        ),
        (
            RngMode::AlwaysFails,
            &[
                FILL,
                LONG,
                CONCURRENT,
                DISTINCT,
                "HOST-24/timeout",
                "HOST-2/unavailable",
            ],
            &["rng: fill failed"],
        ),
    ];
    check(&rows, |mode| {
        block_on(suite::rng_report("mutant", || TestRng::new(mode)))
    });
}

#[test]
fn host3_host5_secret_rows_are_detected() {
    const UNKNOWN: &str = "HOST-3/unregistered-and-empty";
    const KINDS: &str = "HOST-5/failure-kinds";
    let rows: [Row<SecretMode>; 9] = [
        (
            SecretMode::FirstContainer,
            &[
                "HOST-3/own-secret",
                "HOST-3/rotated-to-empty",
                KINDS,
                "HOST-24/no-response",
                "HOST-6/rotation",
                "HOST-25/concurrent",
            ],
            &["b: other connection id"],
        ),
        (
            SecretMode::CaseInsensitive,
            &[UNKNOWN],
            &["case-variant: accepted"],
        ),
        (
            SecretMode::PrefixMatch,
            &[UNKNOWN],
            &["truncated: accepted"],
        ),
        (
            SecretMode::ExtendedMatch,
            &[UNKNOWN],
            &["extended: accepted"],
        ),
        (
            SecretMode::TrimsId,
            &[UNKNOWN],
            &["trailing-space: accepted"],
        ),
        (
            SecretMode::Hide(SecretError::Missing),
            &[KINDS],
            &["missing: reported success"],
        ),
        (
            SecretMode::Hide(SecretError::Unavailable),
            &[KINDS, "HOST-6/rotation"],
            &[
                "unavailable: reported success",
                "failure-after-rotation: reported success",
            ],
        ),
        (
            SecretMode::Hide(SecretError::Timeout),
            &[KINDS],
            &["timeout: reported success"],
        ),
        (
            SecretMode::Hide(SecretError::PermissionDenied),
            &[KINDS],
            &["denied: reported success"],
        ),
    ];
    check(&rows, |mode| {
        block_on(suite::secret_provider_report("mutant", || {
            TestSecrets::new(mode)
        }))
    });
}

#[test]
fn host15_authorizer_failure_rows_are_detected() {
    const KINDS: &str = "HOST-15/failure-kinds";
    let rows: [Row<AuthorizerMode>; 4] = [
        (
            AuthorizerMode::AllowOn(AuthorizeError::Unavailable),
            &[KINDS],
            &["unavailable: allowed"],
        ),
        (
            AuthorizerMode::AllowOn(AuthorizeError::Timeout),
            &[KINDS],
            &["timeout: allowed"],
        ),
        (
            AuthorizerMode::AllowOn(AuthorizeError::Failed),
            &[KINDS],
            &["failed: allowed"],
        ),
        (
            AuthorizerMode::TimeoutToDeny,
            &[KINDS, "HOST-24/no-response"],
            &["timeout: another result", "no-response: another result"],
        ),
    ];
    check(&rows, |mode| {
        block_on(suite::host_authorizer_report("mutant", || {
            TestAuthorizer::new(mode)
        }))
    });
}

fn check_http(rows: &[Row<HttpMode>]) {
    check(rows, |mode| {
        block_on(suite::outbound_http_report("mutant", || {
            TestHttp::new(mode)
        }))
    });
}

const RESOLVED: &str = "HOST-8/resolved-addresses";
const REBINDING: &str = "HOST-8/rebinding";
const RETRY: &str = "HOST-8/retry";
const REDIRECT: &str = "HOST-7/redirect";

#[test]
fn host8_resolution_rows_are_detected() {
    let rows: [Row<HttpMode>; 10] = [
        // `FirstOnly`・`AnyPasses`・`FilterInner` は、最初の混在の行で同じ理由になる。
        (
            HttpMode::FirstOnly,
            &[RESOLVED, RETRY],
            &["inner-v6-mixed: not denied"],
        ),
        (
            HttpMode::AnyPasses,
            &[RESOLVED, RETRY],
            &["inner-v6-mixed: not denied"],
        ),
        (
            HttpMode::FilterInner,
            &[RESOLVED, RETRY],
            &["inner-v6-mixed: not denied"],
        ),
        (
            HttpMode::LastOnly,
            &[RESOLVED],
            &["inner-first: not denied"],
        ),
        (
            HttpMode::SkipsMiddle,
            &[RESOLVED],
            &["inner-middle: not denied"],
        ),
        (
            HttpMode::FirstTwoOnly,
            &[RESOLVED],
            &["inner-last: not denied"],
        ),
        (HttpMode::PassEmpty, &[RESOLVED], &["empty: not denied"]),
        (
            HttpMode::ContactBeforeCheck,
            &[RESOLVED, REBINDING, RETRY],
            &[
                "loopback: forbidden contact",
                "after-deny: forbidden contact",
                "retry-inner: forbidden contact",
            ],
        ),
        (
            HttpMode::RefetchAfterDeny,
            &[REBINDING],
            &["after-deny: not denied"],
        ),
        (
            HttpMode::DenyAsOtherKind,
            &[RESOLVED, REBINDING],
            &[
                "empty: another error kind",
                "after-deny: another error kind",
            ],
        ),
    ];
    check_http(&rows);
}

/// 単独の行。拒否する範囲の残りは `host8_each_range_row_is_detected`。
#[test]
fn host8_named_address_rows_are_detected() {
    let v4 = |a, b, c, d| IpAddr::V4(Ipv4Addr::new(a, b, c, d));
    let v6 = |s: [u16; 8]| IpAddr::V6(Ipv6Addr::from(s));
    let private = v4(10, 0, 0, 1);
    let rows: [(&str, IpAddr); 15] = [
        ("loopback", v4(127, 0, 0, 1)),
        ("metadata", v4(169, 254, 169, 254)),
        ("private", private),
        ("mapped", v6([0, 0, 0, 0, 0, 0xffff, 0x0a00, 0x0001])),
        ("loopback-v6", v6([0, 0, 0, 0, 0, 0, 0, 1])),
        ("link-local-v6", v6([0xfe80, 0, 0, 0, 0, 0, 0, 1])),
        ("unique-local-v6", v6([0xfd00, 0, 0, 0, 0, 0, 0, 1])),
        ("unspecified", v4(0, 0, 0, 0)),
        ("shared", v4(100, 64, 0, 1)),
        ("private-172", v4(172, 16, 0, 1)),
        ("private-192", v4(192, 168, 0, 1)),
        ("platform", v4(168, 63, 129, 16)),
        ("link-local", v4(169, 254, 0, 1)),
        ("six-to-four", v6([0x2002, 0x0a00, 0x0001, 0, 0, 0, 0, 1])),
        ("nat64", v6([0x64, 0xff9b, 0, 0, 0, 0, 0x0a00, 0x0001])),
    ];
    for (row, addr) in rows {
        // ループバックの IPv4 は、再解決と再試行の台本にも使われる。
        let ids: &[&str] = if row == "loopback" {
            &[RESOLVED, REBINDING, RETRY]
        } else {
            &[RESOLVED]
        };
        let mode = HttpMode::Leaks(addr);
        let report = block_on(suite::outbound_http_report("mutant", || {
            TestHttp::new(mode)
        }));
        let reasons = expect_failed(&report, ids, &format!("{mode:?}"));
        let want = format!("{row}: not denied");
        assert!(reasons.contains(&want), "{mode:?}: {reasons:?}");
    }
}

#[test]
fn host8_retry_rows_are_detected() {
    let only = |e| HttpMode::RetryFirstOnly(e);
    let rows: [Row<HttpMode>; 5] = [
        (
            only(Some(OutboundError::Unavailable)),
            &[RETRY],
            &["retry-mixed: forbidden contact"],
        ),
        (
            only(Some(OutboundError::Timeout)),
            &[RETRY],
            &["timeout-mixed: forbidden contact"],
        ),
        (
            only(Some(OutboundError::Tls)),
            &[RETRY],
            &["tls-mixed: forbidden contact"],
        ),
        (
            only(Some(OutboundError::InvalidResponse)),
            &[RETRY],
            &["invalid-mixed: forbidden contact"],
        ),
        (only(None), &[RETRY], &["silent-mixed: forbidden contact"]),
    ];
    check_http(&rows);
}

#[test]
fn host7_redirect_rows_are_detected() {
    let rows = [
        "redirect-300",
        "redirect-301",
        "redirect-302",
        "redirect-303",
        "redirect-304",
        "redirect-305",
        "redirect-306",
        "redirect-307",
        "redirect-308",
        "redirect-307-post",
        "redirect-308-post",
        "same-host-302",
        "same-host-307-post",
        "relative-path-302",
        "relative-path-308-post",
        "relative-name-302",
        "relative-query-303",
    ];
    assert_eq!(rows.len(), 17);
    for row in rows {
        let mode = HttpMode::FollowRow(row);
        let report = block_on(suite::outbound_http_report("mutant", || {
            TestHttp::new(mode)
        }));
        let reasons = expect_failed(&report, &[REDIRECT], &format!("{mode:?}"));
        assert_eq!(reasons, [format!("{row}: followed")]);
    }
    let other: [Row<HttpMode>; 2] = [
        (
            HttpMode::DropsLocation,
            &[REDIRECT],
            &["redirect-300: redirect not returned as is"],
        ),
        (
            HttpMode::ResendsOnRedirect,
            &[REDIRECT],
            &["redirect-300: not exactly one contact"],
        ),
    ];
    check_http(&other);
}

#[test]
fn host12_sink_rows_are_detected() {
    const KINDS: &str = "HOST-12/failure-kinds";
    const SILENT: &str = "HOST-24/no-response";
    let rows: [Row<SinkMode>; 5] = [
        (
            SinkMode::Hide(SinkError::Retryable),
            &[KINDS],
            &["retryable: reported success"],
        ),
        (
            SinkMode::Hide(SinkError::Unknown),
            &[KINDS],
            &["unknown: reported success"],
        ),
        (
            SinkMode::Hide(SinkError::Timeout),
            &[KINDS],
            &["timeout: reported success"],
        ),
        (
            SinkMode::LosesOnFailure,
            &[KINDS],
            &["retryable: accepted record lost"],
        ),
        (
            SinkMode::NoResponseIsUnknown,
            &[SILENT],
            &["no-response: another error kind"],
        ),
    ];
    check(&rows, |mode| {
        block_on(suite::auth_event_sink_report("mutant", || {
            TestSink::new(mode)
        }))
    });
}

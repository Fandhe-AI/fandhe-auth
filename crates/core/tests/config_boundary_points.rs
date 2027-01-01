//! `AuthConfig` の各欄の境界の 3 点（内側・ちょうど・外側）の試験（`HOST-17`・`HOST-18`。TASK-726 の 9/10）。
//!
//! 期待値の数値は本体の定数を参照せず直に書く（既定値と境界が一緒に緩む変更を見つけるため）。
//! 関係式に当たる欄は相手側を固定して 1 つの式だけを破る。境界の無い側は作らない（`HOST-18`）。
//! C9 の負の試験は無い。許可の期限の下限が登録の state の上限以上で、範囲の検査が先に拒否する。

use std::collections::BTreeSet;
use std::time::Duration;

use fandhe_auth_core::auth_config::ConfigErrorKind::{
    NotAllowed, NotRepresentable, NotWholeSeconds, TooLarge, TooLong, TooShort, TooSmall,
};
use fandhe_auth_core::auth_config::{AuthConfig, ConfigErrorKind};

const NS: Duration = Duration::from_nanos(1);
const MS: Duration = Duration::from_millis(1);
const SEC: Duration = Duration::from_secs(1);
const DAY: Duration = Duration::from_secs(24 * 60 * 60);

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// 既定値の無い欄を埋めた、検査を通る構成。
fn complete() -> AuthConfig {
    let minute = secs(60);
    AuthConfig::new()
        .with_max_partition(minute)
        .with_first_passkey_grant_ttl(minute * 10)
        .with_status_probe_interval(minute)
        .with_status_snapshot_max_age(minute * 2)
        .with_external_login_flow_ttl(minute * 5)
        .with_outbox_lease(minute)
        .with_rp_iat_future_tolerance(minute)
        .with_client_assertion_max_lifetime(minute)
        .with_provider_issuer("https://issuer.example.test")
}

/// 境界 1 つ分。`inside` は受理、`outside` は（項目名, 種類）で拒否。`at` は端を含まない境界だけ拒否する。
struct Row {
    field: &'static str,
    side: &'static str,
    inside: AuthConfig,
    at: AuthConfig,
    outside: AuthConfig,
    at_rejected: bool,
    error: (&'static str, ConfigErrorKind),
}

/// `points` は内側・ちょうど・外側の順。
fn row<T: Copy>(
    field: &'static str,
    side: &'static str,
    set: impl Fn(T) -> AuthConfig,
    points: [T; 3],
    error: (&'static str, ConfigErrorKind),
) -> Row {
    let [inside, at, outside] = points.map(set);
    Row {
        field,
        side,
        inside,
        at,
        outside,
        at_rejected: false,
        error,
    }
}

fn exclusive(mut row: Row) -> Row {
    row.at_rejected = true;
    row
}

type TimeSetter = fn(AuthConfig, Duration) -> AuthConfig;
type CountSetter = fn(AuthConfig, u32) -> AuthConfig;

/// 上限（ちょうどは受ける）と、下側の 1 ミリ秒を持つ欄。
fn capped(field: &'static str, set: TimeSetter, base: &AuthConfig, max: Duration) -> [Row; 2] {
    let with = |v| set(base.clone(), v);
    [
        row(
            field,
            "upper",
            with,
            [max - NS, max, max + NS],
            (field, TooLong),
        ),
        row(
            field,
            "lower",
            with,
            [MS + NS, MS, MS - NS],
            (field, TooShort),
        ),
    ]
}

/// 時間の欄のうち、単独の範囲だけを持つもの。
fn capped_rows() -> Vec<Row> {
    let base = complete();
    let cases: [(&str, TimeSetter, u64); 12] = [
        (
            "ledger_mark_interval",
            AuthConfig::with_ledger_mark_interval,
            60,
        ),
        (
            "session_absolute_lifetime",
            AuthConfig::with_session_absolute_lifetime,
            86_400,
        ),
        ("reauth_window", AuthConfig::with_reauth_window, 300),
        ("passkey_state_ttl", AuthConfig::with_passkey_state_ttl, 300),
        ("clock_skew", AuthConfig::with_clock_skew, 5),
        (
            "session_country_retention",
            AuthConfig::with_session_country_retention,
            30 * 86_400,
        ),
        ("auth_code_ttl", AuthConfig::with_auth_code_ttl, 60),
        (
            "rp_jwks_max_stale",
            AuthConfig::with_rp_jwks_max_stale,
            3_600,
        ),
        (
            "delivered_code_ttl",
            AuthConfig::with_delivered_code_ttl,
            600,
        ),
        (
            "session_touch_interval",
            AuthConfig::with_session_touch_interval,
            60,
        ),
        (
            "invitation_ttl",
            AuthConfig::with_invitation_ttl,
            7 * 86_400,
        ),
        ("outbound_timeout", AuthConfig::with_outbound_timeout, 30),
    ];
    cases
        .into_iter()
        .flat_map(|(field, set, max)| capped(field, set, &base, secs(max)))
        .collect()
}

/// 下限が 1 秒の欄（`AAUD-11`）。
fn transfer_wait_rows() -> [Row; 2] {
    let base = complete();
    let with = |v| base.clone().with_issuance_transfer_wait(v);
    let name = "issuance_transfer_wait";
    [
        row(
            name,
            "upper",
            with,
            [secs(30) - NS, secs(30), secs(30) + NS],
            (name, TooLong),
        ),
        row(
            name,
            "lower",
            with,
            [SEC + MS, SEC, SEC - MS],
            (name, TooShort),
        ),
    ]
}

/// R ≥ F ≥ B、保留の認可要求、無操作の期限など、関係式を持つ欄。
fn relation_rows() -> Vec<Row> {
    let hour = secs(3_600);
    let retention = complete()
        .with_notice_retry_cutoff(hour * 2)
        .with_change_feed_retention(hour)
        .with_max_partition(hour);
    let idle = complete().with_session_touch_interval(secs(30));
    let pending = complete().with_passkey_state_ttl(secs(120));
    let around = |v: Duration| [v + MS, v, v - MS];
    vec![
        row(
            "notice_retry_cutoff",
            "lower (>= F)",
            |v| retention.clone().with_notice_retry_cutoff(v),
            around(hour),
            ("notice_retry_cutoff", TooShort),
        ),
        row(
            "change_feed_retention",
            "lower (>= B)",
            |v| retention.clone().with_change_feed_retention(v),
            around(hour),
            ("change_feed_retention", TooShort),
        ),
        row(
            "max_partition",
            "upper (<= F)",
            |v| retention.clone().with_max_partition(v),
            [hour - MS, hour, hour + MS],
            ("change_feed_retention", TooShort),
        ),
        row(
            "max_partition",
            "lower",
            |v| complete().with_max_partition(v),
            [MS + NS, MS, MS - NS],
            ("max_partition", TooShort),
        ),
        row(
            "pending_authz_ttl",
            "upper",
            |v| complete().with_pending_authz_ttl(v),
            [secs(600) - NS, secs(600), secs(600) + NS],
            ("pending_authz_ttl", TooLong),
        ),
        row(
            "pending_authz_ttl",
            "lower (>= passkey state)",
            |v| pending.clone().with_pending_authz_ttl(v),
            around(secs(120)),
            ("pending_authz_ttl", TooShort),
        ),
        row(
            "session_idle_timeout",
            "upper",
            |v| complete().with_session_idle_timeout(v),
            [hour - NS, hour, hour + NS],
            ("session_idle_timeout", TooLong),
        ),
        exclusive(row(
            "session_idle_timeout",
            "lower (> T_touch)",
            |v| idle.clone().with_session_idle_timeout(v),
            around(secs(30)),
            ("session_idle_timeout", TooShort),
        )),
        row(
            "first_passkey_grant_ttl",
            "lower",
            |v| complete().with_first_passkey_grant_ttl(v),
            [secs(300) + NS, secs(300), secs(300) - NS],
            ("first_passkey_grant_ttl", TooShort),
        ),
        row(
            "first_passkey_grant_ttl",
            "upper",
            |v| complete().with_first_passkey_grant_ttl(v),
            [hour - NS, hour, hour + NS],
            ("first_passkey_grant_ttl", TooLong),
        ),
        row(
            "rp_iat_future_tolerance",
            "lower (>= T_skew)",
            |v| complete().with_rp_iat_future_tolerance(v),
            around(secs(5)),
            ("rp_iat_future_tolerance", TooShort),
        ),
        row(
            "rp_iat_future_tolerance",
            "upper",
            |v| complete().with_rp_iat_future_tolerance(v),
            [secs(300) - NS, secs(300), secs(300) + NS],
            ("rp_iat_future_tolerance", TooLong),
        ),
        exclusive(row(
            "client_assertion_max_lifetime",
            "upper (exclusive)",
            |v| complete().with_client_assertion_max_lifetime(v),
            [hour - NS, hour, hour + NS],
            ("client_assertion_max_lifetime", TooLong),
        )),
        row(
            "client_assertion_max_lifetime",
            "lower",
            |v| complete().with_client_assertion_max_lifetime(v),
            [MS + NS, MS, MS - NS],
            ("client_assertion_max_lifetime", TooShort),
        ),
    ]
}

/// 別の型の検査が見る欄と、秒の整数だけを受ける欄。
fn delegated_rows() -> Vec<Row> {
    let lease_max = Duration::from_millis(u64::from(u32::MAX));
    let probe = |v| {
        complete()
            .with_status_probe_interval(v)
            .with_status_snapshot_max_age(secs(120))
    };
    let flow = |v| complete().with_external_login_flow_ttl(v);
    let lease = |v| complete().with_outbox_lease(v);
    let logout = |v| complete().with_logout_token_lifetime(v);
    let skew = |v| complete().with_logout_receiver_clock_skew(v);
    let expires = |v| complete().with_device_code_expires_in(v);
    let interval = |v| complete().with_device_poll_interval(v);
    vec![
        row(
            "status_probe_interval",
            "lower",
            probe,
            [MS + NS, MS, MS - NS],
            ("status_probe_interval", TooShort),
        ),
        row(
            "status_probe_interval",
            "upper (<= max age)",
            probe,
            [secs(120) - MS, secs(120), secs(120) + MS],
            ("status_snapshot_max_age", TooShort),
        ),
        row(
            "status_snapshot_max_age",
            "lower (>= probe interval)",
            |v| complete().with_status_snapshot_max_age(v),
            [secs(60) + MS, secs(60), secs(60) - MS],
            ("status_snapshot_max_age", TooShort),
        ),
        row(
            "external_login_flow_ttl",
            "lower",
            flow,
            [MS + NS, MS, MS - NS],
            ("external_login_flow_ttl", TooShort),
        ),
        row(
            "external_login_flow_ttl",
            "upper",
            flow,
            [secs(900) - NS, secs(900), secs(900) + NS],
            ("external_login_flow_ttl", TooLong),
        ),
        exclusive(row(
            "outbox_lease",
            "lower (> outbound timeout)",
            lease,
            [secs(10) + MS, secs(10), secs(10) - MS],
            ("outbox_lease", TooShort),
        )),
        row(
            "outbox_lease",
            "upper (u32 ms)",
            lease,
            [lease_max - MS, lease_max, lease_max + MS],
            ("outbox_lease", NotRepresentable),
        ),
        row(
            "logout_token_lifetime",
            "upper",
            logout,
            [secs(119), secs(120), secs(121)],
            ("logout_token_lifetime", TooLong),
        ),
        row(
            "logout_token_lifetime",
            "lower (>= 2 x skew)",
            logout,
            [secs(11), secs(10), secs(9)],
            ("logout_token_lifetime", TooShort),
        ),
        row(
            "logout_receiver_clock_skew",
            "lower",
            skew,
            [secs(5) + NS, secs(5), secs(5) - NS],
            ("logout_receiver_clock_skew", TooShort),
        ),
        row(
            "logout_receiver_clock_skew",
            "upper (lifetime / 2)",
            skew,
            [secs(60) - NS, secs(60), secs(60) + NS],
            ("logout_token_lifetime", TooShort),
        ),
        row(
            "device_code_expires_in",
            "upper",
            expires,
            [secs(599), secs(600), secs(601)],
            ("device_code_expires_in", TooLong),
        ),
        row(
            "device_code_expires_in",
            "lower",
            expires,
            [SEC * 2, SEC, Duration::ZERO],
            ("device_code_expires_in", TooShort),
        ),
        row(
            "device_poll_interval",
            "lower",
            interval,
            [secs(6), secs(5), secs(4)],
            ("device_poll_interval", TooShort),
        ),
    ]
}

/// 回数・件数・長さと、API Key の期限。
fn count_and_api_key_rows() -> Vec<Row> {
    let counts: [(&str, CountSetter, u32); 3] = [
        (
            "pending_authz_capacity",
            AuthConfig::with_pending_authz_capacity,
            60_000,
        ),
        (
            "authz_requests_per_source",
            AuthConfig::with_authz_requests_per_source,
            1_000,
        ),
        (
            "delivered_code_max_failures",
            AuthConfig::with_delivered_code_max_failures,
            5,
        ),
    ];
    let mut rows = Vec::new();
    for (field, set, max) in counts {
        let with = |v| set(complete(), v);
        rows.push(row(field, "lower", with, [2, 1, 0], (field, TooSmall)));
        rows.push(row(
            field,
            "upper",
            with,
            [max - 1, max, max + 1],
            (field, TooLarge),
        ));
    }
    let limit = DAY * 366;
    let short = complete()
        .with_api_key_default_lifetime(MS)
        .with_api_key_max_lifetime(DAY);
    rows.extend([
        row(
            "delivered_code_length",
            "lower",
            |v| complete().with_delivered_code_length(v),
            [7, 6, 5],
            ("delivered_code_length", TooShort),
        ),
        row(
            "delivered_code_length",
            "upper",
            |v| complete().with_delivered_code_length(v),
            [9, 10, 11],
            ("delivered_code_length", TooLong),
        ),
        row(
            "api_key_default_lifetime",
            "upper (<= max)",
            |v| short.clone().with_api_key_default_lifetime(v),
            [DAY - NS, DAY, DAY + NS],
            ("api_key_default_lifetime", TooLong),
        ),
        row(
            "api_key_default_lifetime",
            "lower",
            |v| complete().with_api_key_default_lifetime(v),
            [MS + NS, MS, MS - NS],
            ("api_key_default_lifetime", TooShort),
        ),
        row(
            "api_key_max_lifetime",
            "upper",
            |v| complete().with_api_key_max_lifetime(v),
            [limit - NS, limit, limit + NS],
            ("api_key_max_lifetime", TooLong),
        ),
        row(
            "api_key_max_lifetime",
            "lower",
            |v| short.clone().with_api_key_max_lifetime(v),
            [MS + NS, MS, MS - NS],
            ("api_key_max_lifetime", TooShort),
        ),
    ]);
    rows
}

fn all_rows() -> Vec<Row> {
    let mut rows = capped_rows();
    rows.extend(relation_rows());
    rows.extend(transfer_wait_rows());
    rows.extend(delegated_rows());
    rows.extend(count_and_api_key_rows());
    rows
}

fn outcome(config: &AuthConfig) -> Option<(&'static str, ConfigErrorKind)> {
    config.validate().err().map(|e| (e.item(), e.kind()))
}

/// HOST-18: 各境界で、内側は受理し、外側は項目名と種類つきで拒否する。
#[test]
fn every_boundary_has_three_points() {
    for r in all_rows() {
        let at = r.at_rejected.then_some(r.error);
        assert_eq!(outcome(&r.inside), None, "{} {} inside", r.field, r.side);
        assert_eq!(outcome(&r.at), at, "{} {} at", r.field, r.side);
        assert_eq!(
            outcome(&r.outside),
            Some(r.error),
            "{} {} outside",
            r.field,
            r.side
        );
    }
}

/// AMTH-8: 文字集合は固定の値で、3 点ではなく一致と不一致を見る。
#[test]
fn delivered_code_alphabet_accepts_only_the_digits() {
    assert_eq!(
        outcome(&complete().with_delivered_code_alphabet("0123456789")),
        None
    );
    for other in [
        "1023456789",
        "012345678",
        "０１２３４５６７８９",
        "0123456789 ",
    ] {
        assert_eq!(
            outcome(&complete().with_delivered_code_alphabet(other)),
            Some(("delivered_code_alphabet", NotAllowed))
        );
    }
}

/// 秒の整数だけを受ける欄は、内側でも秒未満の端数を拒否する。
#[test]
fn whole_second_items_reject_fractions() {
    for (config, item) in [
        (
            complete().with_logout_token_lifetime(secs(60) + MS),
            "logout_token_lifetime",
        ),
        (
            complete().with_device_code_expires_in(secs(60) + NS),
            "device_code_expires_in",
        ),
        (
            complete().with_device_poll_interval(secs(5) + NS),
            "device_poll_interval",
        ),
    ] {
        assert_eq!(outcome(&config), Some((item, NotWholeSeconds)));
    }
}

/// 上側の境界を持たない欄。ほかの欄は上側と下側の両方を持つ（文字集合は別の試験）。
const LOWER_ONLY: [&str; 4] = [
    "notice_retry_cutoff",
    "change_feed_retention",
    "status_snapshot_max_age",
    "device_poll_interval",
];

/// HOST-18: `AuthConfig` の欄と側（上側・下側）の組が、境界の表と一致する。
#[test]
fn boundary_table_covers_every_field() {
    let source = include_str!("../src/auth_config.rs");
    let body = source
        .split_once("pub struct AuthConfig {\n")
        .and_then(|(_, rest)| rest.split_once("\n}"))
        .map(|(body, _)| body)
        .expect("struct AuthConfig");
    let fields: BTreeSet<&str> = body
        .lines()
        .filter_map(|l| l.trim().split_once(": ").map(|(name, _)| name))
        .collect();
    assert!(fields.contains("delivered_code_alphabet"));
    assert!(LOWER_ONLY.iter().all(|f| fields.contains(f)));
    let mut expected = BTreeSet::new();
    for field in fields {
        // 文字の集合・電話番号の扱い・発行者は、大小の境界を持たない。発行者の形の拒否は
        // `auth_config_validate.rs` と `src/issuer/tests.rs` が持つ。
        if matches!(
            field,
            "delivered_code_alphabet" | "phone_only_invitation" | "provider_issuer"
        ) {
            continue;
        }
        expected.insert((field, "lower"));
        if !LOWER_ONLY.contains(&field) {
            expected.insert((field, "upper"));
        }
    }
    let mut covered = BTreeSet::new();
    for r in all_rows() {
        let side = ["upper", "lower"]
            .into_iter()
            .find(|s| r.side.starts_with(s))
            .expect("side");
        assert!(covered.insert((r.field, side)), "{} {side} twice", r.field);
    }
    assert_eq!(expected, covered);
}

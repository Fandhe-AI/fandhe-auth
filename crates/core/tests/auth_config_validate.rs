//! `AuthConfig::validate` の公開 API からの試験（TASK-726 の 3/10。`HOST-17`）。
//!
//! 試験の数値は要件の値ではない。境界の試験は、関係式に当たらない組を選ぶ。

use std::time::Duration;

use fandhe_auth_core::auth_config::{AuthConfig, ConfigError, ConfigErrorKind};

const MINUTE: Duration = Duration::from_secs(60);

type Setter = fn(AuthConfig) -> AuthConfig;

/// 既定値の無い項目と、その設定の口。
const REQUIRED: [(&str, Setter); 8] = [
    ("max_partition", |c| c.with_max_partition(MINUTE)),
    ("first_passkey_grant_ttl", |c| {
        c.with_first_passkey_grant_ttl(MINUTE * 10)
    }),
    ("status_probe_interval", |c| {
        c.with_status_probe_interval(MINUTE)
    }),
    ("status_snapshot_max_age", |c| {
        c.with_status_snapshot_max_age(MINUTE * 2)
    }),
    ("external_login_flow_ttl", |c| {
        c.with_external_login_flow_ttl(MINUTE * 5)
    }),
    ("outbox_lease", |c| c.with_outbox_lease(MINUTE)),
    ("rp_iat_future_tolerance", |c| {
        c.with_rp_iat_future_tolerance(MINUTE)
    }),
    ("client_assertion_max_lifetime", |c| {
        c.with_client_assertion_max_lifetime(MINUTE)
    }),
];

/// 型が `Option` でも未設定を `validate` が通す欄。足すときは、使う側で未設定を拒否する箇所を示す。
const UNSET_ALLOWED: [&str; 1] = ["provider_issuer"];

fn complete() -> AuthConfig {
    REQUIRED
        .iter()
        .fold(AuthConfig::new(), |config, (_, set)| set(config))
}

fn rejection(config: &AuthConfig) -> ConfigError {
    config.validate().expect_err("config must be rejected")
}

fn assert_rejected(config: &AuthConfig, item: &str, kind: ConfigErrorKind) {
    let error = rejection(config);
    assert_eq!((error.item(), error.kind()), (item, kind));
}

/// HOST-17: 全て設定した構成は通り、値は変わらない。
#[test]
fn complete_config_is_accepted_unchanged() {
    let config = complete();
    let valid = config.validate().expect("all items are set");
    assert_eq!(valid.config(), &config);
}

/// HOST-17: 既定値だけの構成は起動に使えない。
#[test]
fn default_config_is_rejected() {
    assert_eq!(rejection(&AuthConfig::new()).kind(), ConfigErrorKind::Unset);
    assert_eq!(
        rejection(&AuthConfig::default()).kind(),
        ConfigErrorKind::Unset
    );
}

/// 未設定は 1 項目でも項目名つきで拒否する（`HOST-17`・`IDLK-22`・`RVPG-62`、残りの項目は `D-2026-12-19-2` の (3)(b)(ii)）。
#[test]
fn each_missing_item_is_rejected_by_name() {
    for (missing, _) in REQUIRED {
        let config = REQUIRED
            .iter()
            .filter(|(name, _)| *name != missing)
            .fold(AuthConfig::new(), |config, (_, set)| set(config));
        assert_rejected(&config, missing, ConfigErrorKind::Unset);
    }
}

/// 発行者の未設定は通し、空文字と不正な形は拒否する（`DPOL-48`。番号 321）。
#[test]
fn provider_issuer_may_be_unset_but_not_malformed() {
    let valid = complete().validate().expect("unset issuer is allowed");
    assert_eq!(valid.config().provider_issuer(), None);
    for bad in [
        "",
        " ",
        "http://issuer.example.test",
        // OPRV-73 (a): cfg(test) でない版の crate でも、localhost と IP リテラルを緩めない。
        "http://localhost",
        "http://127.0.0.1",
        "https://issuer.example.test/",
    ] {
        let config = complete().with_provider_issuer(bad);
        assert_eq!(config.provider_issuer(), Some(bad));
        assert_rejected(&config, "provider_issuer", ConfigErrorKind::NotAllowed);
    }
    let set = complete().with_provider_issuer("https://issuer.example.test");
    assert_accepted(&set);
}

/// 各領域の検査が結線されていることの代表例（`RVPG-62`・`AMTH-8`・`RVPG-9`・`SESS-18`・`PLG-4`・`AUDB-23`）。
#[test]
fn values_outside_existing_checks_are_rejected() {
    use ConfigErrorKind::{NotAllowed, NotRepresentable, NotWholeSeconds, TooLong, TooShort};

    let cases = [
        (
            complete().with_status_probe_interval(Duration::ZERO),
            "status_probe_interval",
            TooShort,
        ),
        (
            complete().with_status_probe_interval(Duration::from_micros(999)),
            "status_probe_interval",
            TooShort,
        ),
        (
            complete().with_status_snapshot_max_age(MINUTE / 2),
            "status_snapshot_max_age",
            TooShort,
        ),
        (
            complete().with_external_login_flow_ttl(Duration::ZERO),
            "external_login_flow_ttl",
            TooShort,
        ),
        (
            complete().with_external_login_flow_ttl(Duration::MAX),
            "external_login_flow_ttl",
            NotRepresentable,
        ),
        (
            complete().with_outbox_lease(Duration::MAX),
            "outbox_lease",
            NotRepresentable,
        ),
        (
            complete().with_outbox_lease(Duration::ZERO),
            "outbox_lease",
            TooShort,
        ),
        (
            complete().with_delivered_code_length(5),
            "delivered_code_length",
            TooShort,
        ),
        (
            complete().with_delivered_code_length(11),
            "delivered_code_length",
            TooLong,
        ),
        (
            complete().with_delivered_code_alphabet("abc"),
            "delivered_code_alphabet",
            NotAllowed,
        ),
        (
            complete().with_logout_token_lifetime(Duration::from_secs(121)),
            "logout_token_lifetime",
            TooLong,
        ),
        (
            complete().with_logout_token_lifetime(Duration::from_millis(60_500)),
            "logout_token_lifetime",
            NotWholeSeconds,
        ),
        (
            complete().with_logout_token_lifetime(Duration::from_secs(1)),
            "logout_token_lifetime",
            TooShort,
        ),
        (
            complete().with_logout_receiver_clock_skew(Duration::ZERO),
            "logout_receiver_clock_skew",
            TooShort,
        ),
        (
            complete().with_session_absolute_lifetime(Duration::from_secs(24 * 60 * 60 + 1)),
            "session_absolute_lifetime",
            TooLong,
        ),
        (
            complete().with_session_absolute_lifetime(Duration::ZERO),
            "session_absolute_lifetime",
            TooShort,
        ),
    ];
    for (config, item, kind) in cases {
        assert_rejected(&config, item, kind);
    }
}

/// LIFE-17: 招待の有効期間は既定（24 時間）より長い側も 7 日まで受け、0 と 7 日超は拒否する。
#[test]
fn invitation_ttl_accepts_up_to_seven_days() {
    assert_accepted(&complete().with_invitation_ttl(DAY + NS));
    assert_accepted(&complete().with_invitation_ttl(DAY * 7));
    let over = complete().with_invitation_ttl(DAY * 7 + NS);
    assert_rejected(&over, "invitation_ttl", ConfigErrorKind::TooLong);
    let zero = complete().with_invitation_ttl(Duration::ZERO);
    assert_rejected(&zero, "invitation_ttl", ConfigErrorKind::TooShort);
}

/// HOST-7・`D-2026-12-28-2`: 打ち切り時間は 30 秒まで（ちょうどは受ける）。0 は拒否。
#[test]
fn outbound_timeout_accepts_up_to_thirty_seconds() {
    assert_accepted(&complete().with_outbound_timeout(secs(1)));
    assert_accepted(&complete().with_outbound_timeout(secs(30)));
    for long in [secs(30) + NS, Duration::MAX] {
        let config = complete().with_outbound_timeout(long);
        assert_rejected(&config, "outbound_timeout", ConfigErrorKind::TooLong);
    }
    for short in [Duration::ZERO, MS - NS] {
        let config = complete().with_outbound_timeout(short);
        assert_rejected(&config, "outbound_timeout", ConfigErrorKind::TooShort);
    }
}

/// `HOST-18`・`AAUD-11`: 転送を待つ上限は 1〜30 秒（両端は受ける）。0・無制限に当たる値は拒否。
#[test]
fn issuance_transfer_wait_accepts_one_to_thirty_seconds() {
    assert_eq!(AuthConfig::new().issuance_transfer_wait(), secs(5));
    for ok in [secs(1), secs(5), secs(30)] {
        assert_accepted(&complete().with_issuance_transfer_wait(ok));
    }
    for long in [secs(30) + NS, Duration::MAX] {
        let config = complete().with_issuance_transfer_wait(long);
        assert_rejected(&config, "issuance_transfer_wait", ConfigErrorKind::TooLong);
    }
    for short in [Duration::ZERO, secs(1) - MS] {
        let config = complete().with_issuance_transfer_wait(short);
        assert_rejected(&config, "issuance_transfer_wait", ConfigErrorKind::TooShort);
    }
}

/// `D-2026-12-28-2`: 打ち切り時間は `outbox_lease` より短い。同じ長さ以上は拒否し、貸出の項目名で報告する。
#[test]
fn outbound_timeout_must_be_shorter_than_the_outbox_lease() {
    let with = |timeout, lease| {
        complete()
            .with_outbound_timeout(timeout)
            .with_outbox_lease(lease)
    };
    let t = secs(20);
    assert_accepted(&with(t, t + MS));
    // 貸出の端数は 1 ms 未満を切り捨てて比べる（厳しい側）。
    for lease in [t, t + MS - NS, t - MS, secs(1)] {
        assert_rejected(&with(t, lease), "outbox_lease", ConfigErrorKind::TooShort);
    }
    // 既定の 10 秒にも当たる。
    let default = complete().with_outbox_lease(secs(10));
    assert_rejected(&default, "outbox_lease", ConfigErrorKind::TooShort);
}

/// 打ち切り時間を 2 秒より短くしても、貸出は通知の送出の 2 秒より長くする（二重の送出を防ぐ。利用者の答え。2026-12-28。仕様への記録は次の回）。
#[test]
fn outbox_lease_is_longer_than_the_notice_timeout() {
    let with = |lease| {
        complete()
            .with_outbound_timeout(secs(1))
            .with_outbox_lease(lease)
    };
    for lease in [secs(1) + MS * 500, secs(2), secs(2) + MS - NS] {
        assert_rejected(&with(lease), "outbox_lease", ConfigErrorKind::TooShort);
    }
    assert_accepted(&with(secs(2) + MS));
}

/// HOST-20・SECR-23: 誤りは項目名と種類だけで、設定の値を出さない。
#[test]
fn error_does_not_carry_the_value() {
    let marker = "not-a-digit-marker";
    let error = rejection(&complete().with_delivered_code_alphabet(marker));
    assert_eq!(
        error.to_string(),
        "invalid delivered_code_alphabet: not allowed"
    );
    assert!(!format!("{error:?}").contains(marker));
}

const NS: Duration = Duration::from_nanos(1);
const MS: Duration = Duration::from_millis(1);
const DAY: Duration = Duration::from_secs(24 * 60 * 60);

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

fn assert_accepted(config: &AuthConfig) {
    assert!(config.validate().is_ok(), "{:?}", config.validate().err());
}

type TimeSetter = fn(AuthConfig, Duration) -> AuthConfig;

/// HOST-18: 上限つきの欄は、内側とちょうどを受け、上限の超過と 0 を拒否する。
#[test]
fn upper_bounded_items_accept_the_bound_and_reject_beyond() {
    use ConfigErrorKind::{TooLong, TooShort};

    // 上限を下げた欄が関係式に当たらないよう、相手側を短くしておく。
    let base = complete()
        .with_passkey_state_ttl(secs(1))
        .with_session_touch_interval(secs(1));
    let cases: [(&str, TimeSetter, u64); 12] = [
        (
            "ledger_mark_interval",
            AuthConfig::with_ledger_mark_interval,
            60,
        ),
        (
            "session_idle_timeout",
            AuthConfig::with_session_idle_timeout,
            3_600,
        ),
        (
            "session_touch_interval",
            AuthConfig::with_session_touch_interval,
            60,
        ),
        ("reauth_window", AuthConfig::with_reauth_window, 300),
        ("passkey_state_ttl", AuthConfig::with_passkey_state_ttl, 300),
        ("pending_authz_ttl", AuthConfig::with_pending_authz_ttl, 600),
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
            "invitation_ttl",
            AuthConfig::with_invitation_ttl,
            7 * 86_400,
        ),
    ];
    for (item, set, max) in cases {
        let max = secs(max);
        assert_accepted(&set(base.clone(), max - NS));
        assert_accepted(&set(base.clone(), max));
        for long in [max + NS, Duration::MAX] {
            assert_rejected(&set(base.clone(), long), item, TooLong);
        }
        for short in [Duration::ZERO, MS - NS] {
            assert_rejected(&set(base.clone(), short), item, TooShort);
        }
    }
}

/// IDLK-22: 最初の passkey の許可の期限は 5 分〜1 時間。
#[test]
fn first_passkey_grant_ttl_has_a_range() {
    for ok in [secs(300), secs(300) + NS, secs(3_600) - NS, secs(3_600)] {
        assert_accepted(&complete().with_first_passkey_grant_ttl(ok));
    }
    assert_rejected(
        &complete().with_first_passkey_grant_ttl(secs(300) - NS),
        "first_passkey_grant_ttl",
        ConfigErrorKind::TooShort,
    );
    assert_rejected(
        &complete().with_first_passkey_grant_ttl(secs(3_600) + NS),
        "first_passkey_grant_ttl",
        ConfigErrorKind::TooLong,
    );
    // state を短くすると「期限 ≥ state の有効期間」の関係式では拒否されないので、下限の検査だけを見る。
    let short_state = complete().with_passkey_state_ttl(secs(120));
    assert_accepted(&short_state.clone().with_first_passkey_grant_ttl(secs(300)));
    assert_rejected(
        &short_state.with_first_passkey_grant_ttl(secs(300) - NS),
        "first_passkey_grant_ttl",
        ConfigErrorKind::TooShort,
    );
}

fn retention(r: Duration, f: Duration, b: Duration) -> AuthConfig {
    complete()
        .with_notice_retry_cutoff(r)
        .with_change_feed_retention(f)
        .with_max_partition(b)
}

/// RVPG-30・RVPG-43: R ≥ F ≥ B。上端は置かない。
#[test]
fn retention_relation_is_checked() {
    use ConfigErrorKind::{NotRepresentable, TooShort};

    let h = secs(3_600);
    assert_accepted(&retention(h, h, h));
    assert_accepted(&retention(DAY * 30, DAY * 14, DAY * 8));

    assert_rejected(&retention(h - MS, h, h), "notice_retry_cutoff", TooShort);
    assert_rejected(&retention(h, h - MS, h), "change_feed_retention", TooShort);
    // 切り捨てて比べるので、同じ端数つきの値は通らない。
    let odd = h + NS;
    assert_rejected(&retention(odd, odd, h), "notice_retry_cutoff", TooShort);

    for (config, item) in [
        (retention(Duration::ZERO, h, h), "notice_retry_cutoff"),
        (retention(h, Duration::ZERO, h), "change_feed_retention"),
        (retention(h, h, Duration::ZERO), "max_partition"),
    ] {
        assert_rejected(&config, item, TooShort);
    }
    let max = Duration::MAX;
    for (config, item) in [
        (retention(max, h, h), "notice_retry_cutoff"),
        (retention(h, max, h), "change_feed_retention"),
        (retention(h, h, max), "max_partition"),
    ] {
        assert_rejected(&config, item, NotRepresentable);
    }
}

/// OPRV-24・PKEY-12: 保留の T は passkey の state の有効期間以上。
#[test]
fn pending_authz_ttl_covers_the_passkey_state() {
    let base = complete().with_passkey_state_ttl(secs(120));
    assert_accepted(&base.clone().with_pending_authz_ttl(secs(120)));
    assert_accepted(&base.clone().with_pending_authz_ttl(secs(120) + MS));
    assert_rejected(
        &base.with_pending_authz_ttl(secs(120) - MS),
        "pending_authz_ttl",
        ConfigErrorKind::TooShort,
    );
}

/// SESS-19・SESS-20: 無操作の期限は T_touch より長い。
#[test]
fn idle_timeout_is_longer_than_touch_interval() {
    let base = complete().with_session_touch_interval(secs(30));
    assert_accepted(&base.clone().with_session_idle_timeout(secs(30) + MS));
    for idle in [secs(30), secs(30) - MS, secs(30) + MS - NS] {
        assert_rejected(
            &base.clone().with_session_idle_timeout(idle),
            "session_idle_timeout",
            ConfigErrorKind::TooShort,
        );
    }
}

/// CLM-20: RP の受理側の許容は T_skew 以上で、締めた T_skew に追従する。
#[test]
fn rp_iat_tolerance_is_at_least_clock_skew() {
    use ConfigErrorKind::{NotRepresentable, TooShort};

    for skew in [secs(5), secs(2)] {
        let base = complete().with_clock_skew(skew);
        assert_accepted(&base.clone().with_rp_iat_future_tolerance(skew));
        assert_accepted(&base.clone().with_rp_iat_future_tolerance(skew + MS));
        assert_rejected(
            &base.with_rp_iat_future_tolerance(skew - MS),
            "rp_iat_future_tolerance",
            TooShort,
        );
    }
    assert_rejected(
        &complete().with_rp_iat_future_tolerance(Duration::ZERO),
        "rp_iat_future_tolerance",
        TooShort,
    );
    assert_rejected(
        &complete().with_rp_iat_future_tolerance(Duration::MAX),
        "rp_iat_future_tolerance",
        NotRepresentable,
    );
}

/// HOST-17: 未設定は、ほかの欄の範囲や関係式の違反より先に拒否する。
#[test]
fn unset_is_reported_before_other_violations() {
    let config = REQUIRED
        .iter()
        .filter(|(name, _)| *name != "rp_iat_future_tolerance")
        .fold(AuthConfig::new(), |config, (_, set)| set(config))
        .with_status_snapshot_max_age(MINUTE / 2)
        .with_notice_retry_cutoff(MS)
        .with_pending_authz_capacity(0);
    assert_rejected(&config, "rp_iat_future_tolerance", ConfigErrorKind::Unset);
}

type LimitSetter = fn(AuthConfig, u32) -> AuthConfig;

const LIMITS: [(&str, LimitSetter, u32); 3] = [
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

/// HOST-18・OPRV-24・THRT-30・AMTH-9・LIFE-63: 件数は 1 から上限までを受け、超過と 0 を拒否する。
#[test]
fn count_limits_accept_the_bound_and_reject_beyond() {
    use ConfigErrorKind::{TooLarge, TooSmall};

    for (item, set, max) in LIMITS {
        for ok in [1, max - 1, max] {
            assert_accepted(&set(complete(), ok));
        }
        for large in [max + 1, u32::MAX] {
            assert_rejected(&set(complete(), large), item, TooLarge);
        }
        assert_rejected(&set(complete(), 0), item, TooSmall);
    }
}

/// HOST-17・SECR-23: 件数の誤りは項目名と種類だけを表示する。
#[test]
fn count_limit_errors_do_not_carry_the_value() {
    for (item, set, _) in LIMITS {
        let large = rejection(&set(complete(), 123_456_789));
        assert_eq!(large.to_string(), format!("invalid {item}: too large"));
        assert!(!format!("{large:?}").contains("123456789"));
        let small = rejection(&set(complete(), 0));
        assert_eq!(small.to_string(), format!("invalid {item}: too small"));
    }
}

/// DGRT-21: `expires_in` は 600 秒以下の整数の秒。
#[test]
fn device_code_expires_in_is_bounded_whole_seconds() {
    use ConfigErrorKind::{NotWholeSeconds, TooLong, TooShort};

    for ok in [secs(1), secs(599), secs(600)] {
        assert_accepted(&complete().with_device_code_expires_in(ok));
    }
    for (value, kind) in [
        (secs(601), TooLong),
        (secs(600) + MS, TooLong),
        (Duration::MAX, TooLong),
        (Duration::ZERO, TooShort),
        (secs(599) + MS, NotWholeSeconds),
        (secs(1) + NS, NotWholeSeconds),
    ] {
        assert_rejected(
            &complete().with_device_code_expires_in(value),
            "device_code_expires_in",
            kind,
        );
    }
}

/// DGRT-21: `interval` は 5 秒以上の整数の秒。上限は置かない。
#[test]
fn device_poll_interval_has_a_floor() {
    use ConfigErrorKind::{NotRepresentable, NotWholeSeconds, TooShort};

    for ok in [secs(5), secs(6), secs(3_600)] {
        assert_accepted(&complete().with_device_poll_interval(ok));
    }
    for (value, kind) in [
        (secs(4), TooShort),
        (Duration::ZERO, TooShort),
        (secs(5) + MS, NotWholeSeconds),
        (Duration::MAX, NotRepresentable),
    ] {
        assert_rejected(
            &complete().with_device_poll_interval(value),
            "device_poll_interval",
            kind,
        );
    }
}

/// client assertion の寿命の上限の設定値（`OCL-25`）は、0・1 時間以上・表せない値を拒否する。
/// 境界の両側は `capped_items_accept_the_largest_and_reject_the_smallest_beyond` で見る。
#[test]
fn client_assertion_lifetime_is_shorter_than_one_hour() {
    use ConfigErrorKind::{NotRepresentable, TooLong, TooShort};

    for long in [secs(3_600) + NS, DAY * 3_650] {
        assert_rejected(
            &complete().with_client_assertion_max_lifetime(long),
            "client_assertion_max_lifetime",
            TooLong,
        );
    }
    assert_rejected(
        &complete().with_client_assertion_max_lifetime(Duration::ZERO),
        "client_assertion_max_lifetime",
        TooShort,
    );
    assert_rejected(
        &complete().with_client_assertion_max_lifetime(Duration::MAX),
        "client_assertion_max_lifetime",
        NotRepresentable,
    );
}

/// 上限を足した 3 欄の、受ける最大の値と拒否する最小の値（`OCL-25`・`PLG-4`・`CLM-20`・`PLG-10`）。
/// 誤りは項目名と種類だけで、値を出さない（`HOST-17`・`SECR-23`）。
#[test]
fn capped_items_accept_the_largest_and_reject_the_smallest_beyond() {
    // (欄, 設定の口, 受ける最大, 拒否する最小)
    let cases: [(&str, TimeSetter, Duration, Duration); 3] = [
        (
            "client_assertion_max_lifetime",
            AuthConfig::with_client_assertion_max_lifetime,
            secs(3_600) - NS,
            secs(3_600),
        ),
        (
            "external_login_flow_ttl",
            AuthConfig::with_external_login_flow_ttl,
            secs(900),
            secs(900) + NS,
        ),
        (
            "rp_iat_future_tolerance",
            AuthConfig::with_rp_iat_future_tolerance,
            secs(300),
            secs(300) + NS,
        ),
    ];
    for (item, set, largest, smallest) in cases {
        assert_accepted(&set(complete(), largest));
        let error = rejection(&set(complete(), smallest));
        assert_eq!(
            (error.item(), error.kind()),
            (item, ConfigErrorKind::TooLong)
        );
        assert_eq!(error.to_string(), format!("invalid {item}: too long"));
        let error = rejection(&set(complete(), secs(123_456_789)));
        assert!(!format!("{error} {error:?}").contains("123456789"));
    }
}

/// AMTH-19: 既定 ≤ 最大 ≤ 366 日。
#[test]
fn api_key_lifetimes_are_bounded() {
    use ConfigErrorKind::{TooLong, TooShort};

    let max = DAY * 366;
    assert_accepted(&complete().with_api_key_max_lifetime(max));
    assert_accepted(&complete().with_api_key_default_lifetime(max));
    assert_accepted(
        &complete()
            .with_api_key_default_lifetime(DAY)
            .with_api_key_max_lifetime(DAY),
    );
    for (config, item, kind) in [
        (
            complete().with_api_key_max_lifetime(max + NS),
            "api_key_max_lifetime",
            TooLong,
        ),
        (
            complete().with_api_key_max_lifetime(DAY),
            "api_key_default_lifetime",
            TooLong,
        ),
        (
            complete().with_api_key_default_lifetime(Duration::ZERO),
            "api_key_default_lifetime",
            TooShort,
        ),
        (
            complete().with_api_key_max_lifetime(Duration::ZERO),
            "api_key_max_lifetime",
            TooShort,
        ),
    ] {
        assert_rejected(&config, item, kind);
    }
}

/// HOST-17・SECR-23: 保持期間・コード・assertion・JWKS・device flow・API Key の欄の誤りは設定の値を出さない。
#[test]
fn later_item_errors_do_not_carry_the_value() {
    let error = rejection(&complete().with_auth_code_ttl(secs(123_456_789)));
    assert_eq!(error.to_string(), "invalid auth_code_ttl: too long");
    assert!(!format!("{error:?}").contains("123456789"));
}

/// `AuthConfig` の欄の（名前, 型）をソースから読む。
fn config_fields() -> Vec<(&'static str, &'static str)> {
    let source = include_str!("../src/auth_config.rs");
    let body = source
        .split_once("pub struct AuthConfig {\n")
        .and_then(|(_, rest)| rest.split_once("\n}"))
        .map(|(body, _)| body)
        .expect("struct AuthConfig");
    body.lines()
        .filter_map(|l| l.trim().trim_end_matches(',').split_once(": "))
        // どの値も検査を通る列挙の欄は、境界を持たない（`both_phone_policies_pass_validation`）。
        .filter(|field| *field != ("phone_only_invitation", "PhoneOnlyInvitation"))
        .collect()
}

/// HOST-19・HOST-17: 初期値から 1 欄だけを最小の単位で緩めた設定は、項目名つきで拒否する。
/// 例外は `api_key_default_lifetime`・`invitation_ttl`・`outbound_timeout`・`issuance_transfer_wait`。既定が境界でないので、最小の単位の増加は受理し、上限を超える値で拒否を見る。
/// `notice_retry_cutoff`・`change_feed_retention` は長い側に境界が無いので表に入れない（下側は `retention_relation_is_checked`）。
#[test]
fn initial_values_cannot_be_loosened() {
    use ConfigErrorKind::{NotAllowed, TooLarge, TooLong, TooShort};

    let c = complete;
    // 緩める前の値は、欄の既定値から取る。
    let d = AuthConfig::new();
    let second = secs(1);
    let cases: Vec<(&str, AuthConfig, ConfigErrorKind)> = vec![
        (
            "session_absolute_lifetime",
            c().with_session_absolute_lifetime(d.session_absolute_lifetime() + NS),
            TooLong,
        ),
        (
            "session_idle_timeout",
            c().with_session_idle_timeout(d.session_idle_timeout() + NS),
            TooLong,
        ),
        (
            "session_touch_interval",
            c().with_session_touch_interval(d.session_touch_interval() + NS),
            TooLong,
        ),
        (
            "ledger_mark_interval",
            c().with_ledger_mark_interval(d.ledger_mark_interval() + NS),
            TooLong,
        ),
        (
            "reauth_window",
            c().with_reauth_window(d.reauth_window() + NS),
            TooLong,
        ),
        (
            "passkey_state_ttl",
            c().with_passkey_state_ttl(d.passkey_state_ttl() + NS),
            TooLong,
        ),
        (
            "pending_authz_ttl",
            c().with_pending_authz_ttl(d.pending_authz_ttl() + NS),
            TooLong,
        ),
        (
            "clock_skew",
            c().with_clock_skew(d.clock_skew() + NS),
            TooLong,
        ),
        (
            "session_country_retention",
            c().with_session_country_retention(d.session_country_retention() + NS),
            TooLong,
        ),
        (
            "auth_code_ttl",
            c().with_auth_code_ttl(d.auth_code_ttl() + NS),
            TooLong,
        ),
        (
            "rp_jwks_max_stale",
            c().with_rp_jwks_max_stale(d.rp_jwks_max_stale() + NS),
            TooLong,
        ),
        (
            "delivered_code_ttl",
            c().with_delivered_code_ttl(d.delivered_code_ttl() + NS),
            TooLong,
        ),
        (
            "api_key_max_lifetime",
            c().with_api_key_max_lifetime(d.api_key_max_lifetime() + NS),
            TooLong,
        ),
        // 招待の有効期間は既定が上限でないので、上限（7 日）を超える値にする（下の試験が既定超の受理を見る）。
        (
            "invitation_ttl",
            c().with_invitation_ttl(DAY * 7 + NS),
            TooLong,
        ),
        // 打ち切り時間も既定が上限でないので、上限（30 秒）を超える値にする。
        (
            "outbound_timeout",
            c().with_outbound_timeout(secs(30) + NS),
            TooLong,
        ),
        // 転送を待つ上限も同じで、上限（30 秒）を超える値にする。
        (
            "issuance_transfer_wait",
            c().with_issuance_transfer_wait(secs(30) + NS),
            TooLong,
        ),
        // 秒の整数だけを受ける欄は 1 秒ずらす。
        (
            "logout_token_lifetime",
            c().with_logout_token_lifetime(d.logout_token_lifetime() + second),
            TooLong,
        ),
        (
            "device_code_expires_in",
            c().with_device_code_expires_in(d.device_code_expires_in() + second),
            TooLong,
        ),
        (
            "pending_authz_capacity",
            c().with_pending_authz_capacity(d.pending_authz_capacity() + 1),
            TooLarge,
        ),
        (
            "authz_requests_per_source",
            c().with_authz_requests_per_source(d.authz_requests_per_source() + 1),
            TooLarge,
        ),
        (
            "delivered_code_max_failures",
            c().with_delivered_code_max_failures(d.delivered_code_max_failures() + 1),
            TooLarge,
        ),
        (
            "delivered_code_length",
            c().with_delivered_code_length(d.delivered_code_length() - 1),
            TooShort,
        ),
        (
            "device_poll_interval",
            c().with_device_poll_interval(d.device_poll_interval() - second),
            TooShort,
        ),
        (
            "logout_receiver_clock_skew",
            c().with_logout_receiver_clock_skew(d.logout_receiver_clock_skew() - MS),
            TooShort,
        ),
        (
            "delivered_code_alphabet",
            c().with_delivered_code_alphabet(format!("{}a", d.delivered_code_alphabet())),
            NotAllowed,
        ),
        // 既定は境界と一致しないので、上限（`api_key_max_lifetime`）を超える値にする。
        (
            "api_key_default_lifetime",
            c().with_api_key_default_lifetime(d.api_key_max_lifetime() + NS),
            TooLong,
        ),
    ];
    // 欄を足して表にも除外にも足さなければ失敗する。
    let mut covered: Vec<&str> = cases.iter().map(|(item, ..)| *item).collect();
    covered.extend(["notice_retry_cutoff", "change_feed_retention"]);
    let mut defaulted: Vec<&str> = config_fields()
        .iter()
        .filter(|(_, ty)| !ty.starts_with("Option<"))
        .map(|(name, _)| *name)
        .collect();
    covered.sort_unstable();
    defaulted.sort_unstable();
    assert_eq!(covered, defaulted);

    for (item, config, kind) in cases {
        assert_rejected(&config, item, kind);
    }
}

/// HOST-19: 既定値を持たない欄（型が `Option`）は `REQUIRED` と `UNSET_ALLOWED` の和と一致し、`new` はどれも埋めない。
#[test]
fn host_held_items_have_no_default() {
    let mut optional: Vec<&str> = config_fields()
        .iter()
        .filter(|(_, ty)| ty.starts_with("Option<"))
        .map(|(name, _)| *name)
        .collect();
    let mut required: Vec<&str> = REQUIRED.iter().map(|(name, _)| *name).collect();
    required.extend(UNSET_ALLOWED);
    optional.sort_unstable();
    required.sort_unstable();
    assert_eq!(optional, required);

    let c = AuthConfig::new();
    let defaults = [
        c.max_partition(),
        c.first_passkey_grant_ttl(),
        c.status_probe_interval(),
        c.status_snapshot_max_age(),
        c.external_login_flow_ttl(),
        c.outbox_lease(),
        c.rp_iat_future_tolerance(),
        c.client_assertion_max_lifetime(),
    ];
    // `provider_issuer` は型が `Duration` でないので配列の外で確かめる。
    assert_eq!(c.provider_issuer(), None);
    assert_eq!(defaults.len() + 1, required.len());
    assert!(defaults.iter().all(Option::is_none));
}

/// HOST-18: `AuthConfig` の全ての欄に、項目名で拒否される設定がある。欄を足して表を足さなければ失敗する。
#[test]
fn every_field_has_a_rejected_setting() {
    let mut fields: Vec<&str> = config_fields().iter().map(|(name, _)| *name).collect();
    assert!(!fields.is_empty());

    let zero = Duration::ZERO;
    let c = complete;
    let rejected: Vec<(&str, AuthConfig)> = vec![
        (
            "provider_issuer",
            c().with_provider_issuer("http://issuer.example.test"),
        ),
        ("notice_retry_cutoff", c().with_notice_retry_cutoff(zero)),
        (
            "change_feed_retention",
            c().with_change_feed_retention(zero),
        ),
        ("max_partition", c().with_max_partition(zero)),
        (
            "first_passkey_grant_ttl",
            c().with_first_passkey_grant_ttl(zero),
        ),
        (
            "status_probe_interval",
            c().with_status_probe_interval(zero),
        ),
        (
            "status_snapshot_max_age",
            c().with_status_snapshot_max_age(zero),
        ),
        (
            "external_login_flow_ttl",
            c().with_external_login_flow_ttl(zero),
        ),
        ("outbox_lease", c().with_outbox_lease(zero)),
        ("delivered_code_length", c().with_delivered_code_length(0)),
        (
            "delivered_code_alphabet",
            c().with_delivered_code_alphabet(""),
        ),
        (
            "logout_token_lifetime",
            c().with_logout_token_lifetime(zero),
        ),
        (
            "logout_receiver_clock_skew",
            c().with_logout_receiver_clock_skew(zero),
        ),
        (
            "session_absolute_lifetime",
            c().with_session_absolute_lifetime(zero),
        ),
        ("session_idle_timeout", c().with_session_idle_timeout(zero)),
        (
            "session_touch_interval",
            c().with_session_touch_interval(zero),
        ),
        ("ledger_mark_interval", c().with_ledger_mark_interval(zero)),
        ("reauth_window", c().with_reauth_window(zero)),
        ("passkey_state_ttl", c().with_passkey_state_ttl(zero)),
        ("pending_authz_ttl", c().with_pending_authz_ttl(zero)),
        ("clock_skew", c().with_clock_skew(zero)),
        (
            "rp_iat_future_tolerance",
            c().with_rp_iat_future_tolerance(zero),
        ),
        ("pending_authz_capacity", c().with_pending_authz_capacity(0)),
        (
            "authz_requests_per_source",
            c().with_authz_requests_per_source(0),
        ),
        (
            "delivered_code_max_failures",
            c().with_delivered_code_max_failures(0),
        ),
        (
            "session_country_retention",
            c().with_session_country_retention(zero),
        ),
        ("auth_code_ttl", c().with_auth_code_ttl(zero)),
        (
            "client_assertion_max_lifetime",
            c().with_client_assertion_max_lifetime(zero),
        ),
        ("rp_jwks_max_stale", c().with_rp_jwks_max_stale(zero)),
        ("delivered_code_ttl", c().with_delivered_code_ttl(zero)),
        (
            "device_code_expires_in",
            c().with_device_code_expires_in(zero),
        ),
        ("device_poll_interval", c().with_device_poll_interval(zero)),
        (
            "api_key_default_lifetime",
            c().with_api_key_default_lifetime(zero),
        ),
        ("api_key_max_lifetime", c().with_api_key_max_lifetime(zero)),
        ("invitation_ttl", c().with_invitation_ttl(zero)),
        ("outbound_timeout", c().with_outbound_timeout(zero)),
        (
            "issuance_transfer_wait",
            c().with_issuance_transfer_wait(zero),
        ),
    ];
    let mut listed: Vec<&str> = rejected.iter().map(|(name, _)| *name).collect();
    fields.sort_unstable();
    listed.sort_unstable();
    assert_eq!(fields, listed);
    // 上限を足した欄は、超える側も項目名で拒否される。
    let too_long = [
        (
            "client_assertion_max_lifetime",
            c().with_client_assertion_max_lifetime(secs(3_600)),
        ),
        (
            "external_login_flow_ttl",
            c().with_external_login_flow_ttl(secs(901)),
        ),
        (
            "rp_iat_future_tolerance",
            c().with_rp_iat_future_tolerance(secs(301)),
        ),
    ];
    for (item, config) in &rejected {
        assert_eq!(rejection(config).item(), *item);
    }
    for (item, config) in &too_long {
        assert_rejected(config, item, ConfigErrorKind::TooLong);
    }
}

/// 電話番号だけの招待の扱いは、どちらの値も検査を通る。
#[test]
fn both_phone_policies_pass_validation() {
    use fandhe_auth_core::db_contract::PhoneOnlyInvitation;
    for policy in [PhoneOnlyInvitation::Reject, PhoneOnlyInvitation::Allow] {
        assert!(
            complete()
                .with_phone_only_invitation(policy)
                .validate()
                .is_ok()
        );
    }
}

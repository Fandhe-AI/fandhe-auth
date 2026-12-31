//! 検査を通った設定からだけ組み立てられることの試験（#7771。`HOST-17`）。
//!
//! 数値は試験用で、要件の値ではない。〔仮想〕〔モック〕で、`HOST-17`・`HOST-18`・`LIB-4` を満たしたことを意味しない（`ACPT-7`）。

mod common;
mod host_config;

use std::time::Duration;

use fandhe_auth_core::auth_config::{AuthConfig, ConfigError, ConfigErrorKind};
use fandhe_auth_core::host_authorizer::Decision;
use fandhe_auth_minimal_host::{HostState, MinimalHost};
use host_config::{REQUIRED, Setter, config};

const HOUR: Duration = Duration::from_secs(60 * 60);
const DAY: Duration = Duration::from_secs(24 * 60 * 60);

fn build(config: &AuthConfig) -> Result<MinimalHost, ConfigError> {
    MinimalHost::new(config, common::ports(0, 1, Ok(Decision::Deny)))
}

fn assert_refused(config: &AuthConfig, item: &str, kind: ConfigErrorKind) {
    let error = build(config).expect_err("host must not be built");
    assert_eq!((error.item(), error.kind()), (item, kind));
}

/// 陽性対照: 正しい設定なら組み立てて起動でき、渡した設定を持つ。
#[test]
fn complete_config_builds_and_starts() {
    let config = config();
    let mut host = build(&config).expect("all required items are set");
    assert_eq!(host.config().config(), &config);
    assert_eq!(host.state(), HostState::Built);
    host.start().expect("built host starts");
    assert!(host.is_accepting());
}

#[test]
fn each_unset_required_item_is_refused() {
    assert_refused(&AuthConfig::new(), "max_partition", ConfigErrorKind::Unset);
    for (missing, _) in REQUIRED {
        let config = REQUIRED
            .iter()
            .filter(|(item, _)| *item != missing)
            .fold(AuthConfig::new(), |config, (_, set)| set(config));
        assert_refused(&config, missing, ConfigErrorKind::Unset);
    }
}

#[test]
fn out_of_range_values_are_refused() {
    use ConfigErrorKind::{NotAllowed, TooLarge, TooLong, TooShort, TooSmall};
    let cases: [(Setter, &str, ConfigErrorKind); 8] = [
        (
            |c| c.with_session_absolute_lifetime(HOUR * 25),
            "session_absolute_lifetime",
            TooLong,
        ),
        (|c| c.with_auth_code_ttl(HOUR), "auth_code_ttl", TooLong),
        (
            |c| c.with_auth_code_ttl(Duration::ZERO),
            "auth_code_ttl",
            TooShort,
        ),
        (
            |c| c.with_delivered_code_length(5),
            "delivered_code_length",
            TooShort,
        ),
        (
            |c| c.with_delivered_code_length(11),
            "delivered_code_length",
            TooLong,
        ),
        (
            |c| c.with_delivered_code_alphabet("abc"),
            "delivered_code_alphabet",
            NotAllowed,
        ),
        (
            |c| c.with_pending_authz_capacity(0),
            "pending_authz_capacity",
            TooSmall,
        ),
        (
            |c| c.with_delivered_code_max_failures(6),
            "delivered_code_max_failures",
            TooLarge,
        ),
    ];
    for (set, item, kind) in cases {
        assert_refused(&set(config()), item, kind);
    }
}

#[test]
fn relation_violations_are_refused() {
    use ConfigErrorKind::{TooLong, TooShort};
    let cases: [(Setter, &str, ConfigErrorKind); 7] = [
        // R ≥ F
        (
            |c| c.with_notice_retry_cutoff(DAY),
            "notice_retry_cutoff",
            TooShort,
        ),
        // F ≥ B
        (
            |c| c.with_max_partition(DAY * 8),
            "change_feed_retention",
            TooShort,
        ),
        // 写しの有効期間 ≥ 確認の周期
        (
            |c| c.with_status_snapshot_max_age(Duration::from_secs(30)),
            "status_snapshot_max_age",
            TooShort,
        ),
        // 無操作の期限 > T_touch
        (
            |c| c.with_session_idle_timeout(Duration::from_secs(60)),
            "session_idle_timeout",
            TooShort,
        ),
        // 保留の期間 ≥ passkey の state
        (
            |c| c.with_pending_authz_ttl(Duration::from_secs(4 * 60)),
            "pending_authz_ttl",
            TooShort,
        ),
        // RP の許容 ≥ T_skew
        (
            |c| c.with_rp_iat_future_tolerance(Duration::from_millis(1)),
            "rp_iat_future_tolerance",
            TooShort,
        ),
        // API Key の既定 ≤ 最大
        (
            |c| c.with_api_key_max_lifetime(DAY),
            "api_key_default_lifetime",
            TooLong,
        ),
    ];
    for (set, item, kind) in cases {
        assert_refused(&set(config()), item, kind);
    }
}

/// 誤りは項目名と種類だけを出し、渡した値を出さない（`SECR-23`）。
#[test]
fn errors_do_not_contain_the_configured_value() {
    let marker = "zq-marker-7771";
    let error =
        build(&config().with_delivered_code_alphabet(marker)).expect_err("host must not be built");
    assert_eq!(
        error.to_string(),
        "invalid delivered_code_alphabet: not allowed"
    );
    assert!(!format!("{error:?}").contains(marker));

    let error = build(&config().with_auth_code_ttl(Duration::from_secs(987_654)))
        .expect_err("host must not be built");
    assert_eq!(error.to_string(), "invalid auth_code_ttl: too long");
    assert!(!format!("{error:?}").contains("987654"));
}

//! `AuthConfig::validate` の公開 API からの試験（TASK-726 の 3/10。`HOST-17`）。
//!
//! 試験の数値は要件の値ではない。後の段の境界（B は 7 日未満・許可の期限は 5 分〜1 時間の内側）に掛からない値を選ぶ。

use std::time::Duration;

use fandhe_auth_core::auth_config::{AuthConfig, ConfigError, ConfigErrorKind};

const MINUTE: Duration = Duration::from_secs(60);

type Setter = fn(AuthConfig) -> AuthConfig;

/// 既定値の無い項目と、その設定の口。
const REQUIRED: [(&str, Setter); 6] = [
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
];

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

/// 各領域の検査が結線されていることの代表例（`RVPG-62`・`AMTH-8`・`RVPG-9`・`SESS-18`・`PLG-4`・`AUDB-23`）。
#[test]
fn values_outside_existing_checks_are_rejected() {
    use ConfigErrorKind::{NotAllowed, NotRepresentable, NotWholeSeconds, TooLong, TooShort};

    let cases = [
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

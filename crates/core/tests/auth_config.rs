//! `AuthConfig` の既定値と `with_*` の試験（TASK-726 の 1/10。`HOST-17`）。

use std::time::Duration;

use fandhe_auth_core::auth_config::AuthConfig;

const SEVEN_DAYS: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// RVPG-30: R・F の既定値は 7 日。
#[test]
fn new_has_seven_day_retention() {
    let c = AuthConfig::new();
    assert_eq!(c.notice_retry_cutoff(), SEVEN_DAYS);
    assert_eq!(c.change_feed_retention(), SEVEN_DAYS);
}

/// HOST-17・HOST-19・IDLK-22・RVPG-62・PLG-4・AUDB-23: 未決・組込み先の値は未設定。
#[test]
fn new_leaves_undecided_values_unset() {
    let c = AuthConfig::new();
    assert_eq!(c.max_partition(), None);
    assert_eq!(c.first_passkey_grant_ttl(), None);
    assert_eq!(c.status_probe_interval(), None);
    assert_eq!(c.status_snapshot_max_age(), None);
    assert_eq!(c.external_login_flow_ttl(), None);
    assert_eq!(c.outbox_lease(), None);
}

/// AMTH-8・LIFE-63: コードの長さの既定は 6、文字集合は数字だけ。
#[test]
fn new_has_default_delivered_code_format() {
    let c = AuthConfig::new();
    assert_eq!(c.delivered_code_length(), 6);
    assert_eq!(c.delivered_code_alphabet(), "0123456789");
}

#[test]
fn default_equals_new() {
    assert_eq!(AuthConfig::default(), AuthConfig::new());
}

/// 各 `with_*` は当該の欄だけを変える。
#[test]
fn with_setters_change_only_their_field() {
    let d = Duration::from_secs(42);
    let base = AuthConfig::new();

    let c = base.clone().with_notice_retry_cutoff(d);
    assert_eq!(c.notice_retry_cutoff(), d);
    assert_eq!(c.with_notice_retry_cutoff(SEVEN_DAYS), base);

    let c = base.clone().with_change_feed_retention(d);
    assert_eq!(c.change_feed_retention(), d);
    assert_eq!(c.with_change_feed_retention(SEVEN_DAYS), base);

    let c = base.clone().with_max_partition(d);
    assert_eq!(c.max_partition(), Some(d));
    assert_eq!(c.notice_retry_cutoff(), SEVEN_DAYS);

    let c = base.clone().with_first_passkey_grant_ttl(d);
    assert_eq!(c.first_passkey_grant_ttl(), Some(d));
    assert_eq!(c.max_partition(), None);

    let c = base.clone().with_status_probe_interval(d);
    assert_eq!(c.status_probe_interval(), Some(d));
    assert_eq!(c.status_snapshot_max_age(), None);

    let c = base.clone().with_status_snapshot_max_age(d);
    assert_eq!(c.status_snapshot_max_age(), Some(d));
    assert_eq!(c.status_probe_interval(), None);

    let c = base.clone().with_external_login_flow_ttl(d);
    assert_eq!(c.external_login_flow_ttl(), Some(d));
    assert_eq!(c.status_snapshot_max_age(), None);

    let c = base.clone().with_outbox_lease(d);
    assert_eq!(c.outbox_lease(), Some(d));
    assert_eq!(c.external_login_flow_ttl(), None);

    let c = base.clone().with_delivered_code_length(8);
    assert_eq!(c.delivered_code_length(), 8);
    assert_eq!(c.delivered_code_alphabet(), "0123456789");

    let c = base.with_delivered_code_alphabet("abc");
    assert_eq!(c.delivered_code_alphabet(), "abc");
    assert_eq!(c.delivered_code_length(), 6);
}

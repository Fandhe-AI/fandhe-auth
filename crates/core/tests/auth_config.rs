//! `AuthConfig` の既定値と `with_*` の試験（TASK-726 の 1/10。`HOST-17`）。

use std::time::Duration;

use fandhe_auth_core::auth_config::AuthConfig;
use fandhe_auth_core::outbound_http::NOTICE_AND_JWKS_TIMEOUT;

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

/// SESS-19・SESS-20・SESS-39・PKEY-12・OPRV-24・CLM-20: 時間の欄の初期値。
#[test]
fn new_has_default_time_values() {
    let c = AuthConfig::new();
    assert_eq!(c.session_idle_timeout(), Duration::from_secs(3_600));
    assert_eq!(c.session_touch_interval(), Duration::from_secs(60));
    assert_eq!(c.ledger_mark_interval(), Duration::from_secs(60));
    assert_eq!(c.reauth_window(), Duration::from_secs(300));
    assert_eq!(c.passkey_state_ttl(), Duration::from_secs(300));
    assert_eq!(c.pending_authz_ttl(), Duration::from_secs(600));
    assert_eq!(c.clock_skew(), Duration::from_secs(5));
    assert_eq!(c.rp_iat_future_tolerance(), None);
}

/// 時間の欄の `with_*` は当該の欄だけを変える。
#[test]
fn time_setters_change_only_their_field() {
    let d = Duration::from_secs(42);
    let base = AuthConfig::new();

    let c = base.clone().with_session_idle_timeout(d);
    assert_eq!(c.session_idle_timeout(), d);
    assert_eq!(
        c.with_session_idle_timeout(Duration::from_secs(3_600)),
        base
    );

    let c = base.clone().with_session_touch_interval(d);
    assert_eq!(c.session_touch_interval(), d);
    assert_eq!(c.with_session_touch_interval(Duration::from_secs(60)), base);

    let c = base.clone().with_ledger_mark_interval(d);
    assert_eq!(c.ledger_mark_interval(), d);
    assert_eq!(c.with_ledger_mark_interval(Duration::from_secs(60)), base);

    let c = base.clone().with_reauth_window(d);
    assert_eq!(c.reauth_window(), d);
    assert_eq!(c.with_reauth_window(Duration::from_secs(300)), base);

    let c = base.clone().with_passkey_state_ttl(d);
    assert_eq!(c.passkey_state_ttl(), d);
    assert_eq!(c.with_passkey_state_ttl(Duration::from_secs(300)), base);

    let c = base.clone().with_pending_authz_ttl(d);
    assert_eq!(c.pending_authz_ttl(), d);
    assert_eq!(c.with_pending_authz_ttl(Duration::from_secs(600)), base);

    let c = base.clone().with_clock_skew(d);
    assert_eq!(c.clock_skew(), d);
    assert_eq!(c.with_clock_skew(Duration::from_secs(5)), base);

    let c = base.with_rp_iat_future_tolerance(d);
    assert_eq!(c.rp_iat_future_tolerance(), Some(d));
    assert_eq!(c.max_partition(), None);
}

/// AMTH-8・LIFE-63: コードの長さの既定は 6、文字集合は数字だけ。
#[test]
fn new_has_default_delivered_code_format() {
    let c = AuthConfig::new();
    assert_eq!(c.delivered_code_length(), 6);
    assert_eq!(c.delivered_code_alphabet(), "0123456789");
}

/// RVPG-9・CLM-20: `logout_token` の期限の既定は 120 秒、受け手の許容幅の既定は 5 秒。
#[test]
fn new_has_default_logout_token_times() {
    let c = AuthConfig::new();
    assert_eq!(c.logout_token_lifetime(), Duration::from_secs(120));
    assert_eq!(c.logout_receiver_clock_skew(), Duration::from_secs(5));
}

/// SESS-18: 認証セッションの絶対期限の既定値は 24 時間。
#[test]
fn new_has_default_session_absolute_lifetime() {
    let c = AuthConfig::new();
    assert_eq!(
        c.session_absolute_lifetime(),
        Duration::from_secs(24 * 60 * 60)
    );
}

/// OPRV-24・THRT-30・AMTH-9・LIFE-63: 件数の欄の初期値。
#[test]
fn new_has_default_limit_values() {
    let c = AuthConfig::new();
    assert_eq!(c.pending_authz_capacity(), 60_000);
    assert_eq!(c.authz_requests_per_source(), 1_000);
    assert_eq!(c.delivered_code_max_failures(), 5);
}

/// 件数の欄の `with_*` は当該の欄だけを変える。
#[test]
fn limit_setters_change_only_their_field() {
    let base = AuthConfig::new();

    let c = base.clone().with_pending_authz_capacity(2);
    assert_eq!(c.pending_authz_capacity(), 2);
    assert_eq!(c.with_pending_authz_capacity(60_000), base);

    let c = base.clone().with_authz_requests_per_source(2);
    assert_eq!(c.authz_requests_per_source(), 2);
    assert_eq!(c.with_authz_requests_per_source(1_000), base);

    let c = base.clone().with_delivered_code_max_failures(2);
    assert_eq!(c.delivered_code_max_failures(), 2);
    assert_eq!(c.with_delivered_code_max_failures(5), base);
}

/// UISF-9・OPRV-36・OCL-34・AMTH-9・DGRT-21・AMTH-19・OCL-25: 保持期間・コード・assertion・JWKS・device flow・API Key の欄の初期値。
#[test]
fn new_has_default_values_of_the_later_items() {
    let c = AuthConfig::new();
    assert_eq!(
        c.session_country_retention(),
        Duration::from_secs(30 * 86_400)
    );
    assert_eq!(c.auth_code_ttl(), Duration::from_secs(60));
    assert_eq!(c.client_assertion_max_lifetime(), None);
    assert_eq!(c.rp_jwks_max_stale(), Duration::from_secs(3_600));
    assert_eq!(c.delivered_code_ttl(), Duration::from_secs(600));
    assert_eq!(c.device_code_expires_in(), Duration::from_secs(600));
    assert_eq!(c.device_poll_interval(), Duration::from_secs(5));
    assert_eq!(
        c.api_key_default_lifetime(),
        Duration::from_secs(30 * 86_400)
    );
    assert_eq!(c.api_key_max_lifetime(), Duration::from_secs(366 * 86_400));
}

/// 招待の有効期間は既定 24 時間で、`with_invitation_ttl` は当該の欄だけを変える（`LIFE-17`）。
#[test]
fn invitation_ttl_defaults_to_24_hours() {
    let base = AuthConfig::new();
    let day = Duration::from_secs(86_400);
    assert_eq!(base.invitation_ttl(), day);
    let changed = base.clone().with_invitation_ttl(day * 2);
    assert_eq!(changed.invitation_ttl(), day * 2);
    assert_eq!(changed.with_invitation_ttl(day), base);
}

/// 打ち切り時間は既定 10 秒で、設定しても失効の通知と公開鍵の取得の固定値（2 秒）は変わらない（`D-2026-12-28-4`）。
#[test]
fn outbound_timeout_defaults_to_10_seconds() {
    let base = AuthConfig::new();
    assert_eq!(base.outbound_timeout(), Duration::from_secs(10));
    let changed = base.clone().with_outbound_timeout(Duration::from_secs(30));
    assert_eq!(changed.outbound_timeout(), Duration::from_secs(30));
    assert_eq!(changed.with_outbound_timeout(Duration::from_secs(10)), base);
    assert_eq!(NOTICE_AND_JWKS_TIMEOUT, Duration::from_secs(2));
}

/// 保持期間・コード・assertion・JWKS・device flow・API Key の欄の `with_*` は当該の欄だけを変える。
#[test]
fn later_setters_change_only_their_field() {
    type Set = fn(AuthConfig, Duration) -> AuthConfig;
    type Get = fn(&AuthConfig) -> Duration;
    let base = AuthConfig::new();
    let d = Duration::from_secs(42);
    let cases: [(Set, Get); 8] = [
        (
            AuthConfig::with_session_country_retention,
            AuthConfig::session_country_retention,
        ),
        (AuthConfig::with_auth_code_ttl, AuthConfig::auth_code_ttl),
        (
            AuthConfig::with_rp_jwks_max_stale,
            AuthConfig::rp_jwks_max_stale,
        ),
        (
            AuthConfig::with_delivered_code_ttl,
            AuthConfig::delivered_code_ttl,
        ),
        (
            AuthConfig::with_device_code_expires_in,
            AuthConfig::device_code_expires_in,
        ),
        (
            AuthConfig::with_device_poll_interval,
            AuthConfig::device_poll_interval,
        ),
        (
            AuthConfig::with_api_key_default_lifetime,
            AuthConfig::api_key_default_lifetime,
        ),
        (
            AuthConfig::with_api_key_max_lifetime,
            AuthConfig::api_key_max_lifetime,
        ),
    ];
    for (set, get) in cases {
        let changed = set(base.clone(), d);
        assert_eq!(get(&changed), d);
        assert_eq!(set(changed, get(&base)), base);
    }
    let c = base.clone().with_client_assertion_max_lifetime(d);
    assert_eq!(c.client_assertion_max_lifetime(), Some(d));
    assert_ne!(c, base);
    assert_eq!(c.rp_iat_future_tolerance(), None);
    let c = base
        .clone()
        .with_provider_issuer("https://issuer.example.test");
    assert_eq!(base.provider_issuer(), None);
    assert_eq!(c.provider_issuer(), Some("https://issuer.example.test"));
    assert_ne!(c, base);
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

    let c = base.clone().with_logout_token_lifetime(d);
    assert_eq!(c.logout_token_lifetime(), d);
    assert_eq!(c.with_logout_token_lifetime(Duration::from_secs(120)), base);

    let c = base.clone().with_logout_receiver_clock_skew(d);
    assert_eq!(c.logout_receiver_clock_skew(), d);
    assert_eq!(
        c.with_logout_receiver_clock_skew(Duration::from_secs(5)),
        base
    );

    let c = base.clone().with_session_absolute_lifetime(d);
    assert_eq!(c.session_absolute_lifetime(), d);
    assert_eq!(
        c.with_session_absolute_lifetime(Duration::from_secs(24 * 60 * 60)),
        base
    );

    let c = base.with_delivered_code_alphabet("abc");
    assert_eq!(c.delivered_code_alphabet(), "abc");
    assert_eq!(c.delivered_code_length(), 6);
}

/// 電話番号だけの招待は、`new`・`default` のどちらでも拒否で、明示の設定だけが許す（`D-2026-12-27-2` の (3)(e)）。
#[test]
fn phone_only_invitation_is_rejected_unless_set() {
    use fandhe_auth_core::db_contract::PhoneOnlyInvitation;
    assert_eq!(
        AuthConfig::new().phone_only_invitation(),
        PhoneOnlyInvitation::Reject
    );
    assert_eq!(
        AuthConfig::default().phone_only_invitation(),
        PhoneOnlyInvitation::Reject
    );
    let allowed = AuthConfig::new().with_phone_only_invitation(PhoneOnlyInvitation::Allow);
    assert_eq!(allowed.phone_only_invitation(), PhoneOnlyInvitation::Allow);
    // 当該の欄だけを変える。
    let back = allowed.with_phone_only_invitation(PhoneOnlyInvitation::Reject);
    assert_eq!(back, AuthConfig::new());
}

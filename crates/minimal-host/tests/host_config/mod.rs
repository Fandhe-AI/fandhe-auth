//! 結合試験が `MinimalHost` を組み立てるための設定（置き場はここ 1 か所）。
//!
//! 値は試験用で、要件の値でも推奨値でもない。

use std::time::Duration;

use fandhe_auth_core::auth_config::AuthConfig;

const MINUTE: Duration = Duration::from_secs(60);

pub type Setter = fn(AuthConfig) -> AuthConfig;

/// 既定値の無い項目と、その設定の口。
pub const REQUIRED: [(&str, Setter); 9] = [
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
    ("provider_issuer", |c| {
        c.with_provider_issuer("https://issuer.example.test")
    }),
];

/// 必須の項目を全て入れた設定。
pub fn config() -> AuthConfig {
    REQUIRED
        .iter()
        .fold(AuthConfig::new(), |config, (_, set)| set(config))
}

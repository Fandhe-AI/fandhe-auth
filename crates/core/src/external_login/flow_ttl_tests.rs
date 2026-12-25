//! 期限の検査の試験（`PLG-4`・`HOST-17`）。数値は要件の値ではない。

use std::time::Duration;

use super::flow_ttl::{FlowExpiry, FlowTtl, FlowTtlError};
use super::{
    BeginRequest, BrowserBinding, ConnectionId, ConnectionLookup, FlowId, FlowPurpose, PluginId,
    RegisteredConnection,
};
use crate::auth_config::AuthConfig;
use fandhe_auth_secret::SecretString;

fn cfg(d: Duration) -> AuthConfig {
    AuthConfig::new().with_external_login_flow_ttl(d)
}

fn ttl(d: Duration) -> Result<FlowTtl, FlowTtlError> {
    FlowTtl::from_config(&cfg(d))
}

struct One;

impl ConnectionLookup for One {
    fn lookup(&self, id: &ConnectionId) -> Option<RegisteredConnection> {
        Some(RegisteredConnection::new(
            id.clone(),
            PluginId::new("plugin-a").unwrap(),
        ))
    }
}

/// 試験の補助: 期限の時刻が `ms` の `FlowExpiry` を、本番と同じ検査の経路で作る（TTL 1 ms）。
pub(crate) fn expiry_at(ms: i64) -> FlowExpiry {
    ttl(Duration::from_millis(1))
        .unwrap()
        .expires_at(ms - 1)
        .unwrap()
}

#[test]
fn host_17_unset_ttl_is_rejected() {
    assert_eq!(
        FlowTtl::from_config(&AuthConfig::new()),
        Err(FlowTtlError::Unset)
    );
}

#[test]
fn host_17_sub_millisecond_ttl_is_rejected_and_one_ms_is_accepted() {
    assert_eq!(ttl(Duration::ZERO), Err(FlowTtlError::TooShort));
    assert_eq!(
        ttl(Duration::from_nanos(999_999)),
        Err(FlowTtlError::TooShort)
    );
    assert!(ttl(Duration::from_millis(1)).is_ok());
    // 1.9 ms は切り捨てて 1 ms（期限が短くなる側）。
    let t = ttl(Duration::from_micros(1_900)).unwrap();
    assert_eq!(t.expires_at(10).unwrap().as_millis(), 11);
}

#[test]
fn plg_4_ttl_over_fifteen_minutes_is_rejected_and_fifteen_minutes_is_accepted() {
    let max = Duration::from_secs(15 * 60);
    assert!(ttl(max).is_ok());
    assert_eq!(
        ttl(max + Duration::from_nanos(1)),
        Err(FlowTtlError::TooLong)
    );
}

#[test]
fn host_17_unrepresentable_ttl_is_rejected() {
    let max = u64::try_from(i64::MAX).unwrap();
    // ミリ秒で表せる最大の値は、上限の超過で拒否する。
    assert_eq!(ttl(Duration::from_millis(max)), Err(FlowTtlError::TooLong));
    assert_eq!(
        ttl(Duration::from_millis(max + 1)),
        Err(FlowTtlError::NotRepresentable)
    );
    assert_eq!(ttl(Duration::MAX), Err(FlowTtlError::NotRepresentable));
}

#[test]
fn audb_16_expiry_sum_has_no_overflow_or_wrap() {
    let t = ttl(Duration::from_millis(10)).unwrap();
    assert_eq!(t.expires_at(i64::MAX - 10).unwrap().as_millis(), i64::MAX);
    assert_eq!(
        t.expires_at(i64::MAX - 9),
        Err(FlowTtlError::NotRepresentable)
    );
    assert_eq!(t.expires_at(-25).unwrap().as_millis(), -15);
}

#[test]
fn plg_4_begin_expiry_comes_from_the_config_not_a_literal() {
    for (ttl_ms, now) in [(7_u64, 100_i64), (13, 100)] {
        let t = ttl(Duration::from_millis(ttl_ms)).unwrap();
        let expiry = t.expires_at(now).unwrap();
        let req = BeginRequest::new(
            ConnectionId::new("corp-idp").unwrap(),
            FlowPurpose::Login,
            BrowserBinding::new(SecretString::new("v".to_owned())),
        );
        let out = super::begin_external_login(
            &req,
            &One,
            &super::plugin_check_tests::registry_of(&["plugin-a"]),
            FlowId::new("flow-1").unwrap(),
            expiry,
            super::BeginPorts {
                rng: &super::state_tests::Seq::new(),

                binding: &super::binding_tests::MapPort::new(),

                digest: &super::pkce_tests::NullDigest,
                verifier_cipher: &super::pkce_tests::MapCipher::new(),
                nonce: &super::nonce_tests::MapNoncePort::new(),
            },
        )
        .unwrap();
        assert_eq!(
            out.flow_state().expires_at_ms(),
            now + i64::try_from(ttl_ms).unwrap()
        );
    }
}

#[test]
fn host_17_error_names_the_item_and_never_the_value() {
    let e = ttl(Duration::ZERO).unwrap_err();
    let shown = format!("{e} {e:?}");
    assert!(format!("{e}").contains("external_login_flow_ttl"));
    assert!(!shown.contains("0ns") && !shown.contains("Duration"));
}

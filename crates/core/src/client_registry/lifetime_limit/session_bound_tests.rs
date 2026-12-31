//! 寿命と認証セッションの絶対期限の関係（`SESS-25`）の試験。数値は要件の値ではない。

use std::time::Duration;

use super::tests::entry;
use super::{
    CommonLifetimeMax, FirstPartyRpLifetimeMax, LifetimeLimitReason as R,
    RegistrationLifetimeLimits, StatelessExceptionLifetimeMax, check_session_bound_lifetime,
};
use crate::auth_config::{AuthConfig, ValidConfig};
use crate::client_registry::load::{LoadFailure, load_registrations};
use crate::client_registry::tests::base;
use crate::client_registry::{ClientType, LifetimeSecs};
use crate::session_value::lifetime::SessionAbsoluteLifetime;

const HOUR: u64 = 3_600;

fn valid(session: u64) -> ValidConfig {
    let m = Duration::from_secs(60);
    AuthConfig::new()
        .with_max_partition(m)
        .with_first_passkey_grant_ttl(m * 10)
        .with_status_probe_interval(m)
        .with_status_snapshot_max_age(m * 2)
        .with_external_login_flow_ttl(m * 5)
        .with_outbox_lease(m)
        .with_rp_iat_future_tolerance(m)
        .with_client_assertion_max_lifetime(m)
        .with_provider_issuer("https://issuer.example.test")
        .with_session_absolute_lifetime(Duration::from_secs(session))
        .validate()
        .expect("valid config")
}

fn verdict(lifetime: u64, session: u64) -> Result<(), R> {
    let mut c = base("n", ClientType::Public);
    c.token_lifetime_secs = LifetimeSecs(lifetime);
    let limit = SessionAbsoluteLifetime::from_config(valid(session).config()).expect("in range");
    check_session_bound_lifetime(&c, limit).map_err(|e| e.reason())
}

#[test]
fn sess25_lifetime_is_bounded_by_the_session_lifetime() {
    for session in [24 * HOUR, 12 * HOUR] {
        assert_eq!(verdict(session, session), Ok(()));
        assert_eq!(
            verdict(session + 1, session),
            Err(R::ExceedsSessionLifetime)
        );
        assert_eq!(verdict(u64::MAX, session), Err(R::ExceedsSessionLifetime));
    }
}

#[test]
fn sess25_the_checked_loader_rejects_all_when_one_exceeds() {
    let load = |second: i64| {
        load_registrations(
            &valid(HOUR),
            RegistrationLifetimeLimits::new(
                CommonLifetimeMax::new(u64::MAX),
                FirstPartyRpLifetimeMax::new(u64::MAX),
                StatelessExceptionLifetimeMax::new(u64::MAX),
            ),
            vec![entry("a", 60, 60), entry("b", second, second)],
        )
    };
    assert_eq!(load(3_600).expect("must load").len(), 2);
    let e = load(3_601).expect_err("must reject all");
    assert_eq!(e.index(), Some(1));
    assert!(matches!(
        e.failure(),
        LoadFailure::RejectedLifetime(r) if r.reason() == R::ExceedsSessionLifetime
    ));
    assert!(!e.to_string().contains("3601"));
}

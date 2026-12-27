//! 設定と登録の両方が通ったときだけ組み立てられることの試験（`HOST-17`・`SESS-25`・`OCL-7`）。
//!
//! 数値は試験用で、要件の値ではない。〔仮想〕〔モック〕で、行を満たしたことを意味しない（`ACPT-7`）。

mod common;
mod host_config;

use fandhe_auth_core::auth_config::{AuthConfig, ConfigErrorKind};
use fandhe_auth_core::client_registry::{
    CommonLifetimeMax, FirstPartyRpLifetimeMax, RegistrationEntry, RegistrationLifetimeLimits,
    RegistrationLoadErrorKind, RegistrationValue as V, StatelessExceptionLifetimeMax,
};
use fandhe_auth_core::host_authorizer::Decision;
use fandhe_auth_minimal_host::{HostBuildError, MemoryStore, MinimalHost};
use host_config::config;

fn entry(client_type: &str) -> RegistrationEntry {
    let text = |s: &str| V::Text(s.to_owned());
    let list = |v: &[&str]| V::TextList(v.iter().map(|s| (*s).to_owned()).collect());
    let items = [
        ("client_id", text("a")),
        ("client_name", text("Example App")),
        ("client_type", text(client_type)),
        ("redirect_uris", list(&["https://app.example/cb"])),
        ("default_scopes", list(&["openid"])),
        ("grantable_scopes", list(&[])),
        ("token_lifetime_secs", V::Integer(60)),
        ("declared_max_lifetime_secs", V::Integer(60)),
        ("dpop_required", V::Flag(false)),
        ("first_party_rp", V::Flag(false)),
        ("stateless_verification_only", V::Flag(false)),
    ];
    RegistrationEntry::new(items.into_iter().map(|(n, v)| (n.to_owned(), v)).collect())
}

fn build(
    config: &AuthConfig,
    entries: Vec<RegistrationEntry>,
) -> Result<MinimalHost, HostBuildError> {
    let limits = RegistrationLifetimeLimits::new(
        CommonLifetimeMax::new(3_600),
        FirstPartyRpLifetimeMax::new(3_600),
        StatelessExceptionLifetimeMax::new(3_600),
    );
    MinimalHost::with_registrations(
        config,
        common::ports(0, 1, Ok(Decision::Deny)),
        MemoryStore::new(),
        limits,
        entries,
    )
}

/// 陽性対照: 両方が正しければ組み立てて起動でき、件数を持つ。
#[test]
fn valid_config_and_registrations_build_and_start() {
    let mut host = build(&config(), vec![entry("public")]).expect("both pass");
    assert_eq!(host.registration_count(), Some(1));
    host.start().expect("built host starts");
    assert!(host.is_accepting());
}

#[test]
fn a_rejected_config_builds_nothing() {
    let error = build(&AuthConfig::new(), vec![entry("public")]).expect_err("config rejected");
    let HostBuildError::Config(e) = error else {
        panic!("expected a config rejection");
    };
    assert_eq!(e.kind(), ConfigErrorKind::Unset);
}

#[test]
fn a_rejected_registration_builds_nothing_and_hides_the_value() {
    let marker: String = ['z', 'q', 'x', '7'].iter().cycle().take(20).collect();
    let error = build(&config(), vec![entry(&marker)]).expect_err("registration rejected");
    assert!(!format!("{error} {error:?}").contains(&marker));
    let HostBuildError::Registrations(e) = error else {
        panic!("expected a registration rejection");
    };
    assert_eq!(e.kind(), RegistrationLoadErrorKind::InvalidItem);
    assert_eq!(e.item(), Some("client_type"));
    assert_eq!(e.index(), Some(0));
}

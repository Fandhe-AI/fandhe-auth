//! 「ステートレス検証のみ」の印と例外の上限の検査の試験（`OCL-10`。TASK-299 4/6・#467）。期待はリテラルで持つ。
//! 120・121・7654321 などは試験の値で、要件の値ではない。境界の網羅は `stateless_exception_boundary_tests`、`exp − iat` の一致は `stateless_exception_issued_tests`（#468）。

use super::tests::REQUIRED_NAMES;
use super::{
    CommonLifetimeMax, FirstPartyRpLifetimeMax, LifetimeLimitReason as R,
    StatelessExceptionLifetimeMax, check_stateless_exception_lifetime,
};
use crate::client_registry::load::{LoadFailure, RegistrationEntry, RegistrationValue as V};
use crate::client_registry::tests::base;
use crate::client_registry::unbound::load_registrations;
use crate::client_registry::{ClientType, LifetimeSecs};

pub(super) fn verdict(mark: bool, lifetime: u64, max: u64) -> Result<(), R> {
    let mut c = base("n", ClientType::Public);
    c.stateless_verification_only = mark;
    c.token_lifetime_secs = LifetimeSecs(lifetime);
    check_stateless_exception_lifetime(&c, StatelessExceptionLifetimeMax::new(max))
        .map_err(|e| e.reason())
}

/// 宣言した上限は寿命と同じにし、先に `ExceedsDeclaredMax` が出ないようにする。
pub(super) fn entry(id: &str, lifetime: i64, first_party: bool, mark: bool) -> RegistrationEntry {
    let t = |s: &str| V::Text(s.to_owned());
    let l = |v: &[&str]| V::TextList(v.iter().map(|s| (*s).to_owned()).collect());
    let values = [
        t(id),
        t("n"),
        t("public"),
        l(&["https://x.example/cb"]),
        l(&["openid"]),
        l(&["openid"]),
        V::Integer(lifetime),
        V::Integer(lifetime),
        V::Flag(false),
        V::Flag(first_party),
        V::Flag(mark),
    ];
    RegistrationEntry::new(
        REQUIRED_NAMES
            .iter()
            .map(|n| (*n).to_owned())
            .zip(values)
            .collect(),
    )
}

fn load(entries: Vec<RegistrationEntry>, l: u64, max: u64) -> Result<usize, ()> {
    load_registrations(
        entries,
        crate::provider_profile::ProviderProfile::Production,
        CommonLifetimeMax::new(u64::MAX),
        FirstPartyRpLifetimeMax::new(l),
        StatelessExceptionLifetimeMax::new(max),
    )
    .map(|r| r.len())
    .map_err(|_| ())
}

#[test]
fn ocl10_marked_at_limit_is_accepted_and_one_over_is_rejected() {
    assert_eq!(verdict(true, 120, 120), Ok(()));
    assert_eq!(verdict(true, 121, 120), Err(R::StatelessExceptionOverLimit));
}

#[test]
fn ocl10_unmarked_registration_is_outside_the_exception() {
    assert_eq!(verdict(false, 121, 120), Ok(()));
}

#[test]
fn ocl10_rejection_names_the_lifetime_item_without_values() {
    let mut c = base("n", ClientType::Public);
    c.stateless_verification_only = true;
    c.token_lifetime_secs = LifetimeSecs(7_654_321);
    let e = check_stateless_exception_lifetime(&c, StatelessExceptionLifetimeMax::new(1_234_567))
        .expect_err("rej");
    assert_eq!(e.item(), "token_lifetime_secs");
    for s in [e.to_string(), format!("{e:?}")] {
        assert!(!s.contains("7654321") && !s.contains("1234567"), "{s}");
    }
}

#[test]
fn ocl10_extreme_values_do_not_overflow() {
    assert_eq!(verdict(true, u64::MAX, u64::MAX), Ok(()));
    assert_eq!(
        verdict(true, u64::MAX, u64::MAX - 1),
        Err(R::StatelessExceptionOverLimit)
    );
}

#[test]
fn ocl10_debug_of_the_limit_does_not_show_the_value() {
    let s = format!("{:?}", StatelessExceptionLifetimeMax::new(7_654_321));
    assert!(!s.contains("7654321"), "{s}");
}

#[test]
fn ocl10_loader_always_applies_the_exception_and_rejects_all() {
    let e = load_registrations(
        vec![entry("a", 120, false, true), entry("b", 121, false, true)],
        crate::provider_profile::ProviderProfile::Production,
        CommonLifetimeMax::new(u64::MAX),
        FirstPartyRpLifetimeMax::new(u64::MAX),
        StatelessExceptionLifetimeMax::new(120),
    )
    .expect_err("must reject all");
    assert_eq!(e.index(), Some(1));
    assert!(matches!(
        e.failure(),
        LoadFailure::RejectedLifetime(r) if r.reason() == R::StatelessExceptionOverLimit
    ));
    let ok = load(
        vec![entry("a", 120, false, true), entry("b", 121, false, false)],
        u64::MAX,
        120,
    );
    assert_eq!(ok, Ok(2));
}

#[test]
fn ocl10_first_party_limit_still_applies_to_a_marked_registration() {
    let e = load_registrations(
        vec![entry("a", 301, true, true)],
        crate::provider_profile::ProviderProfile::Production,
        CommonLifetimeMax::new(u64::MAX),
        FirstPartyRpLifetimeMax::new(300),
        StatelessExceptionLifetimeMax::new(u64::MAX),
    )
    .expect_err("L must still apply");
    assert!(matches!(
        e.failure(),
        LoadFailure::RejectedLifetime(r) if r.reason() == R::FirstPartyRpOverLimit
    ));
}

#[test]
fn ocl10_load_rejection_text_does_not_contain_the_values() {
    let e = load_registrations(
        vec![entry("a", 7_654_321, false, true)],
        crate::provider_profile::ProviderProfile::Production,
        CommonLifetimeMax::new(u64::MAX),
        FirstPartyRpLifetimeMax::new(u64::MAX),
        StatelessExceptionLifetimeMax::new(1_234_567),
    )
    .expect_err("reject");
    for s in [e.to_string(), format!("{e:?}")] {
        assert!(!s.contains("7654321") && !s.contains("1234567"), "{s}");
    }
}

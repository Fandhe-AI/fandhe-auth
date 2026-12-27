//! 自社 RP 向けの寿命の上限 L の検査の試験（`OCL-9`。TASK-299 1/6・#464）。期待は実装から導かず、リテラルで持つ。
//! 300・301・7654321 などは試験の値で、要件の値ではない。L の境界の網羅は `first_party_boundary_tests`（#465）、発行の `exp − iat` の集計は `first_party_issued_tests`（#466）。

use super::tests::REQUIRED_NAMES;
use super::{
    CommonLifetimeMax, FirstPartyRpLifetimeMax, LifetimeLimitReason as R,
    StatelessExceptionLifetimeMax, check_first_party_rp_lifetime,
};
use crate::client_registry::load::{LoadFailure, RegistrationEntry, RegistrationValue as V};
use crate::client_registry::tests::base;
use crate::client_registry::unbound::load_registrations;
use crate::client_registry::{ClientType, LifetimeSecs};

pub(super) fn verdict(first_party: bool, lifetime: u64, l: u64) -> Result<(), R> {
    let mut c = base("n", ClientType::Public);
    c.first_party_rp = first_party;
    c.token_lifetime_secs = LifetimeSecs(lifetime);
    check_first_party_rp_lifetime(&c, FirstPartyRpLifetimeMax::new(l)).map_err(|e| e.reason())
}

#[test]
fn ocl9_first_party_at_l_is_accepted_and_one_over_is_rejected() {
    assert_eq!(verdict(true, 300, 300), Ok(()));
    assert_eq!(verdict(true, 299, 300), Ok(()));
    assert_eq!(verdict(true, 301, 300), Err(R::FirstPartyRpOverLimit));
}

#[test]
fn ocl9_rejection_names_the_lifetime_item() {
    let mut c = base("n", ClientType::Public);
    c.first_party_rp = true;
    c.token_lifetime_secs = LifetimeSecs(301);
    let e = check_first_party_rp_lifetime(&c, FirstPartyRpLifetimeMax::new(300)).expect_err("rej");
    assert_eq!(e.item(), "token_lifetime_secs");
}

#[test]
fn ocl9_first_party_check_leaves_unmarked_to_the_unmarked_check() {
    assert_eq!(verdict(false, 301, 300), Ok(()));
}

#[test]
fn ocl9_extreme_values_do_not_overflow() {
    assert_eq!(verdict(true, u64::MAX, u64::MAX), Ok(()));
    assert_eq!(
        verdict(true, u64::MAX, u64::MAX - 1),
        Err(R::FirstPartyRpOverLimit)
    );
}

#[test]
fn ocl9_debug_of_l_does_not_show_the_value() {
    let s = format!("{:?}", FirstPartyRpLifetimeMax::new(7_654_321));
    assert!(!s.contains("7654321"), "{s}");
}

/// 宣言した上限は寿命と同じにし、先に `ExceedsDeclaredMax` が出ないようにする。
pub(super) fn entry(id: &str, lifetime: i64, first_party: bool) -> RegistrationEntry {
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
        V::Flag(false),
    ];
    RegistrationEntry::new(
        REQUIRED_NAMES
            .iter()
            .map(|n| (*n).to_owned())
            .zip(values)
            .collect(),
    )
}

fn load(
    entries: Vec<RegistrationEntry>,
    l: u64,
) -> Result<usize, crate::client_registry::load::RegistrationLoadError> {
    load_registrations(
        entries,
        crate::provider_profile::ProviderProfile::Production,
        CommonLifetimeMax::new(u64::MAX),
        FirstPartyRpLifetimeMax::new(l),
        StatelessExceptionLifetimeMax::new(u64::MAX),
    )
    .map(|r| r.len())
}

#[test]
fn ocl9_loader_always_applies_l_and_rejects_all() {
    let e = load(
        vec![
            entry("a", 300, true),
            entry("b", 301, true),
            entry("c", 300, true),
        ],
        300,
    )
    .expect_err("must reject all");
    assert_eq!(e.index(), Some(1));
    assert!(matches!(
        e.failure(),
        LoadFailure::RejectedLifetime(r) if r.reason() == R::FirstPartyRpOverLimit
    ));
    let e = load(vec![entry("a", 300, true), entry("b", 301, false)], 300)
        .expect_err("unmarked is also limited");
    assert_eq!(e.index(), Some(1));
    assert!(matches!(
        e.failure(),
        LoadFailure::RejectedLifetime(r) if r.reason() == R::UnmarkedOverLimit
    ));
}

#[test]
fn ocl9_rejection_text_does_not_contain_the_values() {
    let e = load(vec![entry("a", 7_654_321, true)], 1_234_567).expect_err("reject");
    for s in [e.to_string(), format!("{e:?}")] {
        assert!(!s.contains("7654321") && !s.contains("1234567"), "{s}");
    }
}

//! 寿命・共通の上限の超過の検査の試験（`OCL-7` の (ア)(イ)。TASK-298 3/8・4/8）。期待は実装から導かず、リテラルで持つ。
//! 60・61・500・501 は試験の値で、要件の値ではない。(ウ) 境界ちょうどの受理は `accept_tests`（#459）。

use super::{
    CommonLifetimeMax, DECLARED_ITEM, FirstPartyRpLifetimeMax, ITEM, LifetimeLimitReason as R,
    StatelessExceptionLifetimeMax, check_lifetime_limit,
};
use crate::client_registry::load::{
    LoadFailure, LoadedRegistrations, RegistrationEntry, RegistrationLoadError,
    RegistrationValue as V,
};
use crate::client_registry::tests::base;
use crate::client_registry::unbound::load_registrations as load_with_limit;
use crate::client_registry::{ClientType, LifetimeSecs};
use crate::provider_profile::ProviderProfile;

fn verdict(lifetime: u64, max: u64) -> Result<(), R> {
    let mut c = base("n", ClientType::Public);
    c.token_lifetime_secs = LifetimeSecs(lifetime);
    c.declared_max_lifetime_secs = LifetimeSecs(max);
    check_lifetime_limit(&c, CommonLifetimeMax::new(u64::MAX)).map_err(|e| e.reason())
}

#[test]
fn ocl7_one_second_over_declared_max_is_rejected() {
    let mut c = base("n", ClientType::Public);
    c.token_lifetime_secs = LifetimeSecs(61);
    c.declared_max_lifetime_secs = LifetimeSecs(60);
    let e = check_lifetime_limit(&c, CommonLifetimeMax::new(u64::MAX)).expect_err("must reject");
    assert_eq!(e.item(), "token_lifetime_secs");
    assert_eq!(e.item(), ITEM);
    assert_eq!(e.reason(), R::ExceedsDeclaredMax);
}

#[test]
fn ocl7_at_or_below_declared_max_is_accepted() {
    assert_eq!(verdict(60, 60), Ok(()));
    assert_eq!(verdict(59, 60), Ok(()));
    assert_eq!(verdict(1, 60), Ok(()));
}

#[test]
fn ocl7_extreme_values_do_not_overflow() {
    assert_eq!(verdict(u64::MAX, u64::MAX), Ok(()));
    assert_eq!(verdict(u64::MAX, u64::MAX - 1), Err(R::ExceedsDeclaredMax));
}

fn load_registrations(
    entries: Vec<RegistrationEntry>,
) -> Result<LoadedRegistrations, RegistrationLoadError> {
    load_with_limit(
        entries,
        ProviderProfile::Production,
        CommonLifetimeMax::new(u64::MAX),
        FirstPartyRpLifetimeMax::new(u64::MAX),
        StatelessExceptionLifetimeMax::new(u64::MAX),
    )
}

pub(super) const REQUIRED_NAMES: [&str; 11] = [
    "client_id",
    "client_name",
    "client_type",
    "redirect_uris",
    "default_scopes",
    "grantable_scopes",
    "token_lifetime_secs",
    "declared_max_lifetime_secs",
    "dpop_required",
    "first_party_rp",
    "stateless_verification_only",
];

pub(super) fn entry(id: &str, lifetime: i64, max: i64) -> RegistrationEntry {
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
        V::Integer(max),
        V::Flag(false),
        V::Flag(true),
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

#[test]
fn ocl7_loader_rejects_lifetime_over_declared_max() {
    let e = load_registrations(vec![entry("a", 61, 60)]).expect_err("must reject");
    assert_eq!(e.index(), Some(0));
    assert!(matches!(
        e.failure(),
        LoadFailure::RejectedLifetime(r) if r.reason() == R::ExceedsDeclaredMax
    ));
}

#[test]
fn ocl7_one_bad_entry_rejects_everything_with_its_position() {
    let e = load_registrations(vec![
        entry("a", 60, 60),
        entry("b", 4_242, 60),
        entry("c", 1, 60),
    ])
    .expect_err("must reject all");
    assert_eq!(e.index(), Some(1));
}

#[test]
fn ocl7_valid_entries_load() {
    let ok = load_registrations(vec![
        entry("a", 60, 60),
        entry("b", 1, 60),
        entry("c", 59, 60),
    ])
    .expect("must load");
    assert_eq!(ok.len(), 3);
}

#[test]
fn ocl7_rejection_text_does_not_contain_the_values() {
    let e = load_registrations(vec![entry("a", 7_654_321, 1_234_567)]).expect_err("reject");
    for s in [e.to_string(), format!("{e:?}")] {
        assert!(!s.contains("7654321") && !s.contains("1234567"), "{s}");
    }
    assert_eq!(
        e.to_string(),
        "registration 0: rejected item token_lifetime_secs: exceeds declared_max_lifetime_secs"
    );
}

fn common(lifetime: u64, declared: u64, common_max: u64) -> Result<(), (R, &'static str)> {
    let mut c = base("n", ClientType::Public);
    c.token_lifetime_secs = LifetimeSecs(lifetime);
    c.declared_max_lifetime_secs = LifetimeSecs(declared);
    check_lifetime_limit(&c, CommonLifetimeMax::new(common_max)).map_err(|e| (e.reason(), e.item()))
}

#[test]
fn ocl7_declared_max_one_second_over_common_max_is_rejected() {
    assert_eq!(
        common(1, 501, 500),
        Err((R::ExceedsCommonMax, "declared_max_lifetime_secs"))
    );
    assert_eq!(DECLARED_ITEM, "declared_max_lifetime_secs");
}

#[test]
fn ocl7_declared_max_at_or_below_common_max_is_accepted() {
    assert_eq!(common(1, 500, 500), Ok(()));
    assert_eq!(common(1, 499, 500), Ok(()));
}

#[test]
fn ocl7_declared_violation_is_checked_first() {
    assert_eq!(
        common(1, 501, 500),
        Err((R::ExceedsCommonMax, "declared_max_lifetime_secs"))
    );
    assert_eq!(
        common(502, 501, 500),
        Err((R::ExceedsDeclaredMax, "token_lifetime_secs"))
    );
}

#[test]
fn ocl7_common_max_extreme_values_do_not_overflow() {
    assert_eq!(common(1, u64::MAX, u64::MAX), Ok(()));
    assert_eq!(
        common(1, u64::MAX, u64::MAX - 1),
        Err((R::ExceedsCommonMax, "declared_max_lifetime_secs"))
    );
}

#[test]
fn ocl7_loader_rejects_declared_max_over_common_max() {
    let e = load_with_limit(
        vec![entry("a", 1, 500), entry("b", 1, 501), entry("c", 1, 500)],
        ProviderProfile::Production,
        CommonLifetimeMax::new(500),
        FirstPartyRpLifetimeMax::new(u64::MAX),
        StatelessExceptionLifetimeMax::new(u64::MAX),
    )
    .expect_err("must reject all");
    assert_eq!(e.index(), Some(1));
    assert!(matches!(
        e.failure(),
        LoadFailure::RejectedLifetime(r) if r.reason() == R::ExceedsCommonMax
    ));
    assert!(
        load_with_limit(
            vec![entry("a", 1, 500)],
            ProviderProfile::Production,
            CommonLifetimeMax::new(500),
            FirstPartyRpLifetimeMax::new(u64::MAX),
            StatelessExceptionLifetimeMax::new(u64::MAX),
        )
        .is_ok()
    );
}

#[test]
fn ocl7_common_max_rejection_text_does_not_contain_the_values() {
    let e = load_with_limit(
        vec![entry("a", 1, 7_654_321)],
        ProviderProfile::Production,
        CommonLifetimeMax::new(1_234_567),
        FirstPartyRpLifetimeMax::new(u64::MAX),
        StatelessExceptionLifetimeMax::new(u64::MAX),
    )
    .map(|_| ());
    let e = e.expect_err("reject");
    for s in [e.to_string(), format!("{e:?}")] {
        assert!(!s.contains("7654321") && !s.contains("1234567"), "{s}");
    }
    assert_eq!(
        e.to_string(),
        "registration 0: rejected item declared_max_lifetime_secs: exceeds common lifetime limit"
    );
}

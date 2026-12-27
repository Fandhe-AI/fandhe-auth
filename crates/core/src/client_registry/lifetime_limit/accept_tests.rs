//! 正しい設定の受理の試験（`OCL-7` の (ウ)。TASK-298 5/8・#459）。期待は実装から導かず、リテラルで持つ。
//! 300・301 等は試験の値で、要件の値ではない。待ち受けの開始は組込み先の範囲で、ここでは読み込みの受理までを確かめる。
//! 結果は〔モック〕の試験で確かめる範囲で、`OCL-7` を確定にしない（`ACPT-7`）。

use super::tests::entry;
use super::{
    CommonLifetimeMax, FirstPartyRpLifetimeMax, LifetimeLimitReason as R,
    StatelessExceptionLifetimeMax,
};
use crate::client_registry::load::{
    LoadFailure, LoadedRegistrations, RegistrationEntry, RegistrationLoadError,
};
use crate::client_registry::token_lifetime::issued_window;
use crate::client_registry::unbound::load_registrations;
use crate::provider_profile::ProviderProfile;

fn load_at(
    entries: Vec<RegistrationEntry>,
    common_max: u64,
) -> Result<LoadedRegistrations, RegistrationLoadError> {
    load_registrations(
        entries,
        ProviderProfile::Production,
        CommonLifetimeMax::new(common_max),
        FirstPartyRpLifetimeMax::new(u64::MAX),
        StatelessExceptionLifetimeMax::new(u64::MAX),
    )
}

fn exact() -> Vec<RegistrationEntry> {
    vec![
        entry("a", 300, 300),
        entry("b", 300, 300),
        entry("c", 300, 300),
    ]
}

#[test]
fn ocl7_all_limits_exactly_equal_loads_every_client() {
    let ok = load_at(exact(), 300).expect("must load");
    assert_eq!(ok.len(), 3);
}

#[test]
fn ocl7_exact_boundary_values_are_kept_as_registered() {
    let mut entries = exact();
    entries.push(entry("d", 60, 300));
    let ok = load_at(entries, 300).expect("must load");
    assert_eq!(ok.len(), 4);
    for id in ["a", "b", "c"] {
        let r = ok.get(id).expect("loaded");
        assert_eq!(r.token_lifetime_secs().get(), 300);
        assert_eq!(r.declared_max_lifetime_secs().get(), 300);
    }
    let d = ok.get("d").expect("loaded");
    assert_eq!(d.token_lifetime_secs().get(), 60);
    assert_eq!(d.declared_max_lifetime_secs().get(), 300);
    let again = load_at(vec![entry("a", 300, 300), entry("d", 60, 300)], 300).expect("must load");
    assert_eq!(
        again.get("d").expect("loaded").token_lifetime_secs().get(),
        60
    );
}

#[test]
fn ocl7_one_second_off_either_side_of_the_exact_config_is_rejected() {
    let e = load_at(
        vec![
            entry("a", 300, 300),
            entry("b", 301, 300),
            entry("c", 300, 300),
        ],
        300,
    )
    .expect_err("must reject all");
    assert_eq!(e.index(), Some(1));
    assert!(matches!(
        e.failure(),
        LoadFailure::RejectedLifetime(r) if r.reason() == R::ExceedsDeclaredMax
    ));
    let e = load_at(
        vec![
            entry("a", 300, 300),
            entry("b", 300, 300),
            entry("c", 300, 301),
        ],
        300,
    )
    .expect_err("must reject all");
    assert_eq!(e.index(), Some(2));
    assert!(matches!(
        e.failure(),
        LoadFailure::RejectedLifetime(r) if r.reason() == R::ExceedsCommonMax
    ));
}

#[test]
fn ocl7_loaded_exact_boundary_issues_with_the_registered_lifetime() {
    let ok = load_at(exact(), 300).expect("must load");
    let w = issued_window(ok.get("a").expect("loaded"), 1_700_000_000_000).expect("issue");
    assert_eq!(w.iat(), 1_700_000_000);
    assert_eq!(w.exp(), 1_700_000_300);
}

#[test]
fn ocl7_exact_boundary_at_the_integer_limit_loads() {
    let ok = load_at(vec![entry("a", i64::MAX, i64::MAX)], i64::MAX as u64).expect("must load");
    let r = ok.get("a").expect("loaded");
    assert_eq!(r.token_lifetime_secs().get(), i64::MAX as u64);
    assert_eq!(r.declared_max_lifetime_secs().get(), i64::MAX as u64);
}

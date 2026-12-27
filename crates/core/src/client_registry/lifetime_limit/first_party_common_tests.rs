//! 自社 RP 向けの印を持つ登録の寿命が共通の上限を 1 秒超える設定の拒否の試験（`OCL-9` の (c)。TASK-299 3/6・#466）。
//! 読み込みの中で `OCL-7` の (ア)(イ) が必ず呼ばれ、宣言した上限は必須項目なので、(c) はその連鎖で拒否される。
//! 期待はリテラルで持つ。1・60・300・86_400 は試験の値で要件の値ではない（実値は組込み先の値）。
//! 「起動」は読み込みの受理までで、終了コードと待ち受けは組込み先の範囲（`D-2026-10-30-1`）。
//! 結果は〔モック〕の範囲で `OCL-9` を確定にしない（`ACPT-7`）。値は拒否の文字列に出さない（`SECR-11`・`SECR-23`）。

use super::first_party_tests::entry as entry_same;
use super::tests::entry;
use super::{
    CommonLifetimeMax, FirstPartyRpLifetimeMax, LifetimeLimitReason as R,
    StatelessExceptionLifetimeMax,
};
use crate::client_registry::load::{
    LoadFailure, LoadedRegistrations, RegistrationEntry, RegistrationLoadError,
};
use crate::client_registry::unbound::load_registrations;

/// (共通の上限, 共通の上限 + 1)。
const PAIRS: [(u64, u64); 4] = [(1, 2), (60, 61), (300, 301), (86_400, 86_401)];

fn load(
    entries: Vec<RegistrationEntry>,
    common: u64,
    l: u64,
) -> Result<LoadedRegistrations, RegistrationLoadError> {
    load_registrations(
        entries,
        crate::provider_profile::ProviderProfile::Production,
        CommonLifetimeMax::new(common),
        FirstPartyRpLifetimeMax::new(l),
        StatelessExceptionLifetimeMax::new(u64::MAX),
    )
}

fn assert_rejected(e: &RegistrationLoadError, index: usize, reason: R, item: &str) {
    assert_eq!(e.index(), Some(index));
    match e.failure() {
        LoadFailure::RejectedLifetime(r) => {
            assert_eq!(r.reason(), reason);
            assert_eq!(r.item(), item);
        }
        _ => panic!("expected RejectedLifetime"),
    }
}

#[test]
fn ocl9_declared_and_lifetime_one_over_common_is_rejected() {
    for (common, over) in PAIRS {
        let e =
            load(vec![entry("a", over as i64, over as i64)], common, u64::MAX).expect_err("reject");
        assert_rejected(&e, 0, R::ExceedsCommonMax, "declared_max_lifetime_secs");
    }
}

#[test]
fn ocl9_lifetime_one_over_common_with_declared_at_common_is_rejected() {
    for (common, over) in PAIRS {
        let e = load(
            vec![entry("a", over as i64, common as i64)],
            common,
            u64::MAX,
        )
        .expect_err("reject");
        assert_rejected(&e, 0, R::ExceedsDeclaredMax, "token_lifetime_secs");
    }
}

#[test]
fn ocl9_l_that_allows_the_lifetime_does_not_bypass_the_common_max() {
    for (common, over) in PAIRS {
        let e = load(vec![entry_same("a", over as i64, true)], common, over).expect_err("reject");
        assert_rejected(&e, 0, R::ExceedsCommonMax, "declared_max_lifetime_secs");
    }
}

#[test]
fn ocl9_exactly_common_is_accepted_and_keeps_the_value() {
    for (common, _) in PAIRS {
        let loaded =
            load(vec![entry_same("a", common as i64, true)], common, common).expect("accept");
        assert_eq!(loaded.len(), 1);
        assert_eq!(
            loaded.get("a").expect("a").token_lifetime_secs().get(),
            common
        );
    }
}

#[test]
fn ocl9_one_over_common_among_three_rejects_all_at_that_index() {
    for over_at in 0..3usize {
        let entries = ["a", "b", "c"]
            .iter()
            .enumerate()
            .map(|(i, id)| entry_same(id, if i == over_at { 301 } else { 300 }, true))
            .collect();
        let e = load(entries, 300, u64::MAX).expect_err("reject");
        assert_rejected(
            &e,
            over_at,
            R::ExceedsCommonMax,
            "declared_max_lifetime_secs",
        );
    }
}

#[test]
fn ocl9_top_of_the_range_does_not_overflow() {
    let top = i64::MAX as u64;
    let e = load(vec![entry_same("a", i64::MAX, true)], top - 1, u64::MAX).expect_err("reject");
    assert_rejected(&e, 0, R::ExceedsCommonMax, "declared_max_lifetime_secs");
    assert!(load(vec![entry_same("a", i64::MAX, true)], top, u64::MAX).is_ok());
}

#[test]
fn ocl9_rejection_text_does_not_carry_values() {
    let e = load(vec![entry_same("a", 7_654_321, true)], 300, u64::MAX).expect_err("reject");
    let (display, debug) = (e.to_string(), format!("{e:?}"));
    for text in [display, debug] {
        assert!(!text.contains("7654321"));
        assert!(!text.contains("300"));
    }
}

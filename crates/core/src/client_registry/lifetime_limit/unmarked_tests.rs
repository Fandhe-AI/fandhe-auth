//! どちらの印も無い登録に L を掛ける検査の試験（`OCL-10`）。期待は実装から導かず、リテラルで持つ。
//! 1・60・300・600 などは試験の値で、要件の値ではない。結果は〔モック〕の範囲で `OCL-10` を確定にしない（`ACPT-7`）。

use super::stateless_exception_tests::entry;
use super::{
    CommonLifetimeMax, FirstPartyRpLifetimeMax, LifetimeLimitReason as R,
    StatelessExceptionLifetimeMax, check_unmarked_lifetime,
};
use crate::client_registry::load::{
    LoadFailure, LoadedRegistrations, RegistrationEntry, RegistrationLoadError,
};
use crate::client_registry::tests::base;
use crate::client_registry::unbound::load_registrations;
use crate::client_registry::{ClientType, LifetimeSecs};

const LS: [u64; 4] = [1, 60, 300, 86_400];

fn verdict(first_party: bool, mark: bool, lifetime: u64, l: u64) -> Result<(), R> {
    let mut c = base("n", ClientType::Public);
    c.first_party_rp = first_party;
    c.stateless_verification_only = mark;
    c.token_lifetime_secs = LifetimeSecs(lifetime);
    check_unmarked_lifetime(&c, FirstPartyRpLifetimeMax::new(l)).map_err(|e| e.reason())
}

fn load(
    entries: Vec<RegistrationEntry>,
    common: u64,
    l: u64,
    max: u64,
) -> Result<LoadedRegistrations, RegistrationLoadError> {
    load_registrations(
        entries,
        crate::provider_profile::ProviderProfile::Production,
        CommonLifetimeMax::new(common),
        FirstPartyRpLifetimeMax::new(l),
        StatelessExceptionLifetimeMax::new(max),
    )
}

fn assert_rejected(e: &RegistrationLoadError, index: usize, reason: R) {
    assert_eq!(e.index(), Some(index));
    match e.failure() {
        LoadFailure::RejectedLifetime(r) => {
            assert_eq!(r.reason(), reason);
            assert_eq!(r.item(), "token_lifetime_secs");
        }
        _ => panic!("expected RejectedLifetime"),
    }
}

#[test]
fn ocl10_without_marks_l_is_accepted_and_one_over_is_rejected() {
    for l in LS {
        assert_eq!(verdict(false, false, l - 1, l), Ok(()), "l={l}");
        assert_eq!(verdict(false, false, l, l), Ok(()), "l={l}");
        assert_eq!(
            verdict(false, false, l + 1, l),
            Err(R::UnmarkedOverLimit),
            "l={l}"
        );
    }
}

#[test]
fn ocl10_registration_with_any_mark_is_left_to_the_other_checks() {
    assert_eq!(verdict(true, false, 301, 300), Ok(()));
    assert_eq!(verdict(false, true, 301, 300), Ok(()));
    assert_eq!(verdict(true, true, 301, 300), Ok(()));
}

/// 印の 4 通りを読み込みで固定する。L = 300 < 寿命 301 ≤ 例外の上限 600。
#[test]
fn ocl10_loader_applies_l_by_the_two_marks() {
    let run = |first_party, mark, lifetime| {
        load(
            vec![entry("a", lifetime, first_party, mark)],
            u64::MAX,
            300,
            600,
        )
    };
    for first_party in [false, true] {
        for mark in [false, true] {
            assert!(run(first_party, mark, 300).is_ok(), "{first_party} {mark}");
        }
    }
    let e = run(false, false, 301).expect_err("unmarked");
    assert_rejected(&e, 0, R::UnmarkedOverLimit);
    let e = run(true, false, 301).expect_err("first party");
    assert_rejected(&e, 0, R::FirstPartyRpOverLimit);
    assert!(run(false, true, 301).is_ok());
    assert!(run(false, true, 600).is_ok());
    let e = run(true, true, 301).expect_err("both marks");
    assert_rejected(&e, 0, R::FirstPartyRpOverLimit);
}

#[test]
fn ocl10_loader_accepts_l_exactly_without_marks_and_keeps_the_value() {
    for l in LS {
        let loaded = load(
            vec![entry("a", l as i64, false, false)],
            u64::MAX,
            l,
            u64::MAX,
        )
        .expect("accept");
        assert_eq!(loaded.get("a").expect("a").token_lifetime_secs().get(), l);
    }
}

#[test]
fn ocl10_loader_rejects_one_second_over_l_without_marks_wherever_it_is() {
    for over_at in 0..3usize {
        let entries = ["a", "b", "c"]
            .iter()
            .enumerate()
            .map(|(i, id)| entry(id, if i == over_at { 301 } else { 300 }, false, false))
            .collect();
        let e = load(entries, u64::MAX, 300, u64::MAX).expect_err("reject all");
        assert_rejected(&e, over_at, R::UnmarkedOverLimit);
    }
}

#[test]
fn ocl10_one_over_l_without_marks_is_rejected_even_when_common_max_allows_it() {
    for l in LS {
        let e = load(
            vec![entry("a", l as i64 + 1, false, false)],
            l + 1,
            l,
            u64::MAX,
        )
        .expect_err("reject");
        assert_rejected(&e, 0, R::UnmarkedOverLimit);
    }
}

#[test]
fn ocl10_upper_end_without_marks_does_not_overflow() {
    assert_eq!(verdict(false, false, u64::MAX, u64::MAX), Ok(()));
    assert_eq!(
        verdict(false, false, u64::MAX, u64::MAX - 1),
        Err(R::UnmarkedOverLimit)
    );
    let top = i64::MAX as u64;
    let entries = || vec![entry("a", i64::MAX, false, false)];
    assert!(load(entries(), u64::MAX, top, u64::MAX).is_ok());
    let e = load(entries(), u64::MAX, top - 1, u64::MAX).expect_err("reject");
    assert_rejected(&e, 0, R::UnmarkedOverLimit);
}

#[test]
fn ocl10_unmarked_rejection_text_is_distinct_and_has_no_values() {
    let e = load(
        vec![entry("client-7777", 7_654_321, false, false)],
        u64::MAX,
        1_234_567,
        u64::MAX,
    )
    .expect_err("reject");
    let display = e.to_string();
    assert_eq!(
        display,
        "registration 0: rejected item token_lifetime_secs: exceeds lifetime limit L for unmarked registrations"
    );
    for s in [display, format!("{e:?}")] {
        for v in ["7654321", "1234567", "client-7777"] {
            assert!(!s.contains(v), "{s}");
        }
    }
}

//! 自社 RP 向けの寿命の上限 L の境界の試験（`OCL-9`。TASK-299 2/6・#465）。ちょうど L は受理、1 秒超は拒否。
//! 期待は実装から導かず、リテラルで持つ。1・60・300・86_400 などは試験の値で、要件の値ではない（L の実値は組込み先の値）。
//! 「起動」は読み込みの受理までで、待ち受けと終了コードは組込み先の範囲（`D-2026-10-30-1`）。
//! 結果は〔モック〕の範囲で `OCL-9` を確定にしない（`ACPT-7`）。`exp − iat` の集計と共通の上限の 1 秒超は #466。

use super::tests::REQUIRED_NAMES;
use super::{
    CommonLifetimeMax, FirstPartyRpLifetimeMax, LifetimeLimitReason as R,
    check_first_party_rp_lifetime,
};
use crate::client_registry::load::{
    LoadFailure, LoadedRegistrations, RegistrationEntry, RegistrationLoadError,
    RegistrationValue as V, load_registrations,
};
use crate::client_registry::tests::base;
use crate::client_registry::{ClientType, LifetimeSecs};

/// (lifetime, L) の表で、lifetime == L。
const AT_L: [(u64, u64); 4] = [(1, 1), (60, 60), (300, 300), (86_400, 86_400)];
/// (lifetime, L) の表で、lifetime == L + 1。
const ONE_OVER: [(u64, u64); 4] = [(2, 1), (61, 60), (301, 300), (86_401, 86_400)];

fn verdict(first_party: bool, lifetime: u64, l: u64) -> Result<(), R> {
    let mut c = base("n", ClientType::Public);
    c.first_party_rp = first_party;
    c.token_lifetime_secs = LifetimeSecs(lifetime);
    check_first_party_rp_lifetime(&c, FirstPartyRpLifetimeMax::new(l)).map_err(|e| e.reason())
}

/// 宣言した上限は寿命と同じにし、先に `ExceedsDeclaredMax` が出ないようにする。
fn entry(id: &str, lifetime: i64, first_party: bool) -> RegistrationEntry {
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
    common: u64,
    l: u64,
) -> Result<LoadedRegistrations, RegistrationLoadError> {
    load_registrations(
        entries,
        CommonLifetimeMax::new(common),
        FirstPartyRpLifetimeMax::new(l),
    )
}

fn assert_over_l(e: &RegistrationLoadError, index: usize) {
    assert_eq!(e.index(), index);
    match e.failure() {
        LoadFailure::RejectedLifetime(r) => {
            assert_eq!(r.reason(), R::FirstPartyRpOverLimit);
            assert_eq!(r.item(), "token_lifetime_secs");
        }
        _ => panic!("expected RejectedLifetime"),
    }
}

#[test]
fn ocl9_lifetime_exactly_l_is_accepted_for_each_l() {
    for (lifetime, l) in AT_L {
        assert_eq!(verdict(true, lifetime, l), Ok(()), "l={l}");
    }
}

#[test]
fn ocl9_one_second_over_l_is_rejected_for_each_l() {
    for (lifetime, l) in ONE_OVER {
        assert_eq!(
            verdict(true, lifetime, l),
            Err(R::FirstPartyRpOverLimit),
            "l={l}"
        );
    }
}

#[test]
fn ocl9_loader_accepts_l_exactly_and_keeps_the_value() {
    for (lifetime, l) in AT_L {
        let loaded = load(vec![entry("a", lifetime as i64, true)], l, l).expect("accept");
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded.get("a").expect("a").token_lifetime_secs().get(), l);

        let three = vec![
            entry("a", lifetime as i64, true),
            entry("b", lifetime as i64, true),
            entry("c", lifetime as i64, true),
        ];
        assert_eq!(load(three, l, l).expect("accept").len(), 3);
    }
}

#[test]
fn ocl9_loader_rejects_one_second_over_l_wherever_it_is() {
    for over_at in 0..3usize {
        let entries = ["a", "b", "c"]
            .iter()
            .enumerate()
            .map(|(i, id)| entry(id, if i == over_at { 301 } else { 300 }, true))
            .collect();
        let e = load(entries, u64::MAX, 300).expect_err("reject all");
        assert_over_l(&e, over_at);
    }
}

#[test]
fn ocl9_one_over_is_rejected_by_l_even_when_common_max_allows_it() {
    for (lifetime, l) in ONE_OVER {
        let e = load(vec![entry("a", lifetime as i64, true)], lifetime, l).expect_err("reject");
        assert_over_l(&e, 0);
    }
}

#[test]
fn ocl9_one_over_l_without_the_mark_loads() {
    for (lifetime, l) in ONE_OVER {
        let loaded = load(vec![entry("a", lifetime as i64, false)], u64::MAX, l).expect("accept");
        assert_eq!(
            loaded.get("a").expect("a").token_lifetime_secs().get(),
            lifetime
        );
    }
}

#[test]
fn ocl9_loader_upper_end_does_not_overflow() {
    let top = i64::MAX as u64;
    let loaded = load(vec![entry("a", i64::MAX, true)], u64::MAX, top).expect("accept");
    assert_eq!(loaded.len(), 1);
    let e = load(vec![entry("a", i64::MAX, true)], u64::MAX, top - 1).expect_err("reject");
    assert_over_l(&e, 0);
}

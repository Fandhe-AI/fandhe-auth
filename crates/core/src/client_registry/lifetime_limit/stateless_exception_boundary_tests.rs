//! 例外の上限の境界の試験（`OCL-10`。TASK-299 5/6・#468）。期待はリテラルで持つ。
//! 1・60・300・86_400 などは試験の値で、要件の値ではない（実値は組込み先が引数で渡す。`HOST-17`）。
//! 前段の検査（宣言・共通・L）が先に拒否しないよう、他の上限は十分に緩くする。結果は〔モック〕で `OCL-10` を確定にしない（`ACPT-7`）。

use super::LifetimeLimitReason as R;
use super::stateless_exception_tests::{entry, verdict};
use super::{CommonLifetimeMax, FirstPartyRpLifetimeMax, StatelessExceptionLifetimeMax};
use crate::client_registry::load::{
    LoadFailure, LoadedRegistrations, RegistrationEntry, RegistrationLoadError,
};
use crate::client_registry::unbound::load_registrations;

const MAXES: [u64; 4] = [1, 60, 300, 86_400];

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

fn is_exception_rejection(e: &RegistrationLoadError) -> bool {
    matches!(
        e.failure(),
        LoadFailure::RejectedLifetime(r)
            if r.reason() == R::StatelessExceptionOverLimit && r.item() == "token_lifetime_secs"
    )
}

#[test]
fn ocl10_lifetime_exactly_at_exception_max_is_accepted_for_each_max() {
    for max in MAXES {
        assert_eq!(verdict(true, max, max), Ok(()), "max={max}");
    }
}

#[test]
fn ocl10_one_second_over_exception_max_is_rejected_for_each_max() {
    for max in MAXES {
        assert_eq!(
            verdict(true, max + 1, max),
            Err(R::StatelessExceptionOverLimit),
            "max={max}"
        );
    }
}

#[test]
fn ocl10_loader_accepts_exception_max_exactly_and_keeps_the_value() {
    for max in MAXES {
        let regs = load(
            vec![
                entry("client-a", max as i64, false, true),
                entry("client-b", max as i64, false, true),
                entry("client-c", max as i64, false, true),
            ],
            u64::MAX,
            u64::MAX,
            max,
        )
        .expect("accept");
        assert_eq!(regs.len(), 3, "max={max}");
        for id in ["client-a", "client-b", "client-c"] {
            let reg = regs.get(id).expect("registered");
            assert_eq!(reg.token_lifetime_secs().get(), max, "max={max} id={id}");
        }
    }
}

#[test]
fn ocl10_loader_rejects_one_second_over_wherever_it_is() {
    for pos in 0..3usize {
        let entries = ["client-a", "client-b", "client-c"]
            .iter()
            .enumerate()
            .map(|(i, id)| entry(id, if i == pos { 301 } else { 300 }, false, true))
            .collect();
        let e = load(entries, u64::MAX, u64::MAX, 300).expect_err("reject all");
        assert_eq!(e.index(), Some(pos));
        assert!(is_exception_rejection(&e), "pos={pos}");
    }
}

#[test]
fn ocl10_one_over_is_rejected_even_when_common_max_and_l_allow_it() {
    let e = load(
        vec![entry("client-a", 301, false, true)],
        301,
        u64::MAX,
        300,
    )
    .expect_err("reject");
    assert!(is_exception_rejection(&e));
}

#[test]
fn ocl10_one_over_without_the_mark_is_outside_the_exception() {
    assert_eq!(verdict(false, 301, 300), Ok(()));
    let r = load(
        vec![entry("client-a", 301, false, false)],
        u64::MAX,
        u64::MAX,
        300,
    );
    assert_eq!(r.expect("loads without the mark").len(), 1);
}

#[test]
fn ocl10_one_over_config_yields_no_registrations() {
    let r = load(
        vec![
            entry("client-a", 300, false, true),
            entry("client-b", 301, false, true),
        ],
        u64::MAX,
        u64::MAX,
        300,
    );
    assert!(r.is_err());
}

#[test]
fn ocl10_loader_upper_end_does_not_overflow() {
    let top = i64::MAX;
    assert!(
        load(
            vec![entry("client-a", top, false, true)],
            u64::MAX,
            u64::MAX,
            top as u64
        )
        .is_ok()
    );
    let e = load(
        vec![entry("client-a", top, false, true)],
        u64::MAX,
        u64::MAX,
        top as u64 - 1,
    )
    .expect_err("reject");
    assert!(is_exception_rejection(&e));
}

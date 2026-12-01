//! DPoP 検証部の検査の一覧と拒否の型の公開 API の試験（TASK-426 1/8。AGCR-11〜AGCR-16・AGCR-27）。

use fandhe_auth_core::dpop::{DpopCheck, DpopError};

const ERRORS: [(DpopError, DpopCheck, &str); 6] = [
    (
        DpopError::HeaderCount,
        DpopCheck::HeaderCount,
        "dpop proof rejected (D1)",
    ),
    (
        DpopError::MalformedJwt,
        DpopCheck::SingleJwt,
        "dpop proof rejected (D2)",
    ),
    (
        DpopError::RequiredClaims,
        DpopCheck::RequiredClaims,
        "dpop proof rejected (D3)",
    ),
    (DpopError::Typ, DpopCheck::Typ, "dpop proof rejected (D4)"),
    (DpopError::Alg, DpopCheck::Alg, "dpop proof rejected (D5)"),
    (DpopError::Jwk, DpopCheck::Jwk, "dpop proof rejected (D6)"),
];

#[test]
fn agcr_11_to_16_front_half_has_six_checks_in_order() {
    assert_eq!(DpopCheck::FRONT_HALF.len(), 6);
    let ids: Vec<&str> = DpopCheck::FRONT_HALF.iter().map(|c| c.id()).collect();
    assert_eq!(ids, ["D1", "D2", "D3", "D4", "D5", "D6"]);
    let behaviors: Vec<&str> = DpopCheck::FRONT_HALF
        .iter()
        .map(|c| c.behavior_id())
        .collect();
    assert_eq!(
        behaviors,
        [
            "AGCR-11", "AGCR-12", "AGCR-13", "AGCR-14", "AGCR-15", "AGCR-16"
        ]
    );
}

#[test]
fn agcr_27_each_error_maps_to_exactly_its_check() {
    for (err, check, _) in ERRORS {
        assert_eq!(err.check(), check);
    }
    for check in DpopCheck::FRONT_HALF {
        assert!(ERRORS.iter().any(|(_, c, _)| *c == check));
    }
}

#[test]
fn agcr_27_display_and_debug_are_fixed_strings() {
    let debug = [
        "HeaderCount",
        "MalformedJwt",
        "RequiredClaims",
        "Typ",
        "Alg",
        "Jwk",
    ];
    for ((err, _, text), dbg) in ERRORS.iter().zip(debug) {
        assert_eq!(err.to_string(), *text);
        assert_eq!(format!("{err:?}"), dbg);
    }
}

#[test]
fn agcr_27_error_carries_no_input_value() {
    #[allow(dead_code)]
    enum WithField {
        A(u64),
        B,
    }
    assert_eq!(core::mem::size_of::<DpopError>(), 1);
    assert!(core::mem::size_of::<WithField>() > 1);
}

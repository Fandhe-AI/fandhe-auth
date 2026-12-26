//! OIDC の認証強度の対応づけの試験（`PLG-16`）。強度の名前と外部の値は試験専用で、要件の値ではない。

use super::oidc_strength::{
    ClaimReading as R, ExternalStrength, MappedStrength, OidcStrengthTable, OidcStrengthTrust,
    SignedOidcClaims, StrengthTableError, decide_oidc_strength,
};
use crate::external_assertion::{EvidenceKind, VerificationScope};

pub(super) fn strong() -> MappedStrength {
    MappedStrength::new("t-strong").unwrap()
}

pub(super) fn weak() -> MappedStrength {
    MappedStrength::new("t-weak").unwrap()
}

pub(super) fn pairs(v: &[(&str, MappedStrength)]) -> Vec<(String, MappedStrength)> {
    v.iter()
        .map(|(k, s)| ((*k).to_owned(), s.clone()))
        .collect()
}

pub(super) fn trusted() -> OidcStrengthTrust {
    let amr = pairs(&[("m1", strong()), ("m2", strong()), ("w1", weak())]);
    let acr = pairs(&[("c-strong", strong()), ("c-weak", weak())]);
    OidcStrengthTrust::Trusted(OidcStrengthTable::new(amr, acr).unwrap())
}

pub(super) fn amr(v: &[&str]) -> R<Vec<String>> {
    R::Present(v.iter().map(|s| (*s).to_owned()).collect())
}

pub(super) fn acr(v: &str) -> R<String> {
    R::Present(v.to_owned())
}

pub(super) fn claims(a: R<Vec<String>>, c: R<String>) -> SignedOidcClaims {
    SignedOidcClaims::new(&VerificationScope::new(), a, c)
}

fn run(a: R<Vec<String>>, c: R<String>) -> ExternalStrength {
    decide_oidc_strength(EvidenceKind::Oidc, &trusted(), &claims(a, c))
}

fn assert_unknown(cases: Vec<(R<Vec<String>>, R<String>)>) {
    for (i, (a, c)) in cases.into_iter().enumerate() {
        assert_eq!(run(a, c), ExternalStrength::Unknown, "case {i}");
    }
}

#[test]
fn plg_16_five_cases_by_three_kinds() {
    let mut mapped = 0;
    for kind in [EvidenceKind::Oidc, EvidenceKind::OAuth, EvidenceKind::Saml] {
        // (1) 値が無い (2) userinfo だけ (3) 信頼の設定が無い (4) 信頼して表にある (5) 表に無い
        // (2) の入力は (1) と同じ。署名の外の値を渡さないのは型と呼び出し元の契約（読み出し側は TASK-743）。
        // ここは OIDC の入口なので SAML は (4) も「不明」。SAML の対応づけは `saml_strength_tests`。
        let cases = [
            (trusted(), R::Absent, R::Absent),
            (trusted(), R::Absent, R::Absent),
            (OidcStrengthTrust::NotTrusted, amr(&["m1"]), acr("c-strong")),
            (trusted(), amr(&["m1"]), acr("c-strong")),
            (trusted(), amr(&["zz"]), acr("zz")),
        ];
        for (i, (trust, a, c)) in cases.into_iter().enumerate() {
            let r = decide_oidc_strength(kind, &trust, &claims(a, c));
            if r != ExternalStrength::Unknown {
                mapped += 1;
                assert_eq!((kind, i), (EvidenceKind::Oidc, 3));
                assert_eq!(r, ExternalStrength::Mapped(strong()));
            }
        }
    }
    assert_eq!(mapped, 1);
}

#[test]
fn plg_16_single_claim_or_agreeing_claims_map() {
    let s = ExternalStrength::Mapped(strong());
    assert_eq!(run(amr(&["m1"]), R::Absent), s);
    assert_eq!(run(amr(&["m1", "m2"]), R::Absent), s);
    assert_eq!(run(R::Absent, acr("c-strong")), s);
    assert_eq!(run(amr(&["m2"]), acr("c-strong")), s);
    assert_eq!(
        run(amr(&["w1"]), R::Absent),
        ExternalStrength::Mapped(weak())
    );
}

#[test]
fn plg_16_unknown_values_never_raise_strength() {
    assert_unknown(vec![
        (amr(&["zz"]), R::Absent),
        (R::Absent, acr("zz")),
        (amr(&["m1", "zz"]), R::Absent),
        (amr(&["zz", "m1"]), R::Absent),
        (amr(&["m1"]), acr("zz")),
        (amr(&["zz"]), acr("c-strong")),
    ]);
}

#[test]
fn plg_16_disagreement_is_unknown() {
    assert_unknown(vec![
        (amr(&["m1", "w1"]), R::Absent),
        (amr(&["w1", "m1"]), R::Absent),
        (amr(&["m1"]), acr("c-weak")),
        (amr(&["w1"]), acr("c-strong")),
    ]);
}

#[test]
fn plg_16_malformed_values_are_unknown() {
    assert_unknown(vec![
        (R::Unreadable, R::Absent),
        (R::Absent, R::Unreadable),
        (R::Unreadable, acr("c-strong")),
        (amr(&["m1"]), R::Unreadable),
        (amr(&[]), R::Absent),
        (amr(&[]), acr("c-strong")),
        (amr(&[""]), R::Absent),
        (amr(&["m1", ""]), R::Absent),
        (amr(&["m1", "m1"]), R::Absent),
        (R::Absent, acr("")),
        (amr(&["m1"]), acr("")),
    ]);
}

#[test]
fn plg_16_comparison_is_exact_and_tables_are_separate() {
    assert_unknown(vec![
        (amr(&["M1"]), R::Absent),
        (amr(&[" m1"]), R::Absent),
        (amr(&["m1 "]), R::Absent),
        (amr(&["m"]), R::Absent),
        (amr(&["m10"]), R::Absent),
        (amr(&["c-strong"]), R::Absent),
        (R::Absent, acr("C-STRONG")),
        (R::Absent, acr("c-strong ")),
        (R::Absent, acr("m1")),
    ]);
}

#[test]
fn plg_16_default_is_not_trusted_and_empty_table_is_unknown() {
    assert!(matches!(
        OidcStrengthTrust::default(),
        OidcStrengthTrust::NotTrusted
    ));
    let empty = OidcStrengthTrust::Trusted(OidcStrengthTable::new([], []).unwrap());
    let c = claims(amr(&["m1"]), acr("c-strong"));
    assert_eq!(
        decide_oidc_strength(EvidenceKind::Oidc, &empty, &c),
        ExternalStrength::Unknown
    );
}

#[test]
fn plg_16_table_rejects_empty_and_duplicate_values() {
    assert!(MappedStrength::new("").is_err());
    let cases = [
        (vec![("", strong())], StrengthTableError::EmptyExternalValue),
        (
            vec![("a", strong()), ("a", weak())],
            StrengthTableError::DuplicateExternalValue,
        ),
        (
            vec![("a", strong()), ("a", strong())],
            StrengthTableError::DuplicateExternalValue,
        ),
    ];
    for (v, expected) in cases {
        assert_eq!(OidcStrengthTable::new(pairs(&v), []).unwrap_err(), expected);
        assert_eq!(OidcStrengthTable::new([], pairs(&v)).unwrap_err(), expected);
    }
}

#[test]
fn plg_16_debug_hides_values() {
    const MARK: &str = "zz-marker-zz";
    let s = MappedStrength::new(MARK).unwrap();
    let table =
        OidcStrengthTable::new(pairs(&[(MARK, s.clone())]), pairs(&[(MARK, s.clone())])).unwrap();
    let c = claims(amr(&[MARK]), acr(MARK));
    let trust = OidcStrengthTrust::Trusted(table);
    let result = decide_oidc_strength(EvidenceKind::Oidc, &trust, &c);
    assert_eq!(result, ExternalStrength::Mapped(s));
    for out in [
        format!("{c:?} {trust:?} {result:?}"),
        format!("{c:#?} {trust:#?} {result:#?}"),
    ] {
        assert!(!out.contains(MARK), "{out}");
    }
    for e in [
        StrengthTableError::EmptyExternalValue,
        StrengthTableError::DuplicateExternalValue,
    ] {
        assert!(!format!("{e:?}").contains(MARK));
    }
}

#[test]
fn plg_16_order_of_amr_does_not_matter() {
    for v in [["m1", "m2", "zz"], ["m1", "w1", "m2"], ["m1", "m2", "m1"]] {
        for i in 0..v.len() {
            let mut rotated = v;
            rotated.rotate_left(i);
            let mut reversed = rotated;
            reversed.reverse();
            assert_eq!(run(amr(&rotated), R::Absent), ExternalStrength::Unknown);
            assert_eq!(run(amr(&reversed), R::Absent), ExternalStrength::Unknown);
        }
    }
    let s = ExternalStrength::Mapped(strong());
    assert_eq!(run(amr(&["m2", "m1"]), R::Absent), s);
}

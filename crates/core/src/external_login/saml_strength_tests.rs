//! SAML の認証強度の対応づけの試験（`PLG-16`）。強度の名前と外部の値は試験専用で、要件の値ではない。

use super::oidc_strength::{
    ClaimReading as R, ExternalStrength, MappedStrength, StrengthTableError,
};
use super::saml_strength::{
    SamlAuthnContext, SamlStrengthTable, SamlStrengthTrust, SignatureCoverage as Cov,
    decide_saml_strength,
};
use crate::external_assertion::{EvidenceKind, VerificationScope};

fn strong() -> MappedStrength {
    MappedStrength::new("t-strong").unwrap()
}

fn weak() -> MappedStrength {
    MappedStrength::new("t-weak").unwrap()
}

fn pairs(v: &[(&str, MappedStrength)]) -> Vec<(String, MappedStrength)> {
    v.iter()
        .map(|(k, s)| ((*k).to_owned(), s.clone()))
        .collect()
}

pub(super) fn trusted() -> SamlStrengthTrust {
    let p = pairs(&[("t:ref:strong", strong()), ("t:ref:weak", weak())]);
    SamlStrengthTrust::Trusted(SamlStrengthTable::new(p).unwrap())
}

pub(super) fn refs(v: &[&str]) -> R<Vec<String>> {
    R::Present(v.iter().map(|s| (*s).to_owned()).collect())
}

pub(super) fn read(coverage: Cov, class_refs: R<Vec<String>>) -> SamlAuthnContext {
    SamlAuthnContext::new(&VerificationScope::new(), coverage, class_refs)
}

fn run(trust: &SamlStrengthTrust, coverage: Cov, class_refs: R<Vec<String>>) -> ExternalStrength {
    decide_saml_strength(EvidenceKind::Saml, trust, &read(coverage, class_refs))
}

fn assert_unknown(cases: Vec<R<Vec<String>>>) {
    for (i, c) in cases.into_iter().enumerate() {
        assert_eq!(
            run(&trusted(), Cov::Covered, c),
            ExternalStrength::Unknown,
            "case {i}"
        );
    }
}

#[test]
fn plg_16_saml_covered_value_in_table_maps() {
    for (value, expected) in [("t:ref:strong", strong()), ("t:ref:weak", weak())] {
        assert_eq!(
            run(&trusted(), Cov::Covered, refs(&[value])),
            ExternalStrength::Mapped(expected)
        );
    }
}

#[test]
fn plg_16_saml_value_outside_signature_is_unknown() {
    let value = ["t:ref:strong"];
    assert_eq!(
        run(&trusted(), Cov::Covered, refs(&value)),
        ExternalStrength::Mapped(strong())
    );
    assert_eq!(
        run(&trusted(), Cov::NotCovered, refs(&value)),
        ExternalStrength::Unknown
    );
    assert_eq!(
        run(&trusted(), Cov::NotCovered, R::Unreadable),
        ExternalStrength::Unknown
    );
}

#[test]
fn plg_16_saml_unlisted_or_missing_value_is_unknown() {
    assert_unknown(vec![refs(&["t:ref:other"]), R::Absent]);
}

#[test]
fn plg_16_saml_without_trusted_table_is_unknown() {
    assert!(matches!(
        SamlStrengthTrust::default(),
        SamlStrengthTrust::NotTrusted
    ));
    let empty = SamlStrengthTrust::Trusted(SamlStrengthTable::new([]).unwrap());
    for trust in [SamlStrengthTrust::NotTrusted, empty] {
        assert_eq!(
            run(&trust, Cov::Covered, refs(&["t:ref:strong"])),
            ExternalStrength::Unknown
        );
    }
}

#[test]
fn plg_13_other_kinds_are_unknown() {
    for kind in [EvidenceKind::Oidc, EvidenceKind::OAuth] {
        let c = read(Cov::Covered, refs(&["t:ref:strong"]));
        assert_eq!(
            decide_saml_strength(kind, &trusted(), &c),
            ExternalStrength::Unknown
        );
    }
}

#[test]
fn plg_16_saml_malformed_or_multiple_values_are_unknown() {
    assert_unknown(vec![
        R::Unreadable,
        refs(&[]),
        refs(&[""]),
        refs(&["t:ref:strong", "t:ref:strong"]),
        refs(&["t:ref:strong", "t:ref:weak"]),
        refs(&["t:ref:weak", "t:ref:strong"]),
        refs(&["t:ref:strong", "t:ref:other"]),
        refs(&["t:ref:other", "t:ref:strong"]),
    ]);
    let same = pairs(&[("a", strong()), ("b", strong())]);
    let same = SamlStrengthTrust::Trusted(SamlStrengthTable::new(same).unwrap());
    for v in [["a", "b"], ["b", "a"]] {
        assert_eq!(
            run(&same, Cov::Covered, refs(&v)),
            ExternalStrength::Unknown
        );
    }
}

#[test]
fn plg_16_saml_comparison_is_exact() {
    assert_unknown(vec![
        refs(&["T:REF:STRONG"]),
        refs(&[" t:ref:strong"]),
        refs(&["t:ref:strong "]),
        refs(&["t:ref:strong\n"]),
        refs(&["t:ref:stron"]),
        refs(&["t:ref:stronger"]),
        refs(&["t:ref:strong/"]),
    ]);
}

#[test]
fn plg_16_saml_table_rejects_empty_and_duplicate_values() {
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
        assert_eq!(SamlStrengthTable::new(pairs(&v)).unwrap_err(), expected);
    }
}

#[test]
fn plg_16_saml_debug_hides_values() {
    const MARK: &str = "zz-marker-zz";
    let s = MappedStrength::new(MARK).unwrap();
    let table = SamlStrengthTable::new(pairs(&[(MARK, s.clone())])).unwrap();
    let trust = SamlStrengthTrust::Trusted(table);
    let inside = read(Cov::Covered, refs(&[MARK]));
    let outside = read(Cov::NotCovered, refs(&[MARK]));
    let result = decide_saml_strength(EvidenceKind::Saml, &trust, &inside);
    assert_eq!(result, ExternalStrength::Mapped(s));
    for out in [
        format!("{inside:?} {outside:?} {trust:?} {result:?}"),
        format!("{inside:#?} {outside:#?} {trust:#?} {result:#?}"),
    ] {
        assert!(!out.contains(MARK), "{out}");
    }
}

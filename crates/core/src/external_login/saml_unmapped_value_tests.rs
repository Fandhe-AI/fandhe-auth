//! 署名のない値と対応表に無い値が「不明」になる負の試験（`PLG-16` の操作の (1)・(2)・(5)。`TASK-734` の (イ)）。
//!
//! 強度の名前と外部の値は試験専用で、要件の値ではない。
//!
//! 限界: 署名の内外は呼び出し元の申告で、XML 署名は検証していない（`TASK-742`）。
//! 合格は `PLG-16`・`PLG-36` を満たした・確定したことを表さない（`ACPT-7`・`CG-2`）。

use super::oidc_strength::{ClaimReading as R, ExternalStrength, MappedStrength};
use super::oidc_strength_tests as oidc;
use super::saml_strength::{
    SamlAuthnContext, SamlStrengthTable, SamlStrengthTrust, SignatureCoverage as Cov,
    decide_saml_strength,
};
use super::saml_strength_tests as saml;
use crate::external_assertion::EvidenceKind;

type Rows = [(&'static str, MappedStrength)];

fn rows_a() -> Vec<(&'static str, MappedStrength)> {
    vec![
        ("t:ref:strong", oidc::strong()),
        ("t:ref:weak", oidc::weak()),
    ]
}

fn rows_b() -> Vec<(&'static str, MappedStrength)> {
    vec![("t:ref:strong", oidc::weak()), ("t:ref:b", oidc::strong())]
}

fn decide(rows: &Rows, context: &SamlAuthnContext) -> ExternalStrength {
    let table = SamlStrengthTable::new(oidc::pairs(rows)).unwrap();
    let trust = SamlStrengthTrust::Trusted(table);
    decide_saml_strength(EvidenceKind::Saml, &trust, context)
}

#[test]
fn plg_16_saml_signed_value_not_in_the_table_is_unknown() {
    let cases = [
        (rows_a(), "t:ref:b"),
        (rows_a(), "t:ref:other"),
        (rows_b(), "t:ref:weak"),
        (rows_b(), "t:ref:other"),
    ];
    for (i, (mut rows, value)) in cases.into_iter().enumerate() {
        let context = saml::read(Cov::Covered, saml::refs(&[value]));
        assert_eq!(
            decide(&rows, &context),
            ExternalStrength::Unknown,
            "case {i}"
        );
        // 陽性対照: 違いは、その値の行が表にあることだけ。
        rows.push((value, oidc::strong()));
        assert_eq!(
            decide(&rows, &context),
            ExternalStrength::Mapped(oidc::strong()),
            "case {i}"
        );
    }
}

#[test]
fn plg_16_saml_missing_value_is_unknown() {
    let single = vec![("t:ref:strong", oidc::strong())];
    let cases = [
        (rows_a(), "t:ref:strong", oidc::strong()),
        (rows_b(), "t:ref:b", oidc::strong()),
        (single, "t:ref:strong", oidc::strong()),
    ];
    for (i, (rows, value, expected)) in cases.into_iter().enumerate() {
        let missing = saml::read(Cov::Covered, R::Absent);
        assert_eq!(
            decide(&rows, &missing),
            ExternalStrength::Unknown,
            "case {i}"
        );
        // 陽性対照: 違いは、値があることだけ。
        let present = saml::read(Cov::Covered, saml::refs(&[value]));
        assert_eq!(
            decide(&rows, &present),
            ExternalStrength::Mapped(expected),
            "case {i}"
        );
    }
}

#[test]
fn plg_16_saml_listed_value_outside_signature_is_unknown() {
    let cases = [
        (rows_a(), "t:ref:strong", oidc::strong()),
        (rows_a(), "t:ref:weak", oidc::weak()),
        (rows_b(), "t:ref:strong", oidc::weak()),
        (rows_b(), "t:ref:b", oidc::strong()),
    ];
    for (i, (rows, value, expected)) in cases.into_iter().enumerate() {
        let outside = saml::read(Cov::NotCovered, saml::refs(&[value]));
        assert_eq!(
            decide(&rows, &outside),
            ExternalStrength::Unknown,
            "case {i}"
        );
        // 陽性対照: 違いは、署名の内であることだけ。
        let inside = saml::read(Cov::Covered, saml::refs(&[value]));
        assert_eq!(
            decide(&rows, &inside),
            ExternalStrength::Mapped(expected),
            "case {i}"
        );
    }
}

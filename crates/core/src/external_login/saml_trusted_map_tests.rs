//! 署名で守られた値と、接続で信頼する設定の組み合わせの試験（`PLG-16` の (4)・(3)。`TASK-734` の (ア)・(ウ)）。
//!
//! 強度の名前と外部の値は試験専用で、要件の値ではない。
//!
//! 限界: 署名の内外は呼び出し元の申告で、XML 署名は検証していない（`TASK-742`）。
//! 判定の結果は使う側へ結ばれていない。合格は `PLG-16`・`PLG-36` を満たした・確定したことを表さない
//! （`ACPT-7`・`CG-2`）。

use super::oidc_strength::ExternalStrength;
use super::oidc_strength_tests as oidc;
use super::saml_strength::{
    SamlStrengthTable, SamlStrengthTrust, SignatureCoverage as Cov, decide_saml_strength,
};
use super::saml_strength_tests as saml;
use crate::external_assertion::EvidenceKind;

#[test]
fn plg_16_saml_signed_value_maps_by_the_connections_own_table() {
    let a = saml::trusted();
    // A と共通の値は、右側を逆にする。
    let b = oidc::pairs(&[("t:ref:strong", oidc::weak()), ("t:ref:b", oidc::strong())]);
    let b = SamlStrengthTrust::Trusted(SamlStrengthTable::new(b).unwrap());
    let cases = [
        (&a, "t:ref:strong", oidc::strong()),
        (&a, "t:ref:weak", oidc::weak()),
        (&b, "t:ref:strong", oidc::weak()),
        (&b, "t:ref:b", oidc::strong()),
    ];
    for (i, (trust, value, expected)) in cases.into_iter().enumerate() {
        let context = saml::read(Cov::Covered, saml::refs(&[value]));
        assert_eq!(
            decide_saml_strength(EvidenceKind::Saml, trust, &context),
            ExternalStrength::Mapped(expected),
            "case {i}"
        );
    }
}

#[test]
fn plg_16_saml_signed_value_without_trust_setting_is_unknown() {
    let cases = [
        ("t:ref:strong", oidc::strong()),
        ("t:ref:weak", oidc::weak()),
    ];
    for (i, (value, mapped)) in cases.into_iter().enumerate() {
        let context = saml::read(Cov::Covered, saml::refs(&[value]));
        let decide = |trust| decide_saml_strength(EvidenceKind::Saml, &trust, &context);
        assert_eq!(
            decide(SamlStrengthTrust::NotTrusted),
            ExternalStrength::Unknown,
            "case {i}"
        );
        assert_eq!(
            decide(SamlStrengthTrust::default()),
            ExternalStrength::Unknown,
            "case {i}"
        );
        // 陽性対照: 違いは信頼の設定だけ。
        assert_eq!(
            decide(saml::trusted()),
            ExternalStrength::Mapped(mapped),
            "case {i}"
        );
    }
}

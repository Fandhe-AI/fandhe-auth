//! SAML の接続の登録の検査の試験（`PLG-42`）。値は試験専用の合成で、要件の値ではない。
//! 署名方式の候補が未決の間は、入口に合格する設定が無い。ほかの行は 1 行ずつ確かめる。

use super::connection_check::{ConnectionConfigError, ConnectionConfigErrorKind as Kind};
use super::method_check::{CheckId, CheckItem, CheckStage, ContractSuite, method_check_table};
use super::saml_connection_check::{
    SamlConnectionConfig, validate_rows_for_test, validate_saml_connection,
};
use crate::plugin_registry::ExternalAuthMethod;

fn config() -> SamlConnectionConfig {
    SamlConnectionConfig {
        idp_entity_id: Some("https://idp.example/entity".to_owned()),
        idp_verification_key: Some("synthetic-verification-key".to_owned()),
        signing_alg: Some("synthetic-alg".to_owned()),
        sp_audience: Some("https://sp.example/entity".to_owned()),
        acs_url: Some("https://sp.example/acs".to_owned()),
        authn_context_map: Default::default(),
    }
}

fn rejected(item: CheckId, kind: Kind) -> Result<(), ConnectionConfigError> {
    Err(ConnectionConfigError { item, kind })
}

fn row(id: CheckId) -> [CheckItem; 1] {
    [CheckItem {
        id,
        stage: CheckStage::Registration,
        suite: ContractSuite::Saml,
        refs: &[],
    }]
}

fn one(item: CheckId, config: &SamlConnectionConfig) -> Result<(), ConnectionConfigError> {
    validate_rows_for_test(&row(item), config)
}

type Set = fn(&mut SamlConnectionConfig, Option<String>);

/// 項目ごとの欄の書き換え。
const FIELDS: [(CheckId, Set); 5] = [
    (CheckId::IdpEntityId, |c, v| c.idp_entity_id = v),
    (CheckId::IdpVerificationKey, |c, v| {
        c.idp_verification_key = v
    }),
    (CheckId::AllowedSigningAlgorithms, |c, v| c.signing_alg = v),
    (CheckId::SpAudience, |c, v| c.sp_audience = v),
    (CheckId::AcsUrl, |c, v| c.acs_url = v),
];

#[test]
fn plg42_complete_config_is_still_rejected_at_the_signing_alg() {
    let expected = rejected(CheckId::AllowedSigningAlgorithms, Kind::NotAllowed);
    assert_eq!(validate_saml_connection(&config()), expected);
}

#[test]
fn plg42_no_signing_alg_is_allowed_while_the_candidates_are_undecided() {
    for alg in [
        "RS256",
        "ES256",
        "none",
        "rsa-sha256",
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
    ] {
        let mut c = config();
        c.signing_alg = Some(alg.to_owned());
        let expected = rejected(CheckId::AllowedSigningAlgorithms, Kind::NotAllowed);
        assert_eq!(validate_saml_connection(&c), expected, "{alg}");
    }
}

#[test]
fn plg42_each_missing_or_empty_item_is_rejected_as_that_item() {
    for (item, set) in FIELDS {
        for value in [None, Some(String::new()), Some(" \t".to_owned())] {
            let mut c = config();
            set(&mut c, value);
            assert_eq!(one(item, &c), rejected(item, Kind::Unset), "{item:?}");
        }
    }
}

#[test]
fn plg42_missing_cases_cover_the_registration_rows_of_the_table() {
    let rows: Vec<CheckId> = method_check_table(ExternalAuthMethod::Saml)
        .specific
        .iter()
        .filter(|r| r.stage == CheckStage::Registration)
        .map(|r| r.id)
        .collect();
    let cases: Vec<CheckId> = FIELDS.iter().map(|(item, _)| *item).collect();
    assert_eq!(rows, cases);
}

#[test]
fn plg42_present_values_pass_the_rows_other_than_the_signing_alg() {
    for (item, _) in FIELDS {
        if item != CheckId::AllowedSigningAlgorithms {
            assert_eq!(one(item, &config()), Ok(()), "{item:?}");
        }
    }
}

#[test]
fn plg43_row_without_a_check_is_rejected() {
    let expected = rejected(CheckId::ClientId, Kind::NotImplemented);
    assert_eq!(one(CheckId::ClientId, &config()), expected);
}

#[test]
fn secr23_debug_of_config_and_error_holds_no_value() {
    const MARK: &str = "zzmarkzz";
    let mut c = config();
    for (_, set) in FIELDS {
        set(&mut c, Some(MARK.to_owned()));
    }
    assert!(!format!("{c:?}").contains(MARK));
    let error = validate_saml_connection(&c).unwrap_err();
    assert!(!format!("{error:?}").contains(MARK));
}

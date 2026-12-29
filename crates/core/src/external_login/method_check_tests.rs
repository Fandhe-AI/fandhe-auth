//! 方式ごとの検査表の内部の整合（`PLG-41`・`PLG-42`・`PLG-36`・`D-2026-11-21-9` の (4)(i)）。

use super::method_check::{
    CheckId, CheckItem, CheckStage, ContractSuite, MethodCheckTable, method_check_table,
};
use crate::plugin_registry::ExternalAuthMethod;

use CheckStage::{CoreRuntime, PluginContract, Registration};

const METHODS: [ExternalAuthMethod; 3] = [
    ExternalAuthMethod::Oidc,
    ExternalAuthMethod::OAuth,
    ExternalAuthMethod::Saml,
];

const STAGES: [CheckStage; 3] = [Registration, CoreRuntime, PluginContract];

fn own_suite(method: ExternalAuthMethod) -> ContractSuite {
    match method {
        ExternalAuthMethod::Oidc => ContractSuite::Oidc,
        ExternalAuthMethod::OAuth => ContractSuite::OAuth,
        ExternalAuthMethod::Saml => ContractSuite::Saml,
    }
}

fn all(table: &MethodCheckTable) -> impl Iterator<Item = &CheckItem> {
    table.common.iter().chain(table.specific)
}

fn has(method: ExternalAuthMethod, id: CheckId, stage: CheckStage) -> bool {
    all(method_check_table(method)).any(|i| i.id == id && i.stage == stage)
}

fn missing_stages(items: &[CheckItem]) -> usize {
    STAGES
        .iter()
        .filter(|s| !items.iter().any(|i| i.stage == **s))
        .count()
}

fn duplicates<'a>(items: impl Iterator<Item = &'a CheckItem>) -> usize {
    let mut seen: Vec<(CheckId, CheckStage)> = Vec::new();
    let mut count = 0;
    for item in items {
        if seen.contains(&(item.id, item.stage)) {
            count += 1;
        }
        seen.push((item.id, item.stage));
    }
    count
}

fn foreign_suites(items: &[CheckItem], own: ContractSuite) -> usize {
    items
        .iter()
        .filter(|i| i.suite != ContractSuite::Common && i.suite != own)
        .count()
}

fn is_behavior_id(id: &str) -> bool {
    id.split_once('-').is_some_and(|(prefix, number)| {
        !prefix.is_empty()
            && prefix.bytes().all(|b| b.is_ascii_uppercase())
            && !number.is_empty()
            && number.bytes().all(|b| b.is_ascii_digit())
    })
}

#[test]
fn plg41_every_method_has_all_stages_without_duplicates() {
    for method in METHODS {
        let table = method_check_table(method);
        assert_eq!(missing_stages(table.common), 0, "{method:?} common");
        assert_eq!(missing_stages(table.specific), 0, "{method:?} specific");
        assert_eq!(duplicates(all(table)), 0, "{method:?}");
        for item in all(table) {
            assert!(!item.refs.is_empty(), "{method:?} {:?}", item.id);
            assert!(item.refs.iter().all(|r| is_behavior_id(r)), "{:?}", item.id);
        }
    }
}

#[test]
fn plg36_plg44_suites_do_not_mix_methods() {
    for method in METHODS {
        let table = method_check_table(method);
        let own = own_suite(method);
        assert_eq!(table.suites, [ContractSuite::Common, own]);
        assert!(
            table
                .common
                .iter()
                .all(|i| i.suite == ContractSuite::Common)
        );
        assert_eq!(foreign_suites(table.specific, own), 0, "{method:?}");
    }
}

#[test]
fn plg41_common_invariants_are_core_runtime_checks_for_every_method() {
    for method in METHODS {
        for id in ["PLG-1", "PLG-2", "PLG-3", "PLG-15", "PLG-38", "PLG-40"] {
            assert!(
                method_check_table(method)
                    .common
                    .iter()
                    .any(|i| i.stage == CoreRuntime && i.refs.contains(&id)),
                "{method:?} {id}"
            );
        }
    }
}

/// 期待値の 1 行。組と根拠も固定する（組の割り当ての正本は `PLG-36`）。
type Row = (CheckId, ContractSuite, &'static [&'static str]);

fn rows(items: &[CheckItem], stage: CheckStage) -> Vec<Row> {
    items
        .iter()
        .filter(|i| i.stage == stage)
        .map(|i| (i.id, i.suite, i.refs))
        .collect()
}

/// 方式に固有の項目の期待値。
struct Specific {
    registration: &'static [Row],
    runtime: &'static [Row],
    contract: &'static [Row],
}

/// 方式の網羅の `match`。方式を足すと、ここに期待値を書くまでコンパイルできない。
fn expected_specific(method: ExternalAuthMethod) -> Specific {
    use CheckId as I;
    use ContractSuite::{Common as C, OAuth as A, Oidc as O, Saml as S};
    match method {
        ExternalAuthMethod::Oidc => Specific {
            registration: &[
                (I::Issuer, O, &["PLG-42"]),
                (I::ClientId, O, &["PLG-42"]),
                (I::AllowedSigningAlgorithms, O, &["PLG-42"]),
                (I::JwksUri, O, &["PLG-42"]),
                (I::PkceS256Support, O, &["PLG-42"]),
                (I::ClientSecretMethod, O, &["PLG-42"]),
                (I::AuthorizationEndpoint, O, &["PLG-42"]),
                (I::RedirectUri, O, &["PLG-42"]),
                (I::AllowedScopes, O, &["PLG-42"]),
                (I::DestinationAllowlist, O, &["HOST-8", "PLG-42"]),
            ],
            runtime: &[
                (I::PkceS256, O, &["PLG-6"]),
                (I::Nonce, O, &["PLG-5", "PLG-7"]),
                (I::Iss, C, &["PLG-43"]),
                (I::Aud, C, &["PLG-43"]),
                (I::Alg, C, &["PLG-43"]),
                (I::Azp, C, &["PLG-43"]),
                (I::UnsignedStrengthRejection, O, &["PLG-16"]),
                (I::StepUpSatisfaction, O, &["PLG-39"]),
            ],
            contract: &[
                (I::IdTokenSignature, O, &["PLG-8"]),
                (I::Alg, O, &["PLG-8"]),
                (I::Iss, O, &["PLG-9"]),
                (I::Aud, O, &["PLG-9"]),
                (I::Azp, O, &["PLG-9"]),
                (I::IdTokenTime, O, &["PLG-10"]),
                (I::UnsignedStrengthRejection, O, &["PLG-16"]),
                (I::StepUpSatisfaction, O, &["PLG-39"]),
            ],
        },
        // 許可する署名方式は無い。
        ExternalAuthMethod::OAuth => Specific {
            registration: &[
                (I::ClientId, A, &["PLG-42"]),
                (I::AuthorizationEndpoint, A, &["PLG-42"]),
                (I::TokenEndpoint, A, &["PLG-42"]),
                (I::UserinfoEndpoint, A, &["PLG-42"]),
                (I::PkceS256Support, A, &["PLG-42"]),
                (I::SubjectSource, A, &["PLG-42"]),
                (I::ClientSecretMethod, A, &["PLG-42"]),
                (I::RedirectUri, A, &["PLG-42"]),
                (I::AllowedScopes, A, &["PLG-42"]),
                (I::IdentityNamespace, A, &["PLG-42"]),
                (I::DestinationAllowlist, A, &["HOST-8", "PLG-42"]),
            ],
            runtime: &[
                (I::PkceS256, A, &["PLG-6"]),
                (I::AccessTokenAudience, C, &["PLG-43"]),
                (I::UserinfoSubject, C, &["PLG-43"]),
                (I::UnsignedStrengthRejection, A, &["PLG-16"]),
                (I::StepUpSatisfaction, A, &["PLG-39"]),
            ],
            contract: &[
                (I::AccessTokenAudience, A, &["PLG-14"]),
                (I::UserinfoSubject, A, &["PLG-14"]),
                (I::OAuthEvidenceStrength, A, &["PLG-13"]),
                (I::UnsignedStrengthRejection, A, &["PLG-16"]),
                (I::StepUpSatisfaction, A, &["PLG-39"]),
            ],
        },
        // OAuth 固有の項目・送り方・`Recipient`・`Destination` の登録・宛先の許可リストは無い。
        ExternalAuthMethod::Saml => Specific {
            registration: &[
                (I::IdpEntityId, S, &["PLG-42"]),
                (I::IdpVerificationKey, S, &["PLG-42"]),
                (I::AllowedSigningAlgorithms, S, &["PLG-42"]),
                (I::SpAudience, S, &["PLG-42"]),
                (I::AcsUrl, S, &["PLG-42"]),
            ],
            runtime: &[
                (I::InResponseTo, C, &["PLG-43"]),
                (I::SamlAudience, C, &["PLG-43"]),
                (I::Recipient, C, &["PLG-43"]),
                (I::Destination, C, &["PLG-43"]),
                (I::ReplayRejection, S, &["PLG-34"]),
                (I::UnsignedStrengthRejection, S, &["PLG-16"]),
                (I::StepUpSatisfaction, S, &["PLG-39"]),
            ],
            contract: &[
                (I::XmlSignature, S, &["PLG-33"]),
                (I::SignedElementMatch, S, &["PLG-33"]),
                (I::InResponseTo, S, &["PLG-33", "PLG-34"]),
                (I::SamlAudience, S, &["PLG-33"]),
                (I::Recipient, S, &["PLG-33"]),
                (I::Destination, S, &["PLG-33"]),
                (I::AssertionExpiry, S, &["PLG-33"]),
                (I::SignatureWrappingRejection, S, &["PLG-33", "PLG-36"]),
                (I::ParserDifferentialRejection, S, &["PLG-36"]),
                (I::CommentInjectionRejection, S, &["PLG-36"]),
                (I::KeyInfoKeyRejection, S, &["PLG-36"]),
                (I::UnsignedAssertionRejection, S, &["PLG-33"]),
                (I::UnsignedStrengthRejection, S, &["PLG-16"]),
                (I::StepUpSatisfaction, S, &["PLG-39"]),
            ],
        },
    }
}

/// `METHODS` が列挙の全部であることを、定義の列挙子の数との一致で確かめる（`non_exhaustive` でも
/// 列挙子を数える手段が言語に無いため、定義の本文を読む）。
#[test]
fn plg41_methods_list_covers_every_variant() {
    let source = include_str!("../plugin_registry.rs");
    let body = source
        // 1 つの文字列で書くと `make method-add` が enum の定義と数える。
        .split_once(concat!("pub enum ", "ExternalAuthMethod {"))
        .and_then(|(_, rest)| rest.split_once('}'))
        .map(|(body, _)| body)
        .expect("enum definition");
    let variants: Vec<&str> = body
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("//") && !l.starts_with("#["))
        .collect();
    let listed: Vec<String> = METHODS.iter().map(|m| format!("{m:?},")).collect();
    assert_eq!(variants, listed);
}

/// 方式を足して既存の固有の表を使い回す・空の表を返すと落ちる。
#[test]
fn plg41_specific_tables_are_non_empty_and_distinct() {
    for (index, method) in METHODS.iter().enumerate() {
        let specific = method_check_table(*method).specific;
        assert!(!specific.is_empty(), "{method:?}");
        for other in &METHODS[index + 1..] {
            let other_specific = method_check_table(*other).specific;
            assert!(
                STAGES
                    .iter()
                    .any(|s| rows(specific, *s) != rows(other_specific, *s)),
                "{method:?} {other:?}"
            );
        }
    }
}

#[test]
fn plg42_method_specific_registration_items_match_exactly() {
    for method in METHODS {
        let table = method_check_table(method);
        assert_eq!(
            rows(table.specific, Registration),
            expected_specific(method).registration,
            "{method:?}"
        );
    }
}

/// 上の固有の登録の項目を除く、残りの必須項目。行を消すか、組・根拠を変えると落ちる。
#[test]
fn plg41_plg43_remaining_items_match_exactly() {
    use CheckId as I;
    use ContractSuite::Common as C;
    let common: [(CheckStage, &[Row]); 3] = [
        (
            Registration,
            &[
                (I::ConnectionId, C, &["PLG-42"]),
                (I::PluginId, C, &["PLG-42"]),
                (I::DescriptorMethodConsistency, C, &["PLG-42", "PLG-43"]),
                (I::SelfIssuerCollision, C, &["PLG-29", "PLG-42"]),
                (I::ConfigCheck, C, &["HOST-17", "PLG-42"]),
            ],
        ),
        (
            CoreRuntime,
            &[
                (I::StartSelectionBinding, C, &["PLG-1"]),
                (I::FlowResultBinding, C, &["PLG-2"]),
                (I::State, C, &["PLG-5"]),
                (I::SingleUse, C, &["PLG-3"]),
                (I::FlowExpiry, C, &["PLG-4"]),
                (I::StableSubject, C, &["PLG-15"]),
                (I::SecretRedaction, C, &["PLG-38"]),
                (I::DisabledConnectionRejection, C, &["PLG-40"]),
                (I::EvidenceMatch, C, &["PLG-43"]),
                (I::UniformOutwardRejection, C, &["PLG-32"]),
            ],
        ),
        (
            PluginContract,
            &[
                (
                    I::InvariantViolationRejection,
                    C,
                    &["PLG-1", "PLG-2", "PLG-3", "PLG-15", "PLG-38", "PLG-40"],
                ),
                (I::FlowExpiry, C, &["PLG-4"]),
                (I::ExternalTokenRejection, C, &["PLG-12"]),
                (I::MalformedResponseRejection, C, &["PLG-30"]),
                (I::UniformOutwardRejection, C, &["PLG-32"]),
            ],
        ),
    ];
    for method in METHODS {
        let table = method_check_table(method);
        let expected = expected_specific(method);
        for (stage, common_rows) in common {
            assert_eq!(
                rows(table.common, stage),
                common_rows,
                "{method:?} {stage:?}"
            );
        }
        assert_eq!(
            rows(table.specific, CoreRuntime),
            expected.runtime,
            "{method:?}"
        );
        assert_eq!(
            rows(table.specific, PluginContract),
            expected.contract,
            "{method:?}"
        );
    }
}

#[test]
fn plg5_state_is_required_for_every_method() {
    for method in METHODS {
        assert!(has(method, CheckId::State, CoreRuntime), "{method:?}");
    }
}

#[test]
fn plg43_evidence_values_are_checked_by_core_and_contract() {
    use CheckId as I;
    let cases: [(ExternalAuthMethod, &[CheckId]); 2] = [
        (ExternalAuthMethod::Oidc, &[I::Iss, I::Aud, I::Alg, I::Azp]),
        (
            ExternalAuthMethod::Saml,
            &[
                I::InResponseTo,
                I::SamlAudience,
                I::Recipient,
                I::Destination,
            ],
        ),
    ];
    for (method, ids) in cases {
        for id in ids {
            assert!(has(method, *id, CoreRuntime), "{method:?} {id:?}");
            assert!(has(method, *id, PluginContract), "{method:?} {id:?}");
        }
    }
}

#[test]
fn plg6_pkce_s256_is_required_for_code_flow_methods_only() {
    for method in [ExternalAuthMethod::Oidc, ExternalAuthMethod::OAuth] {
        assert!(has(method, CheckId::PkceS256Support, Registration));
        assert!(has(method, CheckId::PkceS256, CoreRuntime));
    }
    let saml = method_check_table(ExternalAuthMethod::Saml);
    assert!(!all(saml).any(|i| matches!(i.id, CheckId::PkceS256 | CheckId::PkceS256Support)));
}

#[test]
fn plg36_saml_minimum_negative_tests_are_contract_items() {
    use CheckId as I;
    for id in [
        I::SignatureWrappingRejection,
        I::ParserDifferentialRejection,
        I::CommentInjectionRejection,
        I::KeyInfoKeyRejection,
    ] {
        assert!(has(ExternalAuthMethod::Saml, id, PluginContract), "{id:?}");
    }
}

/// 上の試験が使う判定が、壊した見本で落ちることの対照。
#[test]
fn plg41_consistency_predicates_detect_broken_tables() {
    let item = CheckItem {
        id: CheckId::Nonce,
        stage: CoreRuntime,
        suite: ContractSuite::Saml,
        refs: &["PLG-7"],
    };
    assert_eq!(missing_stages(&[item]), 2);
    assert_eq!(duplicates([item, item].iter()), 1);
    assert_eq!(foreign_suites(&[item], ContractSuite::Oidc), 1);
    assert!(!is_behavior_id("D-2026-12-24-7"));
    assert!(!is_behavior_id("PLG"));
}

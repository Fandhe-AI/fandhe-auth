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

#[test]
fn plg42_method_specific_registration_items_match_exactly() {
    use CheckId as I;
    let expected: [(ExternalAuthMethod, &[CheckId]); 3] = [
        (
            ExternalAuthMethod::Oidc,
            &[
                I::Issuer,
                I::ClientId,
                I::AllowedSigningAlgorithms,
                I::JwksUri,
                I::PkceS256Support,
                I::ClientSecretMethod,
            ],
        ),
        (
            ExternalAuthMethod::OAuth,
            // 許可する署名方式は無い。
            &[
                I::ClientId,
                I::AuthorizationEndpoint,
                I::TokenEndpoint,
                I::UserinfoEndpoint,
                I::PkceS256Support,
                I::SubjectSource,
                I::ClientSecretMethod,
            ],
        ),
        (
            ExternalAuthMethod::Saml,
            // OAuth 固有の項目・送り方・`Recipient`・`Destination` は無い。
            &[
                I::IdpEntityId,
                I::IdpVerificationKey,
                I::AllowedSigningAlgorithms,
                I::SpAudience,
                I::AcsUrl,
            ],
        ),
    ];
    for (method, ids) in expected {
        let actual: Vec<CheckId> = method_check_table(method)
            .specific
            .iter()
            .filter(|i| i.stage == Registration)
            .map(|i| i.id)
            .collect();
        assert_eq!(actual, ids, "{method:?}");
    }
}

/// 上の固有の登録の項目を除く、残りの必須項目。行を消すと落ちる。
#[test]
fn plg41_plg43_remaining_items_match_exactly() {
    use CheckId as I;
    let ids = |items: &[CheckItem], stage: CheckStage| -> Vec<CheckId> {
        items
            .iter()
            .filter(|i| i.stage == stage)
            .map(|i| i.id)
            .collect()
    };
    let common: [(CheckStage, &[CheckId]); 3] = [
        (
            Registration,
            &[
                I::ConnectionId,
                I::PluginId,
                I::DescriptorMethodConsistency,
                I::SelfIssuerCollision,
                I::ConfigCheck,
            ],
        ),
        (
            CoreRuntime,
            &[
                I::StartSelectionBinding,
                I::FlowResultBinding,
                I::SingleUse,
                I::StableSubject,
                I::SecretRedaction,
                I::DisabledConnectionRejection,
                I::EvidenceMatch,
            ],
        ),
        (PluginContract, &[I::InvariantViolationRejection]),
    ];
    // (方式, 本体の実行時, 契約テスト)
    let specific: [(ExternalAuthMethod, &[CheckId], &[CheckId]); 3] = [
        (
            ExternalAuthMethod::Oidc,
            &[
                I::PkceS256,
                I::State,
                I::Nonce,
                I::Iss,
                I::Aud,
                I::Alg,
                I::Azp,
            ],
            &[
                I::IdTokenSignature,
                I::Alg,
                I::Iss,
                I::Aud,
                I::Azp,
                I::IdTokenTime,
            ],
        ),
        (
            ExternalAuthMethod::OAuth,
            &[I::PkceS256, I::AccessTokenAudience, I::UserinfoSubject],
            &[I::AccessTokenAudience, I::UserinfoSubject],
        ),
        (
            ExternalAuthMethod::Saml,
            &[
                I::InResponseTo,
                I::SamlAudience,
                I::Recipient,
                I::Destination,
                I::ReplayRejection,
            ],
            &[
                I::XmlSignature,
                I::SignedElementMatch,
                I::InResponseTo,
                I::SamlAudience,
                I::Recipient,
                I::Destination,
                I::AssertionExpiry,
                I::SignatureWrappingRejection,
                I::ParserDifferentialRejection,
                I::CommentInjectionRejection,
                I::KeyInfoKeyRejection,
                I::UnsignedAssertionRejection,
            ],
        ),
    ];
    for (method, runtime, contract) in specific {
        let table = method_check_table(method);
        for (stage, expected) in common {
            assert_eq!(ids(table.common, stage), expected, "{method:?} {stage:?}");
        }
        assert_eq!(ids(table.specific, CoreRuntime), runtime, "{method:?}");
        assert_eq!(ids(table.specific, PluginContract), contract, "{method:?}");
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

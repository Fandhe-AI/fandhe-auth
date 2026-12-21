//! TASK-732 5/8（#5401）: 外部ログインの検証結果の不正入力の負の試験。根拠は `PLG-11`・`PLG-12`・`PLG-15`・`IDLK-1`。
//! 公開 API だけを使い、crate の外の Plugin・組込み先と同じ立場で拒否の種類まで確かめる。
//! 単一欠陥の行は、1 つだけ直すと通る陽性対照を持つ。SAML の拒否は暫定（`D-2026-12-02-4` の (3)(d)）。
//!
//! 範囲外: fuzz（#5402）・秘密値の走査（#5403）・完了の入口での照合（`TASK-743`）。
//! 型で閉じた拒否（構造体リテラル・`FromStr`・印の生成）は各 module の `compile_fail` が持つ。
//! 空白だけ・制御文字・長さの拒否は spec に無く、足さない（決めるのは人）。
//!
//! 限界: 〔仮想〕の確認で、`PLG-11`〜`PLG-15` を満たした根拠や確定にならない（ACPT-7）。
//! 人のレビュー（TASK-83）の代わりにならない。方式と出所の組の対応は提案で spec に無い。

use fandhe_auth_core::external_assertion::{
    AssertionIssuer, ConnectionId, EmptyValueError, ExternalSubject,
};
use fandhe_auth_core::external_login::{IdentifierError, PluginId};
use fandhe_auth_core::plugin_registry::{
    ExternalAuthMethod, PluginContractVersion, PluginDescriptor, PluginRegisterError,
    PluginRegistry, SubjectSource,
};
use std::collections::BTreeSet;

fn desc(id: &str, method: ExternalAuthMethod, source: SubjectSource) -> PluginDescriptor {
    PluginDescriptor::new_with_subject_source(
        PluginId::new(id).unwrap(),
        method,
        PluginContractVersion::CURRENT,
        BTreeSet::new(),
        source,
    )
}

fn seeded() -> PluginRegistry {
    let mut r = PluginRegistry::new();
    r.register(desc(
        "keep",
        ExternalAuthMethod::Oidc,
        SubjectSource::OidcSub,
    ))
    .unwrap();
    r
}

fn snapshot(r: &PluginRegistry) -> Vec<PluginDescriptor> {
    r.descriptors().cloned().collect()
}

/// 登録を拒否され、登録簿が変わらず、識別子が予約されないことを確かめる。
fn assert_rejected(d: PluginDescriptor, expected: PluginRegisterError) {
    let id = d.plugin_id().clone();
    let mut r = seeded();
    let before = snapshot(&r);
    assert_eq!(r.register(d), Err(expected));
    assert_eq!(snapshot(&r), before);
    assert!(!r.contains(&id));
}

#[test]
fn plg_11_empty_connection_id_is_rejected() {
    assert!(matches!(ConnectionId::new(""), Err(IdentifierError { .. })));
    assert!(ConnectionId::new("conn-neg-a").is_ok());
}

#[test]
fn plg_11_empty_issuer_is_rejected() {
    assert_eq!(AssertionIssuer::new(""), Err(EmptyValueError));
    assert!(AssertionIssuer::new("iss-neg-a").is_ok());
}

#[test]
fn plg_15_empty_subject_is_rejected() {
    assert_eq!(ExternalSubject::new(""), Err(EmptyValueError));
    assert!(ExternalSubject::new("subj-neg-a").is_ok());
}

#[test]
fn plg_15_oidc_with_oauth_stable_id_is_rejected() {
    assert_rejected(
        desc(
            "neg-a",
            ExternalAuthMethod::Oidc,
            SubjectSource::OauthStableId,
        ),
        PluginRegisterError::SubjectSourceNotAllowed,
    );
    let mut r = seeded();
    assert!(
        r.register(desc(
            "neg-a",
            ExternalAuthMethod::Oidc,
            SubjectSource::OidcSub
        ))
        .is_ok()
    );
}

#[test]
fn plg_15_oauth_with_oidc_sub_is_rejected() {
    assert_rejected(
        desc("neg-b", ExternalAuthMethod::OAuth, SubjectSource::OidcSub),
        PluginRegisterError::SubjectSourceNotAllowed,
    );
    let mut r = seeded();
    assert!(
        r.register(desc(
            "neg-b",
            ExternalAuthMethod::OAuth,
            SubjectSource::OauthStableId
        ))
        .is_ok()
    );
}

#[test]
fn plg_15_saml_is_rejected_for_every_source() {
    for source in [SubjectSource::OidcSub, SubjectSource::OauthStableId] {
        assert_rejected(
            desc("neg-c", ExternalAuthMethod::Saml, source),
            PluginRegisterError::MethodNotRegistrable,
        );
    }
    let mut r = seeded();
    assert!(
        r.register(desc(
            "neg-c",
            ExternalAuthMethod::Oidc,
            SubjectSource::OidcSub
        ))
        .is_ok()
    );
}

#[test]
fn plg_11_negative_cases_cover_at_least_five_rejections() {
    let rejections: Vec<bool> = vec![
        ConnectionId::new("").is_err(),
        AssertionIssuer::new("").is_err(),
        ExternalSubject::new("").is_err(),
        PluginRegistry::new()
            .register(desc(
                "n1",
                ExternalAuthMethod::Oidc,
                SubjectSource::OauthStableId,
            ))
            .is_err(),
        PluginRegistry::new()
            .register(desc(
                "n2",
                ExternalAuthMethod::OAuth,
                SubjectSource::OidcSub,
            ))
            .is_err(),
        PluginRegistry::new()
            .register(desc("n3", ExternalAuthMethod::Saml, SubjectSource::OidcSub))
            .is_err(),
    ];
    assert!(rejections.len() >= 5);
    assert!(rejections.iter().all(|&r| r));
}

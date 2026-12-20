//! TASK-738 1/8（#5422）: Plugin の登録簿の骨組みの試験。根拠は `PLG-23`・`PLG-24`（一部）。
//! 登録順と `Display` の文言は spec に無い提案。

use fandhe_auth_core::external_login::PluginId;
use fandhe_auth_core::plugin_registry::{
    ExternalAuthMethod, PluginContractVersion, PluginDescriptor, PluginRegisterError,
    PluginRegistry,
};
use std::collections::BTreeSet;

fn desc(id: &str) -> PluginDescriptor {
    PluginDescriptor::new_with_subject_source(
        PluginId::new(id).unwrap(),
        ExternalAuthMethod::Oidc,
        PluginContractVersion::CURRENT,
        BTreeSet::new(),
        fandhe_auth_core::plugin_registry::SubjectSource::OidcSub,
    )
}

fn pid(id: &str) -> PluginId {
    PluginId::new(id).unwrap()
}

#[test]
fn plg23_new_registry_is_empty() {
    let r = PluginRegistry::new();
    assert!(r.is_empty());
    assert_eq!(r.len(), 0);
    assert_eq!(r.descriptors().count(), 0);
}

#[test]
fn plg24_registered_descriptor_is_visible() {
    let mut r = PluginRegistry::new();
    r.register(desc("a")).unwrap();
    assert!(r.contains(&pid("a")));
    assert_eq!(r.descriptor(&pid("a")), Some(&desc("a")));
    assert_eq!(r.descriptors().count(), 1);
}

#[test]
fn plg24_duplicate_plugin_id_is_rejected_and_set_unchanged() {
    let mut r = PluginRegistry::new();
    r.register(desc("a")).unwrap();
    r.register(desc("b")).unwrap();
    let before: Vec<_> = r.descriptors().cloned().collect();
    assert_eq!(
        r.register(desc("a")),
        Err(PluginRegisterError::DuplicatePluginId)
    );
    let after: Vec<_> = r.descriptors().cloned().collect();
    assert_eq!(before, after);
    assert_eq!(r.len(), 2);
}

#[test]
fn registration_order_is_kept_proposal_not_in_spec() {
    let mut r = PluginRegistry::new();
    r.register(desc("b")).unwrap();
    r.register(desc("a")).unwrap();
    let ids: Vec<_> = r.descriptors().map(|d| d.plugin_id().as_str()).collect();
    assert_eq!(ids, ["b", "a"]);
}

#[test]
// 登録簿の引き当てだけを確かめる。PLG-23 の「開始が誤りになる」の試験は external_login/plugin_check_tests.rs にある。
fn unregistered_id_is_not_found_in_registry() {
    let mut r = PluginRegistry::new();
    r.register(desc("a")).unwrap();
    assert!(r.descriptor(&pid("x")).is_none());
    assert!(!r.contains(&pid("x")));
}

#[test]
fn error_display_is_fixed_english_proposal_not_in_spec() {
    let msg = PluginRegisterError::DuplicatePluginId.to_string();
    assert_eq!(msg, "plugin id is already registered");
}

fn desc_with(id: &str, m: ExternalAuthMethod, v: PluginContractVersion) -> PluginDescriptor {
    PluginDescriptor::new_with_subject_source(
        pid(id),
        m,
        v,
        BTreeSet::new(),
        match m {
            ExternalAuthMethod::OAuth => {
                fandhe_auth_core::plugin_registry::SubjectSource::OauthStableId
            }
            _ => fandhe_auth_core::plugin_registry::SubjectSource::OidcSub,
        },
    )
}

#[test]
fn plg24_duplicate_id_with_different_method_is_rejected_and_original_kept() {
    let mut r = PluginRegistry::new();
    r.register(desc("a")).unwrap();
    let other = desc_with(
        "a",
        ExternalAuthMethod::OAuth,
        PluginContractVersion::CURRENT,
    );
    assert_eq!(
        r.register(other),
        Err(PluginRegisterError::DuplicatePluginId)
    );
    assert_eq!(
        r.descriptor(&pid("a")).unwrap().method(),
        ExternalAuthMethod::Oidc
    );
    assert_eq!(r.len(), 1);
}

// 100 回は試験の回数で、spec の値ではない。
#[test]
fn plg24_repeated_duplicate_never_changes_set() {
    let mut r = PluginRegistry::new();
    r.register(desc("a")).unwrap();
    let before: Vec<_> = r.descriptors().cloned().collect();
    for _ in 0..100 {
        assert_eq!(
            r.register(desc("a")),
            Err(PluginRegisterError::DuplicatePluginId)
        );
        let after: Vec<_> = r.descriptors().cloned().collect();
        assert_eq!(before, after);
    }
}

#[test]
fn plg24_rejected_version_does_not_reserve_plugin_id() {
    let mut r = PluginRegistry::new();
    let bad = PluginContractVersion::new(PluginContractVersion::CURRENT.major() + 1, 0);
    assert_eq!(
        r.register(desc_with("a", ExternalAuthMethod::Oidc, bad)),
        Err(PluginRegisterError::UnsupportedContractVersion)
    );
    assert!(r.is_empty());
    assert_eq!(r.register(desc("a")), Ok(()));
}

#[test]
fn duplicate_and_unregistrable_method_rejected_without_change() {
    let mut r = PluginRegistry::new();
    r.register(desc("a")).unwrap();
    // 検査の順（どの誤りが先か）は spec に無いので固定しない。
    let saml = desc_with(
        "a",
        ExternalAuthMethod::Saml,
        PluginContractVersion::CURRENT,
    );
    assert!(r.register(saml).is_err());
    assert_eq!(r.len(), 1);
    assert_eq!(r.descriptor(&pid("a")), Some(&desc("a")));
}

#[test]
fn plugin_id_is_not_normalized_proposal_not_in_spec() {
    let mut r = PluginRegistry::new();
    r.register(desc("a")).unwrap();
    assert_eq!(r.register(desc("A")), Ok(()));
    assert_eq!(r.len(), 2);
}

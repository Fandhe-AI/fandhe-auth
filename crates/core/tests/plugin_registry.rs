//! TASK-738 1/8（#5422）: Plugin の登録簿の骨組みの試験。根拠は `PLG-23`・`PLG-24`（一部）。
//! 登録順と `Display` の文言は spec に無い提案。

use fandhe_auth_core::external_login::PluginId;
use fandhe_auth_core::plugin_registry::{
    ExternalAuthMethod, PluginContractVersion, PluginDescriptor, PluginRegisterError,
    PluginRegistry,
};
use std::collections::BTreeSet;

fn desc(id: &str) -> PluginDescriptor {
    PluginDescriptor::new(
        PluginId::new(id).unwrap(),
        ExternalAuthMethod::Oidc,
        PluginContractVersion::CURRENT,
        BTreeSet::new(),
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
// 登録簿の引き当てだけを確かめる。PLG-23 の「開始が誤りになる」の試験は #6273 で書く。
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

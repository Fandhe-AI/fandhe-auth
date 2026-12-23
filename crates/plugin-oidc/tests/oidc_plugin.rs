//! OIDC 共通部品の Plugin の入口が返す記述子の試験（`TASK-739` 1/10。参照: `PLG-15`・`PLG-21`・`PLG-24`・`PLG-25`・`PLG-37`）。
//! 登録の確認は `src/plugin.rs` の doctest に置く。

use fandhe_auth_core::external_login::PluginId;
use fandhe_auth_core::plugin_registry::{
    ExternalAuthMethod, PluginContractVersion, PluginDescriptor, SubjectSource,
};
use fandhe_auth_plugin_oidc::plugin::OidcPlugin;

fn plugin(id: &str) -> OidcPlugin {
    OidcPlugin::new(PluginId::new(id).unwrap())
}

#[test]
fn plg15_plg24_descriptor_is_oidc_sub_without_capabilities() {
    let d: PluginDescriptor = plugin("a").descriptor();
    assert_eq!(d.method(), ExternalAuthMethod::Oidc);
    assert_eq!(d.subject_source(), SubjectSource::OidcSub);
    assert!(d.capabilities().is_empty());
}

#[test]
fn plg25_id_is_the_only_field_that_depends_on_the_caller() {
    let (a, b) = (plugin("a"), plugin("b"));
    let (da, db) = (a.descriptor(), b.descriptor());
    assert_eq!(a.plugin_id().as_str(), "a");
    assert_eq!(da.plugin_id(), a.plugin_id());
    assert_eq!(db.plugin_id(), b.plugin_id());
    assert_eq!(da.method(), db.method());
    assert_eq!(da.contract_version(), db.contract_version());
    assert_eq!(da.capabilities(), db.capabilities());
    assert_eq!(da.subject_source(), db.subject_source());
}

#[test]
fn plg37_contract_version_is_1_0() {
    assert_eq!(
        plugin("a").descriptor().contract_version(),
        PluginContractVersion::new(1, 0)
    );
}

#[test]
fn plg21_descriptor_does_not_change_between_calls() {
    let p = plugin("a");
    assert_eq!(p.descriptor(), p.descriptor());
}

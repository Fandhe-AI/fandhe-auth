//! 3 種類目の模擬 Plugin の最小の試験（`PLG-24`・`PLG-25`）。

mod support;

use fandhe_auth_core::external_login::PluginId;
use fandhe_auth_core::plugin_registry::{ExternalAuthMethod, PluginRegisterError, PluginRegistry};
use support::MockThirdPlugin;

#[test]
fn plg24_third_mock_descriptor_registers_with_registrable_methods() {
    for method in [ExternalAuthMethod::Oidc, ExternalAuthMethod::OAuth] {
        let descriptor = MockThirdPlugin::new(method).descriptor();
        let mut registry = PluginRegistry::new();
        assert_eq!(registry.register(descriptor.clone()), Ok(()));
        let id = PluginId::new(MockThirdPlugin::PLUGIN_ID).unwrap();
        assert_eq!(registry.descriptor(&id), Some(&descriptor));
    }
}

#[test]
fn plg24_third_mock_with_saml_is_still_rejected() {
    let mut registry = PluginRegistry::new();
    let result = registry.register(MockThirdPlugin::new(ExternalAuthMethod::Saml).descriptor());
    assert_eq!(result, Err(PluginRegisterError::MethodNotRegistrable));
    assert!(registry.is_empty());
}

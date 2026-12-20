//! TASK-738 2/8（#5423）: 記述子の検査（方式・契約の版）の試験。根拠は `PLG-23`・`PLG-24`・`PLG-37`。
//! 版の値は `CURRENT` から導く。型名・初期値・SAML の拒否は提案または暫定で、人の確認待ち（ACPT-7）。

use std::collections::BTreeSet;

use fandhe_auth_core::external_login::PluginId;
use fandhe_auth_core::plugin_registry::{
    ExternalAuthMethod, PluginContractVersion, PluginDescriptor, PluginRegisterError,
    PluginRegistry,
};

fn pid(id: &str) -> PluginId {
    PluginId::new(id).unwrap()
}

fn d(id: &str, m: ExternalAuthMethod, v: PluginContractVersion) -> PluginDescriptor {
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

fn ver(major: u16, minor: u16) -> PluginContractVersion {
    PluginContractVersion::new(major, minor)
}

fn assert_rejected(v: PluginContractVersion) {
    let mut r = PluginRegistry::new();
    r.register(d(
        "keep",
        ExternalAuthMethod::Oidc,
        PluginContractVersion::CURRENT,
    ))
    .unwrap();
    assert_eq!(
        r.register(d("x", ExternalAuthMethod::Oidc, v)),
        Err(PluginRegisterError::UnsupportedContractVersion)
    );
    assert_eq!(r.len(), 1);
    assert!(!r.contains(&pid("x")));
}

#[test]
fn plg24_same_major_and_equal_minor_is_accepted() {
    let mut r = PluginRegistry::new();
    let v = PluginContractVersion::CURRENT;
    assert_eq!(r.register(d("a", ExternalAuthMethod::Oidc, v)), Ok(()));
}

#[test]
fn plg24_same_major_and_lower_minor_is_accepted() {
    let c = PluginContractVersion::CURRENT;
    let mut r = PluginRegistry::new();
    assert_eq!(
        r.register(d("a", ExternalAuthMethod::Oidc, ver(c.major(), 0))),
        Ok(())
    );
}

#[test]
fn plg24_higher_minor_is_rejected_and_set_unchanged() {
    let c = PluginContractVersion::CURRENT;
    assert_rejected(ver(c.major(), c.minor() + 1));
}

#[test]
fn plg24_higher_major_is_rejected_and_set_unchanged() {
    let c = PluginContractVersion::CURRENT;
    assert_rejected(ver(c.major() + 1, c.minor()));
}

#[test]
fn plg24_lower_major_is_rejected_and_set_unchanged() {
    let c = PluginContractVersion::CURRENT;
    if let Some(m) = c.major().checked_sub(1) {
        assert_rejected(ver(m, c.minor()));
    }
}

#[test]
fn plg24_extreme_version_is_rejected() {
    assert_rejected(ver(u16::MAX, u16::MAX));
}

#[test]
fn plg24_oidc_and_oauth_are_registrable() {
    let v = PluginContractVersion::CURRENT;
    let mut r = PluginRegistry::new();
    r.register(d("a", ExternalAuthMethod::Oidc, v)).unwrap();
    r.register(d("b", ExternalAuthMethod::OAuth, v)).unwrap();
    assert_eq!(r.len(), 2);
}

#[test]
fn saml_is_not_registrable_until_decided_d_2026_12_02_4() {
    let mut r = PluginRegistry::new();
    assert_eq!(
        r.register(d(
            "s",
            ExternalAuthMethod::Saml,
            PluginContractVersion::CURRENT
        )),
        Err(PluginRegisterError::MethodNotRegistrable)
    );
    assert!(r.is_empty());
}

#[test]
fn plg24_invalid_descriptor_with_duplicate_id_is_rejected_without_change() {
    let c = PluginContractVersion::CURRENT;
    let mut r = PluginRegistry::new();
    let original = d("a", ExternalAuthMethod::Oidc, c);
    r.register(original.clone()).unwrap();
    let bad = d("a", ExternalAuthMethod::Oidc, ver(c.major() + 1, 0));
    assert_eq!(
        r.register(bad),
        Err(PluginRegisterError::UnsupportedContractVersion)
    );
    assert_eq!(r.descriptor(&pid("a")), Some(&original));
    assert_eq!(r.len(), 1);
}

#[test]
fn plg24_registered_descriptor_exposes_method_version_capabilities() {
    let c = PluginContractVersion::CURRENT;
    let mut r = PluginRegistry::new();
    r.register(d("a", ExternalAuthMethod::OAuth, c)).unwrap();
    let got = r.descriptor(&pid("a")).unwrap();
    assert_eq!(got.method(), ExternalAuthMethod::OAuth);
    assert_eq!(got.contract_version(), c);
    assert!(got.capabilities().is_empty());
}

#[test]
fn error_display_is_fixed_english_without_values_proposal_not_in_spec() {
    assert_eq!(
        PluginRegisterError::UnsupportedContractVersion.to_string(),
        "plugin contract version is not supported"
    );
    assert_eq!(
        PluginRegisterError::MethodNotRegistrable.to_string(),
        "plugin method is not registrable"
    );
}

#[test]
fn initial_contract_version_is_one_zero_proposal_not_in_spec() {
    assert_eq!(PluginContractVersion::CURRENT, ver(1, 0));
}

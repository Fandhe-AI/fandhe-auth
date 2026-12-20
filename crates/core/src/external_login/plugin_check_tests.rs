//! 未登録の Plugin の接続での開始の拒否の試験（`PLG-23`。#6273・`TASK-738`）。
//! 代替の登録簿・`Rng` は試験ファイルの中だけに置く（DPOL-28〜32）。
//! 有効化の側の拒否は `TASK-743` で、ここでは確かめない。

use super::{
    BeginError, BeginOutcome, BeginPorts, BeginRejectReason, BeginRequest, BrowserBinding,
    ConnectionId, ConnectionLookup, FlowId, FlowPurpose, PluginId, RegisteredConnection,
    begin_external_login,
};
use crate::plugin_registry::{
    ExternalAuthMethod, PluginContractVersion, PluginDescriptor, PluginRegistry,
};
use crate::ports::{Rng, RngError};
use fandhe_auth_secret::SecretString;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};

/// OIDC・現行の契約の版・空の能力で、識別子ごとに登録した登録簿。
pub(super) fn registry_of(ids: &[&str]) -> PluginRegistry {
    let mut r = PluginRegistry::new();
    for id in ids {
        r.register(PluginDescriptor::new_with_subject_source(
            PluginId::new(*id).unwrap(),
            ExternalAuthMethod::Oidc,
            PluginContractVersion::CURRENT,
            BTreeSet::new(),
            crate::plugin_registry::SubjectSource::OidcSub,
        ))
        .unwrap();
    }
    r
}

/// 完全一致で 1 件だけ返す接続の登録簿。
struct One(RegisteredConnection);

impl ConnectionLookup for One {
    fn lookup(&self, id: &ConnectionId) -> Option<RegisteredConnection> {
        (self.0.connection_id.as_str() == id.as_str()).then(|| self.0.clone())
    }
}

/// 何も登録していない接続の登録簿。
struct NoConnections;

impl ConnectionLookup for NoConnections {
    fn lookup(&self, _: &ConnectionId) -> Option<RegisteredConnection> {
        None
    }
}

/// 何を聞かれても同じ接続を返す緩い代替。
struct Loose(RegisteredConnection);

impl ConnectionLookup for Loose {
    fn lookup(&self, _: &ConnectionId) -> Option<RegisteredConnection> {
        Some(self.0.clone())
    }
}

/// 呼び出し回数を数える代替。
struct Counting(AtomicUsize);

impl Rng for Counting {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        self.0.fetch_add(1, Ordering::Relaxed);
        buf.fill(7);
        Ok(())
    }
}

// SECR-23: 結び付けの値は実行時に組み立てる。
fn request(id: &str) -> BeginRequest {
    let value: String = ["binding", "for", "plg23", "test"].join("-");
    BeginRequest::new(
        ConnectionId::new(id).unwrap(),
        FlowPurpose::Login,
        BrowserBinding::new(SecretString::new(value)),
    )
}

fn conn(plugin: &str) -> RegisteredConnection {
    RegisteredConnection::new(
        ConnectionId::new("corp-idp").unwrap(),
        PluginId::new(plugin).unwrap(),
    )
}

fn begin(
    lookup: &impl ConnectionLookup,
    plugins: &PluginRegistry,
    rng: &dyn Rng,
) -> Result<BeginOutcome, BeginError> {
    begin_external_login(
        &request("corp-idp"),
        lookup,
        plugins,
        FlowId::new("flow-1").unwrap(),
        super::flow_ttl_tests::expiry_at(1_000),
        BeginPorts {
            rng,

            binding: &super::binding_tests::MapPort::new(),

            digest: &super::pkce_tests::NullDigest,
            verifier_cipher: &super::pkce_tests::MapCipher::new(),
            nonce: &super::nonce_tests::MapNoncePort::new(),
        },
    )
}

fn begin_plugin(plugin: &str, plugins: &PluginRegistry) -> Result<BeginOutcome, BeginError> {
    begin(&One(conn(plugin)), plugins, &Counting(AtomicUsize::new(0)))
}

#[test]
fn plg_23_registered_plugin_connection_can_begin() {
    let out = begin_plugin("plugin-a", &registry_of(&["plugin-a"])).unwrap();
    assert_eq!(out.flow_state().plugin_id().as_str(), "plugin-a");
}

#[test]
fn plg_23_unregistered_plugin_connection_cannot_begin() {
    for plugins in [registry_of(&[]), registry_of(&["plugin-b"])] {
        let err = begin_plugin("plugin-a", &plugins).unwrap_err();
        assert_eq!(err.reason(), BeginRejectReason::PluginNotRegistered);
    }
}

#[test]
fn plg_23_lookalike_plugin_ids_are_not_treated_as_registered() {
    let plugins = registry_of(&["plugin-a"]);
    for id in [
        "Plugin-A",
        " plugin-a",
        "plugin-a ",
        "plugin-a-2",
        "plugin-ａ",
    ] {
        // 識別子の検査で作れない形は、そもそも接続に載らない。作れるものだけ確かめる。
        if PluginId::new(id).is_ok() {
            let err = begin_plugin(id, &plugins).unwrap_err();
            assert_eq!(err.reason(), BeginRejectReason::PluginNotRegistered, "{id}");
        }
    }
    assert!(begin_plugin("plugin-a-2", &plugins).is_err());
    assert!(begin_plugin("Plugin-A", &plugins).is_err());
}

#[test]
fn plg_23_plugin_whose_registration_was_rejected_cannot_begin() {
    let mut plugins = PluginRegistry::new();
    let saml = PluginDescriptor::new_with_subject_source(
        PluginId::new("saml-plugin").unwrap(),
        ExternalAuthMethod::Saml,
        PluginContractVersion::CURRENT,
        BTreeSet::new(),
        crate::plugin_registry::SubjectSource::OidcSub,
    );
    assert!(plugins.register(saml).is_err());
    let err = begin_plugin("saml-plugin", &plugins).unwrap_err();
    assert_eq!(err.reason(), BeginRejectReason::PluginNotRegistered);
}

#[test]
fn plg_23_many_unregistered_plugins_are_never_accepted() {
    // 100 は PoC のパラメータで、要件の値ではない。
    let plugins = registry_of(&["plugin-a"]);
    let accepted = (0..100)
        .filter(|i| begin_plugin(&format!("unregistered-{i}"), &plugins).is_ok())
        .count();
    assert_eq!(accepted, 0);
}

#[test]
fn plg_23_reason_is_internal_and_outward_shape_is_the_same() {
    let plugins = registry_of(&["plugin-a"]);
    let rng = Counting(AtomicUsize::new(0));
    let unplugged = begin(&One(conn("secret-plugin-probe")), &plugins, &rng).unwrap_err();
    let unknown = begin(&NoConnections, &plugins, &rng).unwrap_err();
    assert_eq!(unplugged.reason(), BeginRejectReason::PluginNotRegistered);
    assert_eq!(unknown.reason(), BeginRejectReason::ConnectionUnknown);
    assert_eq!(unplugged.to_string(), unknown.to_string());
    assert_eq!(format!("{unplugged:?}"), format!("{unknown:?}"));
    let shown = format!("{unplugged} {unplugged:?}");
    assert!(!shown.contains("secret-plugin-probe") && !shown.contains("corp-idp"));
}

#[test]
fn plg_23_rejection_does_not_consume_rng() {
    let rng = Counting(AtomicUsize::new(0));
    assert!(begin(&One(conn("plugin-a")), &registry_of(&[]), &rng).is_err());
    assert_eq!(rng.0.load(Ordering::Relaxed), 0);
}

#[test]
fn plg_23_existing_classifications_come_first() {
    let plugins = registry_of(&[]);
    let rng = Counting(AtomicUsize::new(0));
    let unknown = begin(&NoConnections, &plugins, &rng).unwrap_err();
    assert_eq!(unknown.reason(), BeginRejectReason::ConnectionUnknown);
    let req = request("OTHER");
    let mismatch = begin_external_login(
        &req,
        &Loose(conn("plugin-a")),
        &plugins,
        FlowId::new("f").unwrap(),
        super::flow_ttl_tests::expiry_at(1),
        BeginPorts {
            rng: &rng,

            binding: &super::binding_tests::MapPort::new(),

            digest: &super::pkce_tests::NullDigest,
            verifier_cipher: &super::pkce_tests::MapCipher::new(),
            nonce: &super::nonce_tests::MapNoncePort::new(),
        },
    )
    .unwrap_err();
    assert_eq!(mismatch.reason(), BeginRejectReason::LookupMismatch);
}

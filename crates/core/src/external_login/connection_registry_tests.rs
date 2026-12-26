//! 検査済みの接続の登録の口の試験（`PLG-42`）。値は試験専用の合成で、要件の値ではない。

use super::connection_check::{ConnectionConfigError, ConnectionConfigErrorKind};
use super::connection_registry::{ConnectionRegisterError, ConnectionRegistry};
use super::connection_validate::validate_connection;
use super::connection_validate_tests::{oidc, plugins};
use super::method_check::CheckId;
use super::{
    BeginError, BeginOutcome, BeginPorts, BeginRejectReason, BeginRequest, BrowserBinding,
    ConnectionId, ConnectionLookup, FlowId, FlowPurpose, begin_external_login,
};
use fandhe_auth_secret::SecretString;

const OWN: &[&str] = &["https://auth.example"];

fn cid(value: &str) -> ConnectionId {
    ConnectionId::new(value).unwrap()
}

fn register(registry: &mut ConnectionRegistry, conn: &str) -> Result<(), ConnectionRegisterError> {
    registry.register(validate_connection(oidc(conn), &plugins(), OWN).unwrap())
}

fn begin(registry: &ConnectionRegistry, conn: &str) -> Result<BeginOutcome, BeginError> {
    // SECR-23: 結び付けの値は実行時に組み立てる。
    let value: String = ["binding", "for", "registry", "test"].join("-");
    let request = BeginRequest::new(
        cid(conn),
        FlowPurpose::Login,
        BrowserBinding::new(SecretString::new(value)),
    );
    begin_external_login(
        &request,
        registry,
        &plugins(),
        FlowId::new("flow-1").unwrap(),
        super::flow_ttl_tests::expiry_at(1_000),
        BeginPorts {
            rng: &super::state_tests::Seq::new(),
            binding: &super::binding_tests::MapPort::new(),
            digest: &super::pkce_tests::NullDigest,
            verifier_cipher: &super::pkce_tests::MapCipher::new(),
            nonce: &super::nonce_tests::MapNoncePort::new(),
        },
    )
}

#[test]
fn plg42_valid_connection_is_registered_and_looked_up_exactly() {
    let mut registry = ConnectionRegistry::new();
    register(&mut registry, "corp-idp").unwrap();
    let found = registry.lookup(&cid("corp-idp")).unwrap();
    assert_eq!(found.plugin_id().as_str(), "p-oidc");
    assert!(registry.lookup(&cid("CORP-IDP")).is_none());
}

#[test]
fn plg42_duplicate_connection_id_changes_nothing() {
    let mut registry = ConnectionRegistry::new();
    register(&mut registry, "corp-idp").unwrap();
    assert_eq!(
        register(&mut registry, "corp-idp"),
        Err(ConnectionRegisterError::DuplicateConnectionId)
    );
    assert_eq!(registry.len(), 1);
    let found = registry.lookup(&cid("corp-idp")).unwrap();
    assert_eq!(found.plugin_id().as_str(), "p-oidc");
}

#[test]
fn plg42_rejected_connection_does_not_change_the_registered_set() {
    let mut registry = ConnectionRegistry::new();
    register(&mut registry, "corp-idp").unwrap();
    // 検査を通らない接続は `ValidConnection` にならず、登録の口へ渡せない。
    let error = validate_connection(oidc("other"), &plugins(), &[]).unwrap_err();
    assert_eq!(
        error,
        ConnectionConfigError {
            item: CheckId::SelfIssuerCollision,
            kind: ConnectionConfigErrorKind::Unset,
        }
    );
    assert_eq!(registry.len(), 1);
    assert!(registry.lookup(&cid("other")).is_none());
}

#[test]
fn plg42_only_registered_connections_can_begin() {
    let mut registry = ConnectionRegistry::new();
    register(&mut registry, "corp-idp").unwrap();
    let outcome = begin(&registry, "corp-idp").unwrap();
    assert_eq!(outcome.pinned().plugin_id().as_str(), "p-oidc");
    let error = begin(&registry, "other").unwrap_err();
    assert_eq!(error.reason(), BeginRejectReason::ConnectionUnknown);
}

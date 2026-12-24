//! メモリ実装の型・外部接続の登録・未実装の操作の試験（`LIB-6`・`AUDB-1`。〔仮想〕で、確定に数えない）。契約テストは `src/memory_store` の下の試験が流す。

mod common;

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::db_contract::*;
use fandhe_auth_core::external_login::{ConnectionId, PluginId};
use fandhe_auth_core::host_authorizer::Decision;
use fandhe_auth_core::plugin_registry::ExternalAuthMethod;
use fandhe_auth_minimal_host::{MemoryStore, MinimalHost};
use fandhe_auth_secret::SecretString;

fn run<T>(f: impl Future<Output = T>) -> T {
    let mut f = pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("not ready"),
    }
}

fn registration(id: &str, plugin: &str) -> ExternalRegistration {
    ExternalRegistration::new(
        ConnectionId::new(id).unwrap(),
        PluginId::new(plugin).unwrap(),
        ExternalAuthMethod::Oidc,
        BTreeMap::new(),
    )
}

fn listed(store: &MemoryStore) -> Vec<ExternalRegistration> {
    run(store.list_connection_registrations()).expect("list")
}

fn assert_all<
    T: PrincipalStore
        + CredentialStore
        + WebauthnStateStore
        + AuthCodeStore
        + TokenStore
        + SessionStore
        + DeviceRequestStore
        + InvitationStore
        + RecoveryCodeStore
        + SigningKeyStore
        + AuditStore
        + RevocationStore
        + RateLimitStore
        + IssuanceStore
        + ExternalStore
        + PendingAuthzStore
        + IdentityLinkStore
        + EnrollmentStore
        + PairwiseIdStore
        + RecoveryFlowStore,
>() {
}

#[test]
fn audb_1_one_type_implements_all_domain_traits() {
    assert_all::<MemoryStore>();
}

#[test]
fn host_store_saves_and_lists_a_registration() {
    let host = MinimalHost::new(common::ports(0, 1, Ok(Decision::Deny)));
    assert!(listed(host.store()).is_empty());
    let reg = registration("conn-marker", "plugin-a");
    run(host.store().put_connection_registration(&reg)).expect("put");
    assert!(listed(host.store()) == vec![reg]);
}

// AUDB-83: 同じ内容の再保存は状態を変えない。
#[test]
fn reput_of_same_content_keeps_one_entry() {
    let store = MemoryStore::new();
    let reg = registration("conn-marker", "plugin-a");
    run(store.put_connection_registration(&reg)).expect("first put");
    run(store.put_connection_registration(&reg)).expect("second put");
    assert!(listed(&store) == vec![reg]);
}

// Q-2026-11-02-13（未決）の仮の扱い: 上書きしない。
#[test]
fn put_of_different_content_is_rejected_and_keeps_the_original() {
    let store = MemoryStore::new();
    let original = registration("conn-marker", "plugin-a");
    run(store.put_connection_registration(&original)).expect("put");
    let changed = registration("conn-marker", "plugin-b");
    assert_eq!(
        run(store.put_connection_registration(&changed)),
        Err(StoreError::Rejected(Rejection::AlreadyRegistered))
    );
    assert!(listed(&store) == vec![original]);
}

#[test]
fn state_is_not_shared_between_instances() {
    let first = MemoryStore::new();
    run(first.put_connection_registration(&registration("conn-marker", "plugin-a"))).expect("put");
    assert!(listed(&MemoryStore::new()).is_empty());
}

// AUDB-5: 未実装の操作は成功にも「該当なし」にも見せない。
#[test]
fn unimplemented_operations_are_unknown() {
    let store = MemoryStore::new();
    let principal = PrincipalId::new(b"principal-marker".to_vec()).expect("principal");
    let credential = NewCredential::new(
        principal.clone(),
        CredentialId::new(vec![1]).expect("credential"),
    );
    assert_eq!(
        run(store.register_credential(&credential)),
        Err(StoreError::Unknown)
    );
    let reauthentication =
        SessionReauthentication::new(SessionId::new("marker").expect("session"), 0);
    assert_eq!(
        run(store.record_session_reauthentication(Recorded::new(
            reauthentication,
            ChangeKind::Issuance
        ))),
        Err(StoreError::Unknown)
    );
    // 未知の提示値は、誤りではなく「該当なし」。
    let presented = PresentedSession::new(SecretString::new("marker")).expect("session");
    assert_eq!(
        run(store.authenticate_session(&presented, 0)).map(|v| v.is_some()),
        Ok(false)
    );
    assert_eq!(
        run(store.list_credentials(&principal)).map(|v| v.len()),
        Err(StoreError::Unknown)
    );
    // 既定の実装（一覧の要約）も成功の空一覧にならない。
    assert_eq!(
        run(store.list_linked_identity_summaries(&principal)).map(|v| v.len()),
        Err(StoreError::Unknown)
    );
}

#[test]
fn debug_does_not_show_contents() {
    let store = MemoryStore::new();
    run(store.put_connection_registration(&registration("conn-marker", "plugin-a"))).expect("put");
    // 中の型の `Debug` に頼らず、出力全体を固定する（derive に変えると失敗する）。
    assert_eq!(format!("{store:?}"), "MemoryStore { .. }");
    // 秘密値を入れた後も同じ。
    let code = NewRecoveryCode::new(
        RecoveryCodeId::new(vec![1]).expect("id"),
        SecretString::new("marker"),
    )
    .expect("code");
    let owner = PrincipalId::new(vec![1]).expect("owner");
    let reissue = RecoveryCodeReissue::new(owner, vec![code], 0).expect("reissue");
    let reissue = Recorded::new(reissue, ChangeKind::Revocation).with_kind(ChangeKind::Issuance);
    run(store.reissue_recovery_codes(reissue)).expect("reissue");
    assert_eq!(format!("{store:?}"), "MemoryStore { .. }");
}

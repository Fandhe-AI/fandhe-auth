//! API Key の認証結果の型の試験（`AMTH-23` の型の分離。〔モック〕で、`AMTH-23` を確定にしない）。

use core::borrow::Borrow;
use core::fmt;

use super::audit::verify_api_key_recorded;
use super::memory_store::MemoryApiKeyStore;
use super::principal::ApiKeyPrincipal;
use super::store::{ApiKeyId, ApiKeyRecord, ApiKeyRevocation, ApiKeyStore};
use super::store_contract_tests::run;
use super::verify_tests::{EXP, Failing, mint, plain, prefix, put};
use crate::auth_event_sink::fake::{FakeAuthEventSink, Injected};
use crate::db_contract::{AuthenticatedSession, PrincipalId, SessionId};
use crate::host_authorizer::ActorId;

// 人向けの操作が受けるのは &PrincipalId・&AuthenticatedSession・&SessionId。
// ApiKeyPrincipal からそこへ移る道（変換・deref・借用）が 0 件であること。
assert_not_impl!(ApiKeyPrincipal: Into<AuthenticatedSession>);
assert_not_impl!(ApiKeyPrincipal: Into<PrincipalId>);
assert_not_impl!(ApiKeyPrincipal: Into<SessionId>);
assert_not_impl!(ApiKeyPrincipal: Into<ActorId>);
assert_not_impl!(ApiKeyPrincipal: AsRef<PrincipalId>);
assert_not_impl!(ApiKeyPrincipal: Borrow<PrincipalId>);
assert_not_impl!(ApiKeyPrincipal: Borrow<AuthenticatedSession>);
assert_not_impl!(ApiKeyPrincipal: core::ops::Deref);
// 逆向き。照合を経ずに作れないこと。
assert_not_impl!(AuthenticatedSession: Into<ApiKeyPrincipal>);
assert_not_impl!(PrincipalId: Into<ApiKeyPrincipal>);
assert_not_impl!(ApiKeyRecord: Into<ApiKeyPrincipal>);
// 性質。
assert_not_impl!(ApiKeyPrincipal: Clone);
assert_not_impl!(ApiKeyPrincipal: Default);
assert_not_impl!(ApiKeyPrincipal: PartialEq);
assert_not_impl!(ApiKeyPrincipal: fmt::Display);

fn verify(
    store: &impl super::store::ApiKeyStore,
    raw: &str,
    now: i64,
) -> Result<ApiKeyPrincipal, super::reject::ApiKeyRejected> {
    let sink = FakeAuthEventSink::always(Injected::Accept);
    let sha = super::format_tests::Recording::new();
    run(verify_api_key_recorded(
        store,
        &sink,
        raw,
        &prefix(),
        &sha,
        now,
    ))
    .0
}

#[test]
fn amth23_accepted_result_is_api_key_principal_not_human() {
    let store = MemoryApiKeyStore::new();
    let mut k = mint(1);
    put(&store, &k, 7);
    let raw = plain(&mut k);
    let p = verify(&store, &raw, 5).unwrap();
    assert!(p.is_owned_by(&PrincipalId::new(vec![1]).unwrap()));
    assert!(!p.is_owned_by(&PrincipalId::new(vec![2]).unwrap()));
    assert_eq!(p.key_id().as_bytes(), &[7; 16]);
    assert!(p.scope().items().contains("read"));
    assert_eq!(p.scope().items().len(), 1);
}

#[test]
fn amth23_rejections_never_build_a_principal() {
    let store = MemoryApiKeyStore::new();
    let mut k = mint(2);
    put(&store, &k, 8);
    let raw = plain(&mut k);
    let mut unknown = mint(3);
    let unknown = plain(&mut unknown);
    assert!(verify(&store, "not-a-key", 5).is_err());
    assert!(verify(&store, &unknown, 5).is_err());
    assert!(verify(&store, &raw, EXP).is_err());
    assert!(verify(&Failing, &raw, 5).is_err());
    // 失効済みのキーからも作れない。
    let mut r = mint(5);
    put(&store, &r, 10);
    let revoked = plain(&mut r);
    assert!(verify(&store, &revoked, 5).is_ok());
    let owner = PrincipalId::new(vec![1]).unwrap();
    let rev = ApiKeyRevocation::new(owner, ApiKeyId::from_bytes([10; 16]), 6).into_recorded();
    run(store.revoke_api_key(rev)).unwrap();
    assert!(verify(&store, &revoked, 7).is_err());
}

#[test]
fn amth23_debug_is_fixed_and_hides_values() {
    let store = MemoryApiKeyStore::new();
    let mut k = mint(4);
    put(&store, &k, 9);
    let raw = plain(&mut k);
    let p = verify(&store, &raw, 5).unwrap();
    let s = format!("{p:?}");
    assert_eq!(s, "ApiKeyPrincipal(..)");
    assert!(!s.contains("read"));
}

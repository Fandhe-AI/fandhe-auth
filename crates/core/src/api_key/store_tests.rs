//! 保存の契約の型の性質の試験（`AUDB-77`）。振る舞いの契約テストは 6/10。

use super::expiry::{ApiKeyLifetimePolicy, RequestedExpiry};
use super::expiry_tests::expiry;
use super::format_tests::{FailingRng, Recording};
use super::store::*;
use super::*;
use crate::db_contract::{ChangeKind, PrincipalId, Recorded, StoreError};
use crate::ports::RngError;
use crate::ports::fixed::FixedRng;

assert_not_impl!(NewApiKey<'static>: Clone);
assert_not_impl!(ApiKeyRecord: Clone);
assert_not_impl!(ApiKeySummary: Clone);
assert_not_impl!(NewApiKey<'static>: From<fandhe_auth_secret::SecretString>);
assert_not_impl!(NewApiKey<'static>: From<&'static str>);
assert_not_impl!(ApiKeyId: fmt::Display);
assert_not_impl!(ApiKeyId: Default);
assert_not_impl!(StoredApiKeyHash: Clone);
assert_not_impl!(StoredApiKeyHash: PartialEq);
assert_not_impl!(StoredApiKeyHash: fmt::Display);

fn issued() -> IssuedApiKey {
    let sha = Recording::new();
    issue(
        &ApiKeyPrefix::new("tstkey").unwrap(),
        &FixedRng::new(1),
        &sha,
    )
    .unwrap()
}

fn owner() -> PrincipalId {
    PrincipalId::new(vec![1, 2, 3]).unwrap()
}

fn scope() -> ApiKeyScope {
    ApiKeyScope::new(["read".to_owned()]).unwrap()
}

fn new_key(k: &IssuedApiKey, issued_at: i64, exp: i64) -> NewApiKey<'_> {
    let id = ApiKeyId::generate(&FixedRng::new(9)).unwrap();
    NewApiKey::new(
        k,
        id,
        owner(),
        ApiKeyName::new("ci").unwrap(),
        scope(),
        expiry(issued_at, exp),
    )
}

#[test]
fn audb77_id_generation_fails_closed() {
    let e = ApiKeyId::generate(&FailingRng(RngError::Unavailable));
    assert!(e.is_err());
}

#[test]
fn audb77_ids_differ_across_rng_outputs() {
    let r = FixedRng::new(1);
    let a = ApiKeyId::generate(&r).unwrap();
    let b = ApiKeyId::generate(&r).unwrap();
    assert_ne!(a.as_bytes(), b.as_bytes());
    assert_eq!(ApiKeyId::from_bytes(*a.as_bytes()).as_bytes(), a.as_bytes());
}

#[test]
fn audb77_empty_values_are_rejected() {
    assert!(ApiKeyName::new("").is_none());
    assert!(ApiKeyScope::new(Vec::<String>::new()).is_none());
    assert!(ApiKeyScope::new([String::new()]).is_none());
}

#[test]
fn audb77_expiry_must_be_after_issue() {
    let at = |exp| ApiKeyLifetimePolicy::default().resolve(100, RequestedExpiry::AtMs(exp));
    assert!(at(100).is_err());
    assert!(at(99).is_err());
    assert!(at(101).is_ok());
}

#[test]
fn audb77_new_key_carries_hash_even_after_plaintext_taken() {
    let mut k = issued();
    let _ = k.take_plaintext();
    let n = new_key(&k, 1, 2);
    assert_eq!(n.hash().as_bytes(), k.hash().as_bytes());
}

#[test]
fn audb77_recorded_kinds_are_fixed() {
    let k = issued();
    let (_, recs) = new_key(&k, 1, 2).into_recorded().into_parts();
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].kind(), ChangeKind::Issuance);
    let rev = ApiKeyRevocation::new(owner(), ApiKeyId::from_bytes([7; 16]), 5);
    let (_, recs) = rev.into_recorded().into_parts();
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].kind(), ChangeKind::Revocation);
}

#[test]
fn audb77_debug_is_fixed() {
    let k = issued();
    let n = new_key(&k, 1, 2);
    let id = ApiKeyId::from_bytes([0xAB; 16]);
    let name = ApiKeyName::new("secret-name-xyz").unwrap();
    let sc = ApiKeyScope::new(["scope-xyz".to_owned()]).unwrap();
    let rec = ApiKeyRecord::new(
        ApiKeyId::from_bytes([0xCD; 16]),
        owner(),
        scope(),
        9,
        false,
        [0xAB; 32],
    );
    let sum = ApiKeySummary::new(
        ApiKeyId::from_bytes([0xEF; 16]),
        ApiKeyName::new("n2").unwrap(),
        scope(),
        9,
        Some(3),
    );
    let rv = ApiKeyRevocation::new(owner(), ApiKeyId::from_bytes([0x11; 16]), 5);
    let out = format!("{id:?}{name:?}{sc:?}{n:?}{rec:?}{sum:?}{rv:?}");
    for leak in ["secret-name-xyz", "scope-xyz", "171", "205", "239", "ci"] {
        assert!(!out.contains(leak), "leaked {leak}");
    }
    assert!(out.contains("ApiKeyId(..)"));
}

#[test]
fn audb77_store_is_implementable() {
    struct Unit;
    impl ApiKeyStore for Unit {
        fn issue_api_key(
            &self,
            _: Recorded<NewApiKey<'_>>,
        ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
            std::future::ready(Err(StoreError::Unknown))
        }
        fn lookup_api_key(
            &self,
            _: &ApiKeyHash,
            _: i64,
        ) -> impl std::future::Future<Output = Result<Option<ApiKeyRecord>, StoreError>> + Send
        {
            std::future::ready(Err(StoreError::Unknown))
        }
        fn revoke_api_key(
            &self,
            _: Recorded<ApiKeyRevocation>,
        ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
            std::future::ready(Err(StoreError::Unknown))
        }
        fn list_api_keys(
            &self,
            _: &PrincipalId,
        ) -> impl std::future::Future<Output = Result<Vec<ApiKeySummary>, StoreError>> + Send
        {
            std::future::ready(Err(StoreError::Unknown))
        }
        fn record_api_key_use(
            &self,
            _: &ApiKeyId,
            _: i64,
        ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
            std::future::ready(Err(StoreError::Unknown))
        }
    }
    fn assert_store<T: ApiKeyStore>(_: &T) {}
    assert_store(&Unit);
}

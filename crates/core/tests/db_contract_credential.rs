//! TASK-587 1/4: credential の登録の操作が crate の外から実装・呼び出せる（AUDB-8）。
//!
//! 〔モック〕。契約の形が使えることの確認だけで、AUDB-8 の充足の根拠にならない。並列は db-tests の credential_concurrent.rs、変異 M1-1 は tests/mutation/credential_m1_1.rs。

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::future::Future;
use std::pin::pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::db_contract::{
    ActingSessionCondition, AuthenticatedSession, CredentialAddition, CredentialId,
    CredentialStore, NewCredential, PrincipalId, Rejection, SessionId, StoreError,
};

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    match f.as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("future must complete immediately"),
    }
}

#[derive(Default)]
struct Mem(Mutex<HashMap<Vec<u8>, Vec<u8>>>);

impl CredentialStore for Mem {
    fn list_credentials(
        &self,
        _principal: &fandhe_auth_core::db_contract::PrincipalId,
    ) -> impl std::future::Future<
        Output = Result<
            Vec<fandhe_auth_core::db_contract::StoredCredential>,
            fandhe_auth_core::db_contract::StoreError,
        >,
    > + Send {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn update_sign_count(
        &self,
        _principal: &fandhe_auth_core::db_contract::PrincipalId,
        _credential_id: &fandhe_auth_core::db_contract::CredentialId,
        _sign_count: u32,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn find_principal_by_handle(
        &self,
        _handle: &fandhe_auth_core::db_contract::PrincipalHandle,
    ) -> impl std::future::Future<
        Output = Result<
            Option<fandhe_auth_core::db_contract::PrincipalId>,
            fandhe_auth_core::db_contract::StoreError,
        >,
    > + Send {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn rename_credential(
        &self,
        _principal: &fandhe_auth_core::db_contract::PrincipalId,
        _credential_id: &fandhe_auth_core::db_contract::CredentialId,
        _name: &fandhe_auth_core::db_contract::CredentialName,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    async fn register_additional_credential(
        &self,
        _: &fandhe_auth_core::db_contract::CredentialAddition,
    ) -> Result<(), fandhe_auth_core::db_contract::StoreError> {
        Err(fandhe_auth_core::db_contract::StoreError::Unknown)
    }

    fn register_credential(
        &self,
        c: &NewCredential,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut m = self.0.lock().unwrap();
        let key = c.credential_id().as_bytes().to_vec();
        let r = match m.entry(key) {
            Entry::Occupied(_) => Err(StoreError::Rejected(Rejection::AlreadyRegistered)),
            Entry::Vacant(e) => {
                e.insert(c.principal().as_bytes().to_vec());
                Ok(())
            }
        };
        std::future::ready(r)
    }
}

fn pid(b: &[u8]) -> PrincipalId {
    PrincipalId::new(b.to_vec()).unwrap()
}
fn cred(p: &[u8], c: &[u8]) -> NewCredential {
    NewCredential::new(pid(p), CredentialId::new(c.to_vec()).unwrap())
}

#[test]
fn ids_reject_empty_and_keep_bytes() {
    assert!(CredentialId::new(vec![]).is_none());
    assert!(PrincipalId::new(vec![]).is_none());
    assert_eq!(CredentialId::new(vec![1, 2]).unwrap().as_bytes(), &[1, 2]);
    assert_eq!(pid(&[9]).as_bytes(), &[9]);
}

#[test]
fn debug_does_not_print_values() {
    let c = cred(&[171, 205], &[222, 173]);
    let s = format!("{c:?} {:?}", pid(&[171]));
    for bad in ["171", "205", "222", "173", "0xab", "0xde", "["] {
        assert!(!s.contains(bad), "{s}");
    }
}

// SESS-38・SECR-23: 本人は条件からだけ取り、`Debug` は値を出さない。
#[test]
fn an_addition_takes_the_principal_from_the_condition() {
    // 固定の文字列を置かず、実行ごとの値にする（SECR-26）。
    let value = {
        use std::collections::hash_map::RandomState;
        use std::hash::{BuildHasher, Hasher};
        format!("{:016x}", RandomState::new().build_hasher().finish())
    };
    let session = SessionId::new(value.clone()).expect("session id");
    let current = AuthenticatedSession::new(session, pid(b"p"));
    let id = CredentialId::new(vec![9; 4]).expect("credential id");
    let addition = CredentialAddition::new(ActingSessionCondition::new(current, 42), id.clone());
    assert!(addition.principal() == &pid(b"p"));
    assert!(addition.credential_id() == &id);
    assert!(addition.acting().session().expose() == value.as_str());
    assert!(addition.acting().at_ms() == 42);
    assert_eq!(format!("{addition:?}"), "CredentialAddition(..)");
    assert_eq!(format!("{addition:#?}"), "CredentialAddition(..)");
}

#[test]
fn second_registration_is_rejected_and_owner_unchanged() {
    let s = Mem::default();
    assert_eq!(block_on(s.register_credential(&cred(b"p1", b"c1"))), Ok(()));
    assert_eq!(
        block_on(s.register_credential(&cred(b"p1", b"c1"))),
        Err(StoreError::Rejected(Rejection::AlreadyRegistered))
    );
    assert_eq!(
        block_on(s.register_credential(&cred(b"p2", b"c1"))),
        Err(StoreError::Rejected(Rejection::AlreadyRegistered))
    );
    assert_eq!(s.0.lock().unwrap().get(b"c1".as_slice()).unwrap(), b"p1");
}

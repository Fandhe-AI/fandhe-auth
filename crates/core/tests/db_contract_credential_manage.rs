//! TASK-606 1/6: passkey 管理の追加操作の形が使える（AUDB-45）。
//!
//! 〔モック〕。メモリの模擬は実装側の義務の見本で、AUDB-45 の充足の根拠にならない。

use std::collections::HashMap;
use std::future::Future;
use std::pin::pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::db_contract::{
    CredentialId, CredentialName, CredentialStore, NewCredential, PrincipalHandle, PrincipalId,
    Rejection, StoreError, StoredCredential,
};

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    match f.as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("future must complete immediately"),
    }
}

struct Row {
    owner: Vec<u8>,
    name: Option<CredentialName>,
    count: u32,
}

#[derive(Default)]
struct Mem {
    rows: Mutex<HashMap<Vec<u8>, Row>>,
    handles: Mutex<HashMap<String, Vec<u8>>>,
}

impl CredentialStore for Mem {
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
        let mut rows = self.rows.lock().unwrap();
        let key = c.credential_id().as_bytes().to_vec();
        // AUDB-8: 既にある ID は上書きせず拒否する。
        if rows.contains_key(&key) {
            return std::future::ready(Err(StoreError::Rejected(Rejection::AlreadyRegistered)));
        }
        rows.insert(
            key,
            Row {
                owner: c.principal().as_bytes().to_vec(),
                name: None,
                count: 0,
            },
        );
        std::future::ready(Ok(()))
    }

    fn list_credentials(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<Vec<StoredCredential>, StoreError>> + Send {
        let rows = self.rows.lock().unwrap();
        let v = rows
            .iter()
            .filter(|(_, r)| r.owner == principal.as_bytes())
            .map(|(id, r)| {
                StoredCredential::new(
                    CredentialId::new(id.clone()).unwrap(),
                    r.name.clone(),
                    r.count,
                )
            })
            .collect();
        std::future::ready(Ok(v))
    }

    fn update_sign_count(
        &self,
        principal: &PrincipalId,
        credential_id: &CredentialId,
        sign_count: u32,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut rows = self.rows.lock().unwrap();
        let r = match rows.get_mut(credential_id.as_bytes()) {
            Some(row) if row.owner != principal.as_bytes() => {
                Err(StoreError::Rejected(Rejection::Reused))
            }
            Some(row) if row.count == 0 && sign_count == 0 => Ok(()),
            Some(row) if row.count < sign_count => {
                row.count = sign_count;
                Ok(())
            }
            _ => Err(StoreError::Rejected(Rejection::Reused)),
        };
        std::future::ready(r)
    }

    fn find_principal_by_handle(
        &self,
        handle: &PrincipalHandle,
    ) -> impl Future<Output = Result<Option<PrincipalId>, StoreError>> + Send {
        let p = self
            .handles
            .lock()
            .unwrap()
            .get(handle.as_str())
            .and_then(|b| PrincipalId::new(b.clone()));
        std::future::ready(Ok(p))
    }

    fn rename_credential(
        &self,
        principal: &PrincipalId,
        credential_id: &CredentialId,
        name: &CredentialName,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut rows = self.rows.lock().unwrap();
        let r = match rows.get_mut(credential_id.as_bytes()) {
            Some(row) if row.owner == principal.as_bytes() => {
                row.name = Some(name.clone());
                Ok(())
            }
            _ => Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
        };
        std::future::ready(r)
    }
}

fn pid(b: &[u8]) -> PrincipalId {
    PrincipalId::new(b.to_vec()).unwrap()
}
fn cid(b: &[u8]) -> CredentialId {
    CredentialId::new(b.to_vec()).unwrap()
}

fn _assert_store<T: CredentialStore>() {}

#[test]
fn trait_is_implementable() {
    _assert_store::<Mem>();
}

#[test]
fn value_types_reject_empty_and_hide_values() {
    assert!(CredentialName::new("").is_none());
    assert!(PrincipalHandle::new("").is_none());
    let n = CredentialName::new("secret-name-xyz").unwrap();
    let h = PrincipalHandle::new("secret-handle-xyz").unwrap();
    assert_eq!(n.as_str(), "secret-name-xyz");
    assert_eq!(h.as_str(), "secret-handle-xyz");
    let sc = StoredCredential::new(cid(b"cred-bytes"), Some(n.clone()), 3);
    for d in [format!("{n:?}"), format!("{h:?}"), format!("{sc:?}")] {
        assert!(!d.contains("xyz") && !d.contains("cred-bytes"), "{d}");
    }
    assert_eq!(sc.sign_count(), 3);
    assert_eq!(sc.name(), Some(&n));
    assert_eq!(sc.credential_id(), &cid(b"cred-bytes"));
}

#[test]
fn list_is_per_principal_and_unknown_is_empty() {
    let m = Mem::default();
    block_on(m.register_credential(&NewCredential::new(pid(b"a"), cid(b"1")))).unwrap();
    block_on(m.register_credential(&NewCredential::new(pid(b"b"), cid(b"2")))).unwrap();
    let a = block_on(m.list_credentials(&pid(b"a"))).unwrap();
    assert_eq!(a.len(), 1);
    assert_eq!(a[0].credential_id(), &cid(b"1"));
    assert!(
        block_on(m.list_credentials(&pid(b"zz")))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn rename_unknown_and_foreign_are_the_same_rejection() {
    let m = Mem::default();
    block_on(m.register_credential(&NewCredential::new(pid(b"a"), cid(b"1")))).unwrap();
    let n = CredentialName::new("laptop").unwrap();
    let foreign = block_on(m.rename_credential(&pid(b"b"), &cid(b"1"), &n));
    let unknown = block_on(m.rename_credential(&pid(b"a"), &cid(b"9"), &n));
    assert_eq!(foreign, unknown);
    assert!(foreign.is_err());
    assert!(
        block_on(m.list_credentials(&pid(b"a"))).unwrap()[0]
            .name()
            .is_none()
    );
    block_on(m.rename_credential(&pid(b"a"), &cid(b"1"), &n)).unwrap();
    assert_eq!(
        block_on(m.list_credentials(&pid(b"a"))).unwrap()[0].name(),
        Some(&n)
    );
}

#[test]
fn sign_count_never_decreases() {
    let m = Mem::default();
    block_on(m.register_credential(&NewCredential::new(pid(b"a"), cid(b"1")))).unwrap();
    block_on(m.update_sign_count(&pid(b"a"), &cid(b"1"), 0)).unwrap();
    block_on(m.update_sign_count(&pid(b"a"), &cid(b"1"), 5)).unwrap();
    for bad in [5, 4] {
        assert_eq!(
            block_on(m.update_sign_count(&pid(b"a"), &cid(b"1"), bad)),
            Err(StoreError::Rejected(Rejection::Reused))
        );
    }
    assert!(block_on(m.update_sign_count(&pid(b"a"), &cid(b"9"), 1)).is_err());
    // PKEY-31・THRT-25: 他の本人は更新できず、保存値は変わらない。
    assert_eq!(
        block_on(m.update_sign_count(&pid(b"b"), &cid(b"1"), 99)),
        Err(StoreError::Rejected(Rejection::Reused))
    );
    assert_eq!(
        block_on(m.list_credentials(&pid(b"a"))).unwrap()[0].sign_count(),
        5
    );
}

#[test]
fn unknown_handle_is_none() {
    let m = Mem::default();
    m.handles
        .lock()
        .unwrap()
        .insert("alice".into(), b"a".to_vec());
    let found = block_on(m.find_principal_by_handle(&PrincipalHandle::new("alice").unwrap()));
    assert_eq!(found, Ok(Some(pid(b"a"))));
    let none = block_on(m.find_principal_by_handle(&PrincipalHandle::new("bob").unwrap()));
    assert_eq!(none, Ok(None));
}

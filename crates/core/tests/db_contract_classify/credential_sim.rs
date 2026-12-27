//! 模擬の DB を後ろに持つ登録の実装（TASK-586 4/6。AUDB-5・AUDB-30。〔モック〕）。
//!
//! 一意制約の違反は `sim::classify` の 1 か所で「登録済み」の拒否に写り、再試行しない。

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::future::Future;
use std::pin::pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::db_contract::{
    CredentialId, CredentialStore, NewCredential, PrincipalId, Rejection, StoreError,
};

use crate::contract_side::count_c1;
use crate::sim::{SimFault, classify};

pub(crate) fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    match f.as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("future must complete immediately"),
    }
}

#[derive(Default)]
pub(crate) struct SimCredentialDb {
    pub(crate) rows: Mutex<HashMap<Vec<u8>, Vec<u8>>>,
    pub(crate) attempts: AtomicUsize,
}

impl SimCredentialDb {
    /// 生の挿入。既存の行は上書きせず、一意制約の違反を返す。
    fn insert_raw(&self, id: &[u8], owner: &[u8]) -> Result<(), SimFault> {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        match self.rows.lock().unwrap().entry(id.to_vec()) {
            Entry::Occupied(_) => Err(SimFault::UniqueViolationOnCredentialId),
            Entry::Vacant(e) => {
                e.insert(owner.to_vec());
                Ok(())
            }
        }
    }
}

impl CredentialStore for SimCredentialDb {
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
        // 分類は classify の 1 か所。再試行のループは持たない。
        let r = self
            .insert_raw(c.credential_id().as_bytes(), c.principal().as_bytes())
            .map_err(|f| classify(&f));
        std::future::ready(r)
    }
}

pub(crate) fn cred(p: &[u8], c: &[u8]) -> NewCredential {
    NewCredential::new(
        PrincipalId::new(p.to_vec()).unwrap(),
        CredentialId::new(c.to_vec()).unwrap(),
    )
}

#[test]
fn duplicate_registration_is_rejected_as_already_registered() {
    let db = SimCredentialDb::default();
    assert_eq!(
        block_on(db.register_credential(&cred(b"p1", b"c1"))),
        Ok(())
    );
    for (p, c) in [(&b"p1"[..], &b"c1"[..]), (b"p2", b"c1")] {
        assert_eq!(
            block_on(db.register_credential(&cred(p, c))),
            Err(StoreError::Rejected(Rejection::AlreadyRegistered))
        );
    }
    let rows = db.rows.lock().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows.get(&b"c1"[..]).unwrap(), b"p1");
}

#[test]
fn duplicate_registration_is_not_retried() {
    let db = SimCredentialDb::default();
    block_on(db.register_credential(&cred(b"p1", b"c1"))).unwrap();
    let before = db.attempts.load(Ordering::SeqCst);
    let e = block_on(db.register_credential(&cred(b"p2", b"c1"))).unwrap_err();
    assert_ne!(e, StoreError::Retryable);
    assert_ne!(e, StoreError::Unknown);
    assert_eq!(db.attempts.load(Ordering::SeqCst), before + 1);
}

#[test]
fn distinct_id_registers_and_error_text_has_no_db_words() {
    let db = SimCredentialDb::default();
    assert_eq!(
        block_on(db.register_credential(&cred(b"p1", b"c1"))),
        Ok(())
    );
    assert_eq!(
        block_on(db.register_credential(&cred(b"p1", b"c2"))),
        Ok(())
    );
    let e = block_on(db.register_credential(&cred(b"p1", b"c1"))).unwrap_err();
    for s in [e.to_string(), format!("{e:?}")] {
        assert!(count_c1(&s).is_empty());
    }
}

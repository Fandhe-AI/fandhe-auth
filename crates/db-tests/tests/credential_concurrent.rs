//! ADB-1（AUDB-8）の同時登録ケースを、試験専用の偽の実装で確かめる（TASK-587 3/4）。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。別の本人の登録は ADB-1 の中で強めた。変異 M1-1 は `tests/mutation/credential_m1_1.rs`。

use fandhe_auth_core::db_contract::{CredentialStore, NewCredential, Rejection, StoreError};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
use std::collections::HashSet;
use std::future::Future;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

fn run<S: CredentialStore>(make: impl Fn() -> S) -> TableRun {
    block_on(run_cases("fake", make, &contract::credential::cases()))
}

/// 確かめと追加を 1 回のロックの中で行う正しい実装。
#[derive(Default)]
struct Correct(Mutex<HashSet<Vec<u8>>>);
impl CredentialStore for Correct {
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
        let fresh = self
            .0
            .lock()
            .expect("lock")
            .insert(c.credential_id().as_bytes().to_vec());
        std::future::ready(if fresh {
            Ok(())
        } else {
            Err(StoreError::Rejected(Rejection::AlreadyRegistered))
        })
    }
}

/// 一意を (本人, ID) の組で見る。別の本人からの同じ ID を通してしまう。
#[derive(Default)]
struct PerPrincipalUnique(Mutex<HashSet<(Vec<u8>, Vec<u8>)>>);
impl CredentialStore for PerPrincipalUnique {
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
        let key = (
            c.principal().as_bytes().to_vec(),
            c.credential_id().as_bytes().to_vec(),
        );
        let fresh = self.0.lock().expect("lock").insert(key);
        std::future::ready(if fresh {
            Ok(())
        } else {
            Err(StoreError::Rejected(Rejection::AlreadyRegistered))
        })
    }
}

/// 一意を守らず常に成功する。
struct AlwaysOk;
impl CredentialStore for AlwaysOk {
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
        _: &NewCredential,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Ok(()))
    }
}

/// 登録済みを `Retryable` で返す。
#[derive(Default)]
struct RetryableDup(Mutex<HashSet<Vec<u8>>>);
impl CredentialStore for RetryableDup {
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
        let fresh = self
            .0
            .lock()
            .expect("lock")
            .insert(c.credential_id().as_bytes().to_vec());
        std::future::ready(if fresh {
            Ok(())
        } else {
            Err(StoreError::Retryable)
        })
    }
}

#[test]
fn correct_store_passes() {
    let r = run(Correct::default);
    assert_eq!((r.executed(), r.failed()), (1, 0));
}

#[test]
fn store_without_uniqueness_fails() {
    let r = run(|| AlwaysOk);
    assert_eq!((r.executed(), r.failed()), (1, 1));
}

#[test]
fn retryable_is_not_counted_as_already_registered() {
    let r = run(RetryableDup::default);
    assert_eq!((r.executed(), r.failed()), (1, 1));
}

#[test]
fn uniqueness_per_principal_fails() {
    let r = run(PerPrincipalUnique::default);
    assert_eq!((r.executed(), r.failed()), (1, 1));
}

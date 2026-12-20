//! 本人の登録状態のメモリ実装の試験（TASK-758 5/6。`IDLK-21`・`IDLK-25`）。
//! 〔モック〕の確認で、充足・確定の根拠にしない（ACPT-7）。
//! 契約テストの表は `contract.rs`、変異の検知は `tests/mutation/enrollment_idlk21.rs`。

mod contract;
mod first_passkey_grant;
mod store;

use fandhe_auth_core::db_contract::{
    CredentialEnrollment, CredentialId, CredentialStore, EnrollmentStore, NewCredential,
    PrincipalId, StoreError,
};
use fandhe_auth_db_tests::contract::enrollment::EnrollmentSeed;
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};
use store::MemoryEnrollmentStore;

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

fn who(b: u8) -> PrincipalId {
    PrincipalId::new(vec![b]).unwrap()
}

#[test]
fn seed_fails_for_an_existing_principal_and_never_reverts() {
    let s = MemoryEnrollmentStore::new();
    block_on(s.seed_not_enrolled(&who(1))).unwrap();
    assert_eq!(
        block_on(s.seed_not_enrolled(&who(1))),
        Err(StoreError::Unknown)
    );
    let c = NewCredential::new(who(1), CredentialId::new(vec![9]).unwrap());
    block_on(s.register_credential(&c)).unwrap();
    // 登録済みの本人への準備は失敗し、状態を未登録へ戻さない。
    assert!(block_on(s.seed_not_enrolled(&who(1))).is_err());
    assert_eq!(
        block_on(s.credential_enrollment(&who(1))),
        Ok(Some(CredentialEnrollment::Enrolled))
    );
}

#[test]
fn poisoned_lock_reads_as_error_not_as_state() {
    let s = MemoryEnrollmentStore::new();
    s.poison_for_test();
    assert_eq!(
        block_on(s.credential_enrollment(&who(1))),
        Err(StoreError::Unknown)
    );
}

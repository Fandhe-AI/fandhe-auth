//! 変異 M1-1: credential ID の一意制約を外し、「有無を読んでから追加」の 2 操作に分けた実装
//! （TASK-587 4/4。ADB-1・AUDB-8）。本物の契約ケース表 `ADB-1` を流して検知を確かめる。
//!
//! 順に呼ぶだけなら正しく動くため、同時の登録でだけ破れる。模擬の保存は往復ごとに 1 回順を譲り、
//! `join_all` が決まった順で回すので、結果は毎回同じになる（AUDB-15）。
//! 不合格の理由には固定の文言だけを入れ、ID・本人の値を入れない（SECR-23〜27）。

use super::block_on;
use super::frame::{Detection, Mutant, MutationSummary, Shape, run_mutant};
use super::yield_once;
use fandhe_auth_core::db_contract::{
    CredentialId, CredentialStore, NewCredential, PrincipalId, Rejection, StoreError,
};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::runner::run_cases;
use std::future::Future;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

type Row = (Vec<u8>, Vec<u8>);

/// 模擬の保存（ID, 本人）。往復 1 回ごとに順を譲り、往復の中は原子的に適用する。
#[derive(Default)]
struct SimCredentials {
    rows: Mutex<Vec<Row>>,
    round_trips: AtomicUsize,
}

impl SimCredentials {
    /// 往復 1 回。lock は await の向こうへ持ち越さない。
    async fn round_trip<T>(&self, f: impl FnOnce(&mut Vec<Row>) -> T + Send) -> T {
        self.round_trips.fetch_add(1, Ordering::SeqCst);
        yield_once().await;
        f(&mut self.rows.lock().unwrap())
    }

    fn round_trips(&self) -> usize {
        self.round_trips.load(Ordering::SeqCst)
    }

    fn rows(&self) -> usize {
        self.rows.lock().unwrap().len()
    }

    fn distinct_ids(&self) -> usize {
        let mut ids: Vec<_> = self
            .rows
            .lock()
            .unwrap()
            .iter()
            .map(|r| r.0.clone())
            .collect();
        ids.sort();
        ids.dedup();
        ids.len()
    }
}

fn already() -> StoreError {
    StoreError::Rejected(Rejection::AlreadyRegistered)
}

/// 対照。一意の確認と追加を 1 往復で行う（一意制約つきの 1 文の INSERT に当たる）。
struct UniqueCredentials(SimCredentials);

impl CredentialStore for UniqueCredentials {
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
        let id = c.credential_id().as_bytes().to_vec();
        let owner = c.principal().as_bytes().to_vec();
        async move {
            self.0
                .round_trip(move |rows| {
                    if rows.iter().any(|r| r.0 == id) {
                        Err(already())
                    } else {
                        rows.push((id, owner));
                        Ok(())
                    }
                })
                .await
        }
    }
}

/// 変異 M1-1（`Shape::SplitReadThenWrite`）。有無を読む往復と、条件なしに追加する往復の 2 つに分ける。
struct M11Credentials(SimCredentials);

impl CredentialStore for M11Credentials {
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
        let id = c.credential_id().as_bytes().to_vec();
        let owner = c.principal().as_bytes().to_vec();
        async move {
            let key = id.clone();
            let exists = self
                .0
                .round_trip(move |rows| rows.iter().any(|r| r.0 == key))
                .await;
            if exists {
                return Err(already());
            }
            self.0.round_trip(move |rows| rows.push((id, owner))).await;
            Ok(())
        }
    }
}

const M1_1: Mutant = Mutant {
    id: "M1-1",
    shape: Shape::SplitReadThenWrite,
    targets: &["ADB-1"],
};

fn unique() -> UniqueCredentials {
    UniqueCredentials(SimCredentials::default())
}

fn m1_1() -> M11Credentials {
    M11Credentials(SimCredentials::default())
}

fn new_cred(principal: u8, cid: u8) -> NewCredential {
    NewCredential::new(
        PrincipalId::new(vec![principal; 16]).expect("principal"),
        CredentialId::new(vec![cid; 32]).expect("credential id"),
    )
}

fn detect() -> Detection {
    block_on(run_mutant(
        ("unique", unique, &contract::credential::cases()),
        (&M1_1, m1_1, &contract::credential::cases()),
    ))
}

#[test]
fn m1_1_is_detected_by_adb_1() {
    assert_eq!(
        detect(),
        Detection::Detected {
            failed: vec!["ADB-1"]
        }
    );
}

#[test]
fn unique_store_as_mutant_is_undetected() {
    let d = block_on(run_mutant(
        ("unique", unique, &contract::credential::cases()),
        (&M1_1, unique, &contract::credential::cases()),
    ));
    assert_eq!(d, Detection::Undetected { failed: vec![] });
}

#[test]
fn unique_store_passes_contract_table() {
    let r = block_on(run_cases("unique", unique, &contract::credential::cases()));
    assert_eq!((r.executed(), r.failed()), (1, 0));
}

#[test]
fn m1_1_rejects_sequential_duplicates() {
    let s = m1_1();
    assert_eq!(block_on(s.register_credential(&new_cred(1, 7))), Ok(()));
    assert_eq!(
        block_on(s.register_credential(&new_cred(1, 7))),
        Err(already())
    );
    assert_eq!(
        block_on(s.register_credential(&new_cred(2, 7))),
        Err(already())
    );
}

#[test]
fn m1_1_leaves_duplicate_rows_under_concurrency() {
    let s = m1_1();
    let case = &contract::credential::cases::<M11Credentials>()[0];
    assert!(block_on((case.run)(&s)).is_err());
    assert!(s.0.rows() > s.0.distinct_ids());
}

#[test]
fn m1_1_uses_two_round_trips() {
    let u = unique();
    assert_eq!(block_on(u.register_credential(&new_cred(1, 7))), Ok(()));
    assert_eq!(u.0.round_trips(), 1);
    let m = m1_1();
    assert_eq!(block_on(m.register_credential(&new_cred(1, 7))), Ok(()));
    assert_eq!(m.0.round_trips(), 2);
}

#[test]
fn summary_records_m1_1() {
    let mut summary = MutationSummary::default();
    summary.push(&M1_1, detect());
    assert_eq!(summary.executed(), 1);
    assert_eq!(summary.undetected(), 0);
}

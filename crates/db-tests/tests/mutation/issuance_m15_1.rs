//! 変異 M15-1: 要求 ID の一意を守らない発行（TASK-604 6/6。ADB-15・AUDB-28）。
//!
//! 模擬が表すのは一意制約を外した部分だけ。切断の後に照会なしで同じ発行を再実行する部分は
//! adapter-pg の `issuance_disconnect_pg.rs` が持つ。不合格の理由に要求 ID を入れない（SECR-23）。

use super::frame::{Detection, Mutant, MutationSummary, Shape, run_mutant};
use super::{block_on, yield_once};
use fandhe_auth_core::db_contract::{
    IssuanceOutcome, IssuanceRequestId, IssuanceStore, IssuedClientId, NewIssuance, PrincipalId,
    StoreError,
};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::runner::run_cases;
use std::collections::HashSet;
use std::future::Future;
use std::sync::Mutex;

/// 対照と変異の差は `unique` だけ。lock は await の向こうへ持ち越さない。
struct Issuances {
    rows: Mutex<Vec<Vec<u8>>>,
    pairs: Mutex<HashSet<(Vec<u8>, Vec<u8>)>>,
    unique: bool,
}

impl Issuances {
    fn new(unique: bool) -> Self {
        Self {
            rows: Mutex::default(),
            pairs: Mutex::default(),
            unique,
        }
    }
}

impl IssuanceStore for Issuances {
    fn issue_with_request_id(
        &self,
        issuance: &NewIssuance,
    ) -> impl Future<Output = Result<IssuanceOutcome, StoreError>> + Send {
        let rid = issuance.request_id().as_bytes().to_vec();
        let pair = (
            issuance.record().principal().as_bytes().to_vec(),
            issuance.record().client().as_bytes().to_vec(),
        );
        async move {
            yield_once().await;
            let mut rows = self.rows.lock().unwrap();
            if self.unique && rows.contains(&rid) {
                return Ok(IssuanceOutcome::AlreadyIssued);
            }
            rows.push(rid);
            self.pairs.lock().unwrap().insert(pair);
            Ok(IssuanceOutcome::Issued)
        }
    }

    fn issued_clients_of_principal(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<Vec<IssuedClientId>, StoreError>> + Send {
        let p = principal.as_bytes().to_vec();
        async move {
            yield_once().await;
            Ok(self
                .pairs
                .lock()
                .unwrap()
                .iter()
                .filter(|(pp, _)| *pp == p)
                .filter_map(|(_, c)| IssuedClientId::new(c.clone()))
                .collect())
        }
    }

    fn issuance_exists(
        &self,
        request_id: &IssuanceRequestId,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        let rid = request_id.as_bytes().to_vec();
        async move {
            yield_once().await;
            Ok(self.rows.lock().unwrap().contains(&rid))
        }
    }
}

const M15_1: Mutant = Mutant {
    id: "M15-1",
    shape: Shape::DropsRequestIdUniqueness,
    targets: &["ADB-15/issue", "ADB-15/lookup"],
};

fn unique() -> Issuances {
    Issuances::new(true)
}

/// 変異 M15-1。要求 ID の一意を守らない。
fn m15_1() -> Issuances {
    Issuances::new(false)
}

#[test]
fn m15_1_is_detected_by_both_issuance_cases() {
    let d = block_on(run_mutant(
        ("unique", unique, &contract::issuance::cases()),
        (&M15_1, m15_1, &contract::issuance::cases()),
    ));
    assert_eq!(
        d,
        Detection::Detected {
            failed: vec!["ADB-15/issue", "ADB-15/lookup"]
        }
    );
    let r = block_on(run_cases("m15-1", m15_1, &contract::issuance::cases()));
    assert_eq!((r.executed(), r.failed()), (6, 2));
}

#[test]
fn unique_store_passes_and_is_undetected_as_mutant() {
    let r = block_on(run_cases("unique", unique, &contract::issuance::cases()));
    assert_eq!((r.executed(), r.failed()), (6, 0));
    let d = block_on(run_mutant(
        ("unique", unique, &contract::issuance::cases()),
        (&M15_1, unique, &contract::issuance::cases()),
    ));
    assert_eq!(d, Detection::Undetected { failed: vec![] });
}

#[test]
fn summary_records_m15_1() {
    let d = block_on(run_mutant(
        ("unique", unique, &contract::issuance::cases()),
        (&M15_1, m15_1, &contract::issuance::cases()),
    ));
    let mut summary = MutationSummary::default();
    summary.push(&M15_1, d);
    assert_eq!((summary.executed(), summary.undetected()), (1, 0));
}

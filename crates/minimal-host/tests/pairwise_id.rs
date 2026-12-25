//! メモリ実装の pairwise ID の契約テスト（`AUDB-72`。〔仮想〕で、確定に数えない）。
//!
//! 値と鍵の型を `src` の下で名指してよい場所は core の出口の走査が限るので、流す側はここに置く。

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::db_contract::{
    ObtainedSid, ObtainedSub, PairwiseIdStore, PairwiseSid, PairwiseSidKey, PairwiseSub,
    PairwiseSubKey, StoreError,
};
use fandhe_auth_db_tests::contract::pairwise_id::{self, use_order};
use fandhe_auth_db_tests::runner::{Case, run_cases};
use fandhe_auth_minimal_host::MemoryStore;

/// 行数の読み返しを足す包み。保存先は組ごとに 1 件しか持てない形なので、引けるかで数える。
#[derive(Default)]
struct Observed(MemoryStore);

impl PairwiseIdStore for Observed {
    async fn obtain_pairwise_sub(
        &self,
        key: &PairwiseSubKey,
        candidate: &PairwiseSub,
        at_ms: i64,
    ) -> Result<ObtainedSub, StoreError> {
        self.0.obtain_pairwise_sub(key, candidate, at_ms).await
    }

    async fn find_pairwise_sub(
        &self,
        key: &PairwiseSubKey,
    ) -> Result<Option<PairwiseSub>, StoreError> {
        self.0.find_pairwise_sub(key).await
    }

    async fn obtain_pairwise_sid(
        &self,
        key: &PairwiseSidKey,
        candidate: &PairwiseSid,
        at_ms: i64,
    ) -> Result<ObtainedSid, StoreError> {
        self.0.obtain_pairwise_sid(key, candidate, at_ms).await
    }

    async fn find_pairwise_sid(
        &self,
        key: &PairwiseSidKey,
    ) -> Result<Option<PairwiseSid>, StoreError> {
        self.0.find_pairwise_sid(key).await
    }
}

impl pairwise_id::PairwiseIdReadBack for Observed {
    async fn count_sub_rows(&self, key: &PairwiseSubKey) -> Result<u64, StoreError> {
        Ok(u64::from(self.0.find_pairwise_sub(key).await?.is_some()))
    }

    async fn count_sid_rows(&self, key: &PairwiseSidKey) -> Result<u64, StoreError> {
        Ok(u64::from(self.0.find_pairwise_sid(key).await?.is_some()))
    }
}

fn run_table(table: Vec<Case<Observed>>) {
    assert!(!table.is_empty(), "empty table");
    let mut cx = Context::from_waker(Waker::noop());
    let mut run = pin!(run_cases("memory", Observed::default, &table));
    let report = loop {
        if let Poll::Ready(report) = run.as_mut().poll(&mut cx) {
            break report;
        }
        std::thread::yield_now();
    };
    let failures: Vec<_> = report
        .outcomes
        .iter()
        .filter_map(|o| o.failure.as_ref().map(|f| format!("{}: {f}", o.id)))
        .collect();
    assert_eq!(failures, Vec::<String>::new());
    assert_eq!(report.failed(), 0);
    assert_eq!(report.executed(), table.len());
}

#[test]
fn audb_72_pairwise_id() {
    run_table(pairwise_id::cases());
    run_table(use_order::use_order_cases());
}

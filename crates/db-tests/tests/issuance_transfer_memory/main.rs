//! 転送の完了を待つ構成の契約テストを、メモリ実装と壊した実装に流す（`AAUD-11`。TASK-483 2/6）。
//! 〔モック〕の確認で、`AAUD-11` の充足・確定の根拠にしない（`ACPT-7`）。
//! 復元のモデルの試験は契約の表に入れない（実際の復元の後の照合は TASK-483 の後の段）。

mod broken;
mod store;

use broken::Fault;
use fandhe_auth_core::db_contract::{IssuanceRecordTransfer, StoreError};
use fandhe_auth_db_tests::contract::issuance_transfer::{
    IssuanceTransferProbe, TransferRoute, cases,
};
use fandhe_auth_db_tests::runner::run_cases;
use fandhe_auth_db_tests::suite;
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};
use store::MemoryIssuance;

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("future must complete immediately"),
    }
}

#[test]
fn memory_store_passes_the_table() {
    let report = block_on(suite::issuance_transfer_report(
        "memory",
        MemoryIssuance::default,
    ));
    assert_eq!((report.executed(), report.failed()), (7, 0), "{report:?}");
}

/// 壊した実装は、期待したケースで落ちる。
#[test]
fn broken_stores_fail_the_expected_cases() {
    for (fault, expected) in [
        (Fault::SucceedBeforeReceipt, "AAUD-11/success-after-receipt"),
        (Fault::SucceedOnTimeout, "AAUD-11/sink-down-then-backfill"),
        (Fault::TimeoutAsRetryable, "AAUD-11/sink-down-then-backfill"),
        (Fault::TimeoutAsRejected, "AAUD-11/sink-down-then-backfill"),
        (Fault::BackfillDropsOne, "AAUD-11/stopped-before-transfer"),
        (
            Fault::BackfillOkWhileDown,
            "AAUD-11/backfill-while-down-and-twice",
        ),
        (Fault::SendBeforeCommit, "AAUD-11/record-failure"),
        (Fault::WriteTwice, "AAUD-11/success-after-receipt"),
    ] {
        let failed = failed_cases(fault);
        assert!(failed.contains(&expected), "{fault:?}: {failed:?}");
    }
    // この 2 つは、対象のケースだけが落ちる（そのケースの最後の判定に届く）。
    for (fault, only) in [
        (
            Fault::SucceedOnReplayAfterUnknown,
            "AAUD-11/no-success-after-timeout",
        ),
        (
            Fault::RejectionAsUnknownWhileDown,
            "AAUD-11/rejection-while-sink-down",
        ),
    ] {
        assert_eq!(failed_cases(fault), [only], "{fault:?}");
    }
}

fn failed_cases(fault: Fault) -> Vec<&'static str> {
    let table = cases::<MemoryIssuance>();
    let run = block_on(run_cases(
        "broken",
        || MemoryIssuance::broken(fault),
        &table,
    ));
    run.outcomes()
        .iter()
        .filter(|o| o.failure().is_some())
        .map(|o| o.id())
        .collect()
}

/// 復元で業務の側だけが戻る。戻った後の発行は新しい ID になり、保存先の古い記録を自分の分と読まない。
fn issuance_after_restore(store: &MemoryIssuance) -> Result<(), StoreError> {
    let route = TransferRoute::Exchange;
    let snapshot = store.snapshot();
    let first = block_on(store.prepare_issuance(route)).expect("prepare");
    block_on(store.issue(first)).expect("issue");
    let second = block_on(store.prepare_issuance(route)).expect("prepare");
    block_on(store.issue(second)).expect("issue");
    store.restore(snapshot);
    store.set_sink_available(false);
    let after = block_on(store.prepare_issuance(route)).expect("prepare");
    block_on(store.issue(after))
}

#[test]
fn after_a_restore_an_unsent_record_is_not_a_success() {
    let store = MemoryIssuance::default();
    assert_eq!(issuance_after_restore(&store), Err(StoreError::Unknown));
    store.set_sink_available(true);
    let after = block_on(store.prepare_issuance(TransferRoute::Exchange)).expect("prepare");
    assert_eq!(block_on(store.issue(after)), Ok(()));
    assert_eq!(block_on(store.transfer_pending_issuance_records()), Ok(()));
    let sink = block_on(store.sink_records()).expect("sink");
    for id in block_on(store.committed_records()).expect("committed") {
        assert_eq!(sink.iter().filter(|s| **s == id).count(), 1);
    }
}

/// 陽性対照: 位置（連番の大小）で判定する実装は、同じ手順で未到達の発行を成功にする。
#[test]
fn a_position_based_judgement_is_fooled_by_a_restore() {
    let store = MemoryIssuance::broken(Fault::JudgeByPosition);
    assert_eq!(issuance_after_restore(&store), Ok(()));
}

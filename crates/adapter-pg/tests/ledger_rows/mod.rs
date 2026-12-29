//! 手で選んだ記録の並び（部分・差し替え・飛び番）を渡すための、試験用の台帳。
//!
//! `LedgerReapplyBatch` は台帳の読み取りからだけ作れるので、並びを返す台帳を通す。

use fandhe_auth_core::db_contract::{
    LedgerReapplyBatch, LedgerRecord, LedgerSeq, NewLedgerEntry, StoreError, TombstoneLedger,
};
use std::future::Future;
use std::num::NonZeroU32;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

/// 渡した並びの `after` より後を `limit` 件まで返す台帳。追記はしない。
pub struct Rows(pub Vec<LedgerRecord>);

impl TombstoneLedger for Rows {
    async fn append_ledger_entry(&self, _: &NewLedgerEntry) -> Result<LedgerSeq, StoreError> {
        Err(StoreError::Unknown)
    }
    async fn last_ledger_seq(&self) -> Result<Option<LedgerSeq>, StoreError> {
        Ok(self.0.last().map(LedgerRecord::seq))
    }
    async fn read_ledger_records_after(
        &self,
        after: Option<LedgerSeq>,
        limit: NonZeroU32,
    ) -> Result<Vec<LedgerRecord>, StoreError> {
        let limit = usize::try_from(limit.get()).map_err(|_| StoreError::Unknown)?;
        let after_it = self.0.iter().filter(|r| Some(r.seq()) > after);
        Ok(after_it.take(limit).cloned().collect())
    }
}

/// `records` の全部を持つ再適用の並び。全部が入らなければ失敗にする。
pub fn batch_of(after: Option<LedgerSeq>, records: Vec<LedgerRecord>) -> LedgerReapplyBatch {
    let limit = u32::try_from(records.len()).ok().and_then(NonZeroU32::new);
    let limit = limit.unwrap_or(NonZeroU32::MIN);
    let ledger = Rows(records);
    let mut future = pin!(LedgerReapplyBatch::from_ledger(&ledger, after, limit));
    let mut cx = Context::from_waker(Waker::noop());
    let Poll::Ready(batch) = future.as_mut().poll(&mut cx) else {
        panic!("the ledger does not wait")
    };
    let batch = batch.expect("batch");
    assert!(batch.records() == ledger.0, "records were left out");
    batch
}

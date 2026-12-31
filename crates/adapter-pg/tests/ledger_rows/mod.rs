//! 手で選んだ記録の並び（部分・差し替え・飛び番）を渡すための、試験用の台帳。
//!
//! `LedgerReapplyBatch` は台帳の読み取りからだけ作れるので、並びを返す台帳を通す。

use fandhe_auth_core::db_contract::{
    LedgerHead, LedgerId, LedgerPage, LedgerReapplyBatch, LedgerReceipt, LedgerRecord, LedgerSeq,
    NewLedgerEntry, StoreError, TombstoneLedger,
};
use std::future::Future;
use std::num::NonZeroU32;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

/// [`Rows`] の台帳の ID。適用の DB には、使う試験が先に登録する。
pub const ROWS_LEDGER: LedgerId = LedgerId::new([9; 16]);

/// `record` の台帳の ID を `id` に差し替える。
pub fn retag(id: LedgerId, record: &LedgerRecord) -> LedgerRecord {
    LedgerRecord::new(
        id,
        record.seq(),
        record.change().clone(),
        record.actor().cloned(),
        record.at_ms(),
        record.writer(),
    )
}

/// 渡した並びの `after` より後を `limit` 件まで返す台帳。追記はしない。
pub struct Rows(pub Vec<LedgerRecord>);

/// ID を指定した [`Rows`]。
struct Tagged(Rows, LedgerId);

impl TombstoneLedger for Rows {
    async fn append_ledger_entry(&self, _: &NewLedgerEntry) -> Result<LedgerReceipt, StoreError> {
        Err(StoreError::Unknown)
    }
    async fn ledger_head(&self) -> Result<LedgerHead, StoreError> {
        Ok(LedgerHead::new(
            ROWS_LEDGER,
            self.0.last().map(LedgerRecord::seq),
        ))
    }
    async fn read_ledger_records_after(
        &self,
        after: Option<LedgerSeq>,
        limit: NonZeroU32,
    ) -> Result<LedgerPage, StoreError> {
        let limit = usize::try_from(limit.get()).map_err(|_| StoreError::Unknown)?;
        let after_it = self.0.iter().filter(|r| Some(r.seq()) > after);
        let records = after_it
            .take(limit)
            .map(|r| retag(ROWS_LEDGER, r))
            .collect();
        Ok(LedgerPage::new(ROWS_LEDGER, records))
    }
}

/// `records` の全部を持つ再適用の並び。全部が入らなければ失敗にする。
pub fn batch_of(after: Option<LedgerSeq>, records: Vec<LedgerRecord>) -> LedgerReapplyBatch {
    batch_of_with(ROWS_LEDGER, after, records)
}

impl TombstoneLedger for Tagged {
    async fn append_ledger_entry(
        &self,
        entry: &NewLedgerEntry,
    ) -> Result<LedgerReceipt, StoreError> {
        self.0.append_ledger_entry(entry).await
    }
    async fn ledger_head(&self) -> Result<LedgerHead, StoreError> {
        let last = self.0.ledger_head().await?.last();
        Ok(LedgerHead::new(self.1, last))
    }
    async fn read_ledger_records_after(
        &self,
        after: Option<LedgerSeq>,
        limit: NonZeroU32,
    ) -> Result<LedgerPage, StoreError> {
        let read = self.0.read_ledger_records_after(after, limit).await?;
        let records = read.records().iter().map(|r| retag(self.1, r)).collect();
        Ok(LedgerPage::new(self.1, records))
    }
}

/// [`batch_of`] の、台帳の ID を指定する形。
pub fn batch_of_with(
    id: LedgerId,
    after: Option<LedgerSeq>,
    records: Vec<LedgerRecord>,
) -> LedgerReapplyBatch {
    let limit = u32::try_from(records.len()).ok().and_then(NonZeroU32::new);
    let limit = limit.unwrap_or(NonZeroU32::MIN);
    let ledger = Tagged(Rows(records), id);
    let mut future = pin!(LedgerReapplyBatch::from_ledger(&ledger, after, limit));
    let mut cx = Context::from_waker(Waker::noop());
    let Poll::Ready(batch) = future.as_mut().poll(&mut cx) else {
        panic!("the ledger does not wait")
    };
    let batch = batch.expect("batch");
    let same = |(got, want): (&LedgerRecord, &LedgerRecord)| *got == retag(id, want);
    let all = batch.records().len() == ledger.0.0.len();
    assert!(
        all && batch.records().iter().zip(&ledger.0.0).all(same),
        "records were left out"
    );
    batch
}

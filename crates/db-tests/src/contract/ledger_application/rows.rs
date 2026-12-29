//! 手で選んだ記録の並び（部分・差し替え）を再適用に渡すための、試験用の台帳。
//!
//! `LedgerReapplyBatch` は台帳の読み取りからだけ作れるので、並びを返す台帳を通す。

use fandhe_auth_core::db_contract::{
    LedgerReapplyBatch, LedgerRecord, LedgerSeq, NewLedgerEntry, StoreError, TombstoneLedger,
};
use std::num::NonZeroU32;

/// `after` より後を `limit` 件まで返す台帳。追記はできない。
struct Rows<'a>(&'a [LedgerRecord]);

impl TombstoneLedger for Rows<'_> {
    async fn append_ledger_entry(&self, _: &NewLedgerEntry) -> Result<LedgerSeq, StoreError> {
        Err(StoreError::Unknown)
    }

    async fn last_ledger_seq(&self) -> Result<Option<LedgerSeq>, StoreError> {
        Err(StoreError::Unknown)
    }

    async fn read_ledger_records_after(
        &self,
        after: Option<LedgerSeq>,
        limit: NonZeroU32,
    ) -> Result<Vec<LedgerRecord>, StoreError> {
        let limit = usize::try_from(limit.get()).map_err(|_| StoreError::Unknown)?;
        let later = self.0.iter().filter(|r| Some(r.seq()) > after);
        Ok(later.take(limit).cloned().collect())
    }
}

/// `records` の全部を持つ並び。`after` より後の昇順でなく、全部が入らなければ `None`。
pub(in crate::contract) async fn batch_of(
    after: Option<LedgerSeq>,
    records: &[LedgerRecord],
) -> Option<LedgerReapplyBatch> {
    let limit = u32::try_from(records.len()).ok().and_then(NonZeroU32::new);
    let limit = limit.unwrap_or(NonZeroU32::MIN);
    let batch = LedgerReapplyBatch::from_ledger(&Rows(records), after, limit).await;
    batch.ok().filter(|b| b.records() == records)
}

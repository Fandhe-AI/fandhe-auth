//! 手で選んだ記録の並び（部分・差し替え）を再適用に渡すための、試験用の台帳。
//!
//! `LedgerReapplyBatch` は台帳の読み取りからだけ作れるので、並びを返す台帳を通す。

use super::RETRIES;
use crate::contract::yield_once;
use fandhe_auth_core::db_contract::{
    LedgerApplicationStore, LedgerHead, LedgerId, LedgerIdRegistration, LedgerPage,
    LedgerReapplyBatch, LedgerReceipt, LedgerRecord, LedgerSeq, NewLedgerEntry, StoreError,
    TombstoneLedger,
};
use std::num::NonZeroU32;

/// `ledger` の台帳の ID を読み、`store` に登録して返す（試験の準備。運用担当の役）。
///
/// 登録の規則（本体は呼ばない・書き換えない・照合）は [`crate::contract::ledger_identity`] の表が見る。
pub(in crate::contract) async fn prepare_ledger_id<
    L: TombstoneLedger,
    S: LedgerApplicationStore,
>(
    ledger: &L,
    store: &S,
) -> Result<LedgerId, String> {
    let mut head = Err(StoreError::Retryable);
    for _ in 0..RETRIES {
        head = ledger.ledger_head().await;
        if !matches!(head, Err(StoreError::Retryable)) {
            break;
        }
        yield_once().await;
    }
    let id = head
        .map_err(|_| "ledger id: read failed".to_owned())?
        .ledger();
    let mut result = Err(StoreError::Retryable);
    for _ in 0..RETRIES {
        result = store.register_ledger_id(id).await;
        if result != Err(StoreError::Retryable) {
            break;
        }
        yield_once().await;
    }
    match result {
        Ok(LedgerIdRegistration::Registered) => Ok(id),
        Ok(LedgerIdRegistration::DifferentLedger) => {
            Err("ledger id: another ledger is registered".to_owned())
        }
        Err(_) => Err("ledger id: registration failed".to_owned()),
    }
}

/// `after` より後を `limit` 件まで返す台帳。追記はできない。ID は呼び出し元が渡す。
struct Rows<'a>(&'a [LedgerRecord], LedgerId);

impl TombstoneLedger for Rows<'_> {
    async fn append_ledger_entry(&self, _: &NewLedgerEntry) -> Result<LedgerReceipt, StoreError> {
        Err(StoreError::Unknown)
    }

    async fn ledger_head(&self) -> Result<LedgerHead, StoreError> {
        Err(StoreError::Unknown)
    }

    async fn read_ledger_records_after(
        &self,
        after: Option<LedgerSeq>,
        limit: NonZeroU32,
    ) -> Result<LedgerPage, StoreError> {
        let limit = usize::try_from(limit.get()).map_err(|_| StoreError::Unknown)?;
        let later = self.0.iter().filter(|r| Some(r.seq()) > after);
        Ok(LedgerPage::new(
            self.1,
            later.take(limit).cloned().collect(),
        ))
    }
}

/// `records` の全部を持つ並び。`after` より後の昇順でなく、全部が入らなければ `None`。
pub(in crate::contract) async fn batch_of(
    ledger: LedgerId,
    after: Option<LedgerSeq>,
    records: &[LedgerRecord],
) -> Option<LedgerReapplyBatch> {
    let limit = u32::try_from(records.len()).ok().and_then(NonZeroU32::new);
    let limit = limit.unwrap_or(NonZeroU32::MIN);
    let batch = LedgerReapplyBatch::from_ledger(&Rows(records, ledger), after, limit).await;
    batch.ok().filter(|b| b.records() == records)
}

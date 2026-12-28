//! 最後に確かめた番号のケース（`AUDB-70`・`ORST-21`。ケース表は親の module）。
//!
//! - 「台帳の最後の番号」は呼び出し元の役で台帳から読む。一致させるには残りを再適用する（欠番があっても届く）。
//! - どのケースも印を 1 件足してから始めるので、空の台帳でも番号がある。

use super::mark::{appended, drain, try_mark};
use super::{RETRIES, applied, connection, expect_applied, reapply};
use crate::contract::tombstone_ledger::tag;
use crate::runner::CaseFuture;
use fandhe_auth_core::db_contract::{
    CredentialId, LedgerApplicationStore, LedgerChange, LedgerSeq, StoreError, TombstoneLedger,
};

async fn confirmed<S: LedgerApplicationStore>(store: &S) -> Result<Option<LedgerSeq>, String> {
    store
        .confirmed_ledger_seq()
        .await
        .map_err(|_| "confirmed seq: read failed".to_owned())
}

/// 確かめる操作を呼び、戻り値と読み取りがどちらも `want` であることを確かめる。`Retryable` だけやり直す。
async fn expect_confirm<S: LedgerApplicationStore>(
    store: &S,
    last: LedgerSeq,
    want: Option<LedgerSeq>,
    ctx: &str,
) -> Result<(), String> {
    let mut result = Err(StoreError::Retryable);
    for _ in 0..RETRIES {
        result = store.advance_confirmed_ledger_seq(last).await;
        if result != Err(StoreError::Retryable) {
            break;
        }
    }
    let got = result.map_err(|_| format!("{ctx}: confirm failed"))?;
    if got != want || confirmed(store).await? != want {
        return Err(format!("{ctx}: unexpected confirmed seq"));
    }
    Ok(())
}

async fn ledger_last<S: TombstoneLedger>(store: &S) -> Result<LedgerSeq, String> {
    store
        .last_ledger_seq()
        .await
        .map_err(|_| "last seq: read failed".to_owned())?
        .ok_or_else(|| "last seq: the ledger is empty".to_owned())
}

/// 印を 1 件足し、末尾まで適用して確かめる。戻り値はその番号。
async fn confirm_tail<S: TombstoneLedger + LedgerApplicationStore>(
    store: &S,
) -> Result<LedgerSeq, String> {
    let after = drain(store).await?;
    appended(store, after, [LedgerChange::automatic_mark()]).await?;
    drain(store).await?;
    let last = ledger_last(store).await?;
    expect_confirm(store, last, Some(last), "tail").await?;
    Ok(last)
}

/// AUDB-70: 一致すれば進み、2 回目も古い番号でも変わらない。
pub(super) fn when_equal<S: TombstoneLedger + LedgerApplicationStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let older = confirm_tail(store).await?;
        let last = confirm_tail(store).await?;
        if last <= older {
            return Err("the confirmed seq did not advance".to_owned());
        }
        expect_confirm(store, last, Some(last), "again").await?;
        expect_confirm(store, older, Some(last), "older number").await
    })
}

/// AUDB-70: 台帳の番号と適用済みの番号が違う間は進まない。
pub(super) fn refuses_difference<S: TombstoneLedger + LedgerApplicationStore>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let base = Some(confirm_tail(store).await?);
        let after = applied(store).await?;
        let name = tag("confirm-differs", after);
        let credential = CredentialId::new(name.into_bytes()).ok_or("credential id")?;
        let changes = [
            LedgerChange::credential_removal(credential),
            LedgerChange::automatic_mark(),
            LedgerChange::automatic_mark(),
        ];
        let [_, middle, last_mark] = appended(store, after, changes).await?;
        let last = ledger_last(store).await?;
        expect_confirm(store, last, base, "nothing applied").await?;
        for mark in [&middle, &last_mark] {
            try_mark(store, mark)
                .await
                .map_err(|_| "the mark was refused".to_owned())?;
        }
        expect_confirm(store, last, base, "only the marks applied").await?;
        drain(store).await?;
        expect_confirm(store, middle.seq(), base, "a number behind the applied one").await?;
        expect_confirm(store, last, Some(last), "the last number").await
    })
}

/// AUDB-70: 印の適用と再適用は適用済みの番号だけを進め、確かめた番号は確かめる操作でだけ進む。
pub(super) fn apply_keeps_confirmed<S: TombstoneLedger + LedgerApplicationStore>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let base = Some(confirm_tail(store).await?);
        let after = applied(store).await?;
        let name = tag("confirm-kept", after);
        let changes = [
            LedgerChange::automatic_mark(),
            LedgerChange::connection_disable(connection(name)?),
            LedgerChange::automatic_mark(),
        ];
        let records = appended(store, after, changes).await?;
        try_mark(store, &records[0])
            .await
            .map_err(|_| "the mark was refused".to_owned())?;
        if confirmed(store).await? != base {
            return Err("applying a mark moved the confirmed seq".to_owned());
        }
        let report = reapply(store, after, &records, "confirm kept").await?;
        expect_applied(store, &report, &records, "confirm kept").await?;
        let last = ledger_last(store).await?;
        if applied(store).await? != Some(last) {
            return Err("reapplying did not reach the last number".to_owned());
        }
        if confirmed(store).await? != base {
            return Err("reapplying moved the confirmed seq".to_owned());
        }
        expect_confirm(store, last, Some(last), "after reapplying").await
    })
}

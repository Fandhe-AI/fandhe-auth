//! 最後に確かめた番号のケース（`AUDB-70`・`ORST-21`。ケース表は親の module）。
//!
//! - 「台帳の最後の番号」は呼び出し元の役で台帳から読む。一致させるには残りを再適用する（欠番があっても届く）。
//! - どのケースも印を 1 件足してから始めるので、空の台帳でも番号がある。

use super::mark::{appended, drain, try_mark};
use super::{RETRIES, applied, connection, expect_applied, reapply, rows};
use crate::contract::tombstone_ledger::tag;
use crate::runner::CaseFuture;
use fandhe_auth_core::db_contract::{
    CredentialId, LedgerApplicationStore, LedgerChange, LedgerHead, LedgerSeq, LedgerSeqMatch,
    StoreError, TombstoneLedger,
};

pub(crate) async fn confirmed<S: LedgerApplicationStore>(
    store: &S,
) -> Result<Option<LedgerSeq>, String> {
    store
        .confirmed_ledger_seq()
        .await
        .map_err(|_| "confirmed seq: read failed".to_owned())
}

fn unmatched(confirmed: LedgerSeq) -> LedgerSeqMatch {
    LedgerSeqMatch::Unmatched {
        confirmed: Some(confirmed),
    }
}

/// 確かめる操作を呼び、戻り値が `want` で、読み取りがそれに合うことを確かめる。`Retryable` だけやり直す。
/// この試験では台帳が動かないので、同じ値で呼び直す。
pub(crate) async fn expect_confirm<S: TombstoneLedger + LedgerApplicationStore>(
    store: &S,
    last: LedgerSeq,
    want: LedgerSeqMatch,
    ctx: &str,
) -> Result<(), String> {
    let id = rows::prepare_ledger_id(store, store).await?;
    let tip = LedgerHead::new(id, Some(last))
        .tip()
        .ok_or_else(|| format!("{ctx}: no tip"))?;
    let mut result = Err(StoreError::Retryable);
    for _ in 0..RETRIES {
        result = store.advance_confirmed_ledger_seq(tip).await;
        if result != Err(StoreError::Retryable) {
            break;
        }
    }
    let got = result.map_err(|_| format!("{ctx}: confirm failed"))?;
    let stored = match want {
        LedgerSeqMatch::Matched => Some(last),
        LedgerSeqMatch::Unmatched { confirmed } => confirmed,
        LedgerSeqMatch::DifferentLedger | LedgerSeqMatch::UnregisteredLedger => {
            return Err(format!("{ctx}: unexpected expectation"));
        }
    };
    if got != want || confirmed(store).await? != stored {
        return Err(format!("{ctx}: unexpected confirm result"));
    }
    Ok(())
}

async fn ledger_last<S: TombstoneLedger>(store: &S) -> Result<LedgerSeq, String> {
    store
        .ledger_head()
        .await
        .map_err(|_| "last seq: read failed".to_owned())?
        .last()
        .ok_or_else(|| "last seq: the ledger is empty".to_owned())
}

/// 印を 1 件足し、末尾まで適用して確かめる。戻り値はその番号。
pub(crate) async fn confirm_tail<S: TombstoneLedger + LedgerApplicationStore>(
    store: &S,
) -> Result<LedgerSeq, String> {
    let after = drain(store).await?;
    appended(store, after, [LedgerChange::automatic_mark()]).await?;
    drain(store).await?;
    let last = ledger_last(store).await?;
    expect_confirm(store, last, LedgerSeqMatch::Matched, "tail").await?;
    Ok(last)
}

/// AUDB-70: 一致すれば進み、2 回目も一致。古い番号は一致とせず、何も変えない。
pub(super) fn when_equal<S: TombstoneLedger + LedgerApplicationStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let older = confirm_tail(store).await?;
        let last = confirm_tail(store).await?;
        if last <= older {
            return Err("the confirmed seq did not advance".to_owned());
        }
        expect_confirm(store, last, LedgerSeqMatch::Matched, "again").await?;
        expect_confirm(store, older, unmatched(last), "older number").await
    })
}

/// AUDB-70: 台帳の番号と適用済みの番号が違う間は進まない。
pub(super) fn refuses_difference<S: TombstoneLedger + LedgerApplicationStore>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let base = confirm_tail(store).await?;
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
        expect_confirm(store, last, unmatched(base), "nothing applied").await?;
        for mark in [&middle, &last_mark] {
            try_mark(store, mark)
                .await
                .map_err(|_| "the mark was refused".to_owned())?;
        }
        expect_confirm(store, last, unmatched(base), "only the marks applied").await?;
        if applied(store).await? != Some(base) {
            return Err("confirming moved the applied seq past an unapplied record".to_owned());
        }
        drain(store).await?;
        expect_confirm(
            store,
            middle.seq(),
            unmatched(base),
            "a number behind the applied one",
        )
        .await?;
        // 過去に確かめた番号と同じでも、適用済みの番号が先へ進んだ後は一致でない。
        expect_confirm(store, base, unmatched(base), "the confirmed number again").await?;
        expect_confirm(store, last, LedgerSeqMatch::Matched, "the last number").await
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
        expect_confirm(store, last, LedgerSeqMatch::Matched, "after reapplying").await
    })
}

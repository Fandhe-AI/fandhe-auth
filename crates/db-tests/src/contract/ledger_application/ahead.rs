//! 追記の後・DB の更新の直前で止まった状態と、再適用での解消（`AUDB-68` の (c)・`ORST-10`。ケース表は親の module）。
//!
//! 直前の失敗は、追記だけして DB の操作を呼ばないことで表す。`ledger_ahead` は、台帳の最後の番号が
//! 適用済みの番号より大きいことを 2 つの読み取りの比較で見る（本番の比較と発行の停止は見ない）。
//! 番号の絶対値と連続は期待に置かない（欠番を許す。`D-2026-10-30-3`）。

use super::mark::drain;
use super::{applied, expect_applied, expect_lists, reapply_batch, rest_batch};
use crate::contract::tombstone_ledger::{all_changes, append, entry, last, principal_actor, tag};
use crate::runner::CaseFuture;
use fandhe_auth_core::db_contract::{
    LedgerActor, LedgerApplicationStore, LedgerChange, LedgerSeq, TombstoneLedger,
};

/// 対象の ID の型がある全種類と、自動の印。
fn changes_with_mark(tag: &str) -> Result<Vec<LedgerChange>, String> {
    let mut changes = all_changes(tag)?;
    changes.push(LedgerChange::automatic_mark());
    Ok(changes)
}

/// 追記だけを行い、台帳の最後の番号が進んで適用済みの番号が変わらないことを確かめる。
async fn append_without_update<S: TombstoneLedger + LedgerApplicationStore>(
    store: &S,
    changes: Vec<LedgerChange>,
    ctx: &str,
) -> Result<LedgerSeq, String> {
    let before = applied(store).await?;
    let person = principal_actor()?;
    let mut latest = None;
    for (change, at_ms) in changes.into_iter().zip(1_i64..) {
        let actor = if change == LedgerChange::automatic_mark() {
            LedgerActor::AutomaticMark
        } else {
            person.clone()
        };
        latest = Some(append(store, &entry(change, actor, at_ms)?).await?);
    }
    let latest = latest.ok_or_else(|| format!("{ctx}: nothing was appended"))?;
    if last(store).await? != Some(latest) {
        return Err(format!("{ctx}: the last seq is not the appended one"));
    }
    if applied(store).await? != before {
        return Err(format!("{ctx}: the applied seq moved with the append"));
    }
    if before >= Some(latest) {
        return Err(format!("{ctx}: the ledger is not ahead"));
    }
    Ok(latest)
}

/// 適用済みより後を台帳から読んだまま再適用し、適用済みの番号が台帳の最後に届くことを確かめる。
async fn resolve<S: TombstoneLedger + LedgerApplicationStore>(
    store: &S,
    latest: LedgerSeq,
    ctx: &str,
) -> Result<(), String> {
    let after = applied(store).await?;
    let batch = rest_batch(store, after, ctx).await?;
    let report = reapply_batch(store, &batch, ctx).await?;
    expect_applied(store, &report, batch.records(), ctx).await?;
    expect_lists(&report, batch.records(), batch.records(), ctx)?;
    if applied(store).await? != Some(latest) || last(store).await? != Some(latest) {
        return Err(format!("{ctx}: the ledger is still ahead"));
    }
    Ok(())
}

/// AUDB-68 (c): 追記の後で止まると台帳が先行し、再適用で解消する。1 件ずつと、複数件をまとめての両方。
pub(super) fn ledger_ahead_resolves<S: TombstoneLedger + LedgerApplicationStore>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        // 先行していない状態の対照。
        let base = drain(store).await?;
        if last(store).await? != base {
            return Err("the ledger is ahead before appending".to_owned());
        }
        for change in changes_with_mark(&tag("ahead-each", base))? {
            let ctx = format!("{:?}", change.kind());
            let latest = append_without_update(store, vec![change], &ctx).await?;
            resolve(store, latest, &ctx).await?;
        }
        let after = applied(store).await?;
        let changes = changes_with_mark(&tag("ahead-batch", after))?;
        let latest = append_without_update(store, changes, "batch").await?;
        resolve(store, latest, "batch").await
    })
}

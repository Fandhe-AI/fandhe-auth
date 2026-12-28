//! 欠番を済みと数えるケース（`AUDB-70`。ケース表は親の module）。
//!
//! - 欠番は、台帳の読み取りから記録を隠す [`Hidden`] で作る（台帳の行は変えない）。
//!   元から飛び番になる台帳でも成り立つように、期待値は読み戻した番号から作る。
//! - どのケースも、番号が止まらない状態で終える。
//! - 欠番の区分は、台帳に適用すべき記録がある番号にも残る。その番号より前からの再適用は、同じ保存先では
//!   `Err` になる。

use super::confirm::{confirm_tail, confirmed};
use super::mark::{altered, appended, drain, expect_number, try_mark};
use super::{RETRIES, applied, connection, expect_applied, expect_lists, reapply};
use crate::contract::tombstone_ledger::{principal_actor, tag};
use crate::contract::{join_all, yield_once};
use crate::runner::CaseFuture;
use fandhe_auth_core::db_contract::{
    LedgerApplicationStore, LedgerChange, LedgerGaps, LedgerReapplyBatch, LedgerReapplyReport,
    LedgerRecord, LedgerSeq, NewLedgerEntry, StoreError, TombstoneLedger,
};
use std::future::Future;
use std::num::NonZeroU32;
use std::pin::Pin;

/// 欠番の 1 回の読み取りの件数（試験の値）。
const PAGE: u32 = 1_000;
/// 欠番の確定を繰り返す回数の上限（試験の値）。
const ROUNDS: usize = 100;

/// 読み取りから記録を隠す台帳。
pub(crate) struct Hidden<'a, S> {
    pub(crate) inner: &'a S,
    pub(crate) hidden: Vec<LedgerSeq>,
}

impl<S: TombstoneLedger> TombstoneLedger for Hidden<'_, S> {
    async fn append_ledger_entry(&self, entry: &NewLedgerEntry) -> Result<LedgerSeq, StoreError> {
        self.inner.append_ledger_entry(entry).await
    }

    async fn last_ledger_seq(&self) -> Result<Option<LedgerSeq>, StoreError> {
        self.inner.last_ledger_seq().await
    }

    async fn read_ledger_records_after(
        &self,
        after: Option<LedgerSeq>,
        limit: NonZeroU32,
    ) -> Result<Vec<LedgerRecord>, StoreError> {
        let mut records = self.inner.read_ledger_records_after(after, limit).await?;
        records.retain(|r| !self.hidden.contains(&r.seq()));
        Ok(records)
    }
}

/// 台帳を読み、`after` より後の欠番を確定して、尽きるまで済みにする。戻り値は確定した件数。
pub(crate) async fn settle<L: TombstoneLedger, S: LedgerApplicationStore>(
    ledger: &L,
    store: &S,
    mut after: Option<LedgerSeq>,
) -> Result<usize, String> {
    let limit = NonZeroU32::new(PAGE).ok_or("page size")?;
    let mut count = 0;
    for _ in 0..ROUNDS {
        let gaps = LedgerGaps::from_ledger(ledger, after, limit)
            .await
            .map_err(|_| "gaps: the ledger read was not confirmed".to_owned())?;
        let mut result = Err(StoreError::Retryable);
        for _ in 0..RETRIES {
            result = store.settle_ledger_gaps(&gaps).await;
            if result != Err(StoreError::Retryable) {
                break;
            }
        }
        result.map_err(|_| "gaps: settling failed".to_owned())?;
        count += gaps.numbers().len();
        if gaps.through() == after {
            return Ok(count);
        }
        after = gaps.through();
    }
    Err("gaps: the ledger did not end".to_owned())
}

/// 適用すべき記録を再適用に渡すと、`Retryable` でない誤りになる。
async fn expect_refused<S: LedgerApplicationStore>(
    store: &S,
    after: Option<LedgerSeq>,
    record: LedgerRecord,
    ctx: &str,
) -> Result<(), String> {
    let batch = LedgerReapplyBatch::new(after, vec![record])
        .ok_or_else(|| format!("{ctx}: the record is not after the read position"))?;
    for _ in 0..RETRIES {
        match store.reapply_ledger_records(&batch).await {
            Err(StoreError::Retryable) => {}
            Err(_) => return Ok(()),
            Ok(_) => return Err(format!("{ctx}: accepted")),
        }
    }
    Err(format!("{ctx}: reapply retries exhausted"))
}

/// 記録済みの番号と食い違う操作は `Retryable` でない誤りになる。
fn expect_conflict(result: Result<(), StoreError>, ctx: &str) -> Result<(), String> {
    match result {
        Err(StoreError::Retryable) => Err(format!("{ctx}: retries exhausted")),
        Err(_) => Ok(()),
        Ok(()) => Err(format!("{ctx}: accepted")),
    }
}

async fn settle_once<S: LedgerApplicationStore>(
    store: &S,
    gaps: &LedgerGaps,
) -> Result<(), StoreError> {
    let mut result = Err(StoreError::Retryable);
    for _ in 0..RETRIES {
        result = store.settle_ledger_gaps(gaps).await;
        if result != Err(StoreError::Retryable) {
            break;
        }
    }
    result
}

/// `seq` の 1 つ手前の番号。
fn before(seq: LedgerSeq) -> Option<LedgerSeq> {
    LedgerSeq::new(seq.get() - 1)
}

fn marks<const N: usize>() -> [LedgerChange; N] {
    std::array::from_fn(|_| LedgerChange::automatic_mark())
}

/// AUDB-70: 後ろに記録が無い番号は欠番にせず、後ろに記録が来た後は欠番を越えて進む。
/// 適用済みの番号を含む欠番は、何も書かずに拒む。
pub(super) fn gaps_after_confirmation<S: TombstoneLedger + LedgerApplicationStore>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let base = drain(store).await?;
        let [hidden] = appended(store, base, marks()).await?;
        let view = Hidden {
            inner: store,
            hidden: vec![hidden.seq()],
        };
        if settle(&view, store, base).await? != 0 {
            return Err("a number after the last record was confirmed".to_owned());
        }
        expect_number(store, base, "no record after the hidden one").await?;

        let [last] = appended(store, Some(hidden.seq()), marks()).await?;
        settle(&view, store, base).await?;
        expect_number(store, before(last.seq()), "after confirmation").await?;
        try_mark(store, &last)
            .await
            .map_err(|_| "the mark after the gap was refused".to_owned())?;
        expect_number(store, Some(last.seq()), "the mark after the gap").await?;
        settle(&view, store, base).await?;
        expect_number(store, Some(last.seq()), "settled again").await?;

        // 適用済みの番号と未記録の番号を、まとめて欠番にする。
        let after = Some(last.seq());
        let [done, fresh, tail] = appended(store, after, marks()).await?;
        try_mark(store, &done)
            .await
            .map_err(|_| "the mark before the conflict was refused".to_owned())?;
        let reached = applied(store).await?;
        let view = Hidden {
            inner: store,
            hidden: vec![done.seq(), fresh.seq()],
        };
        let limit = NonZeroU32::new(PAGE).ok_or("page size")?;
        let gaps = LedgerGaps::from_ledger(&view, after, limit)
            .await
            .map_err(|_| "gaps: the ledger read was not confirmed".to_owned())?;
        expect_conflict(
            settle_once(store, &gaps).await,
            "a gap over an applied record",
        )?;
        expect_number(store, reached, "refused gaps").await?;
        for record in [&done, &fresh] {
            try_mark(store, record)
                .await
                .map_err(|_| "a number of the refused gaps was written".to_owned())?;
        }
        settle(store, store, after).await?;
        try_mark(store, &tail)
            .await
            .map_err(|_| "the last mark was refused".to_owned())?;
        expect_number(store, Some(tail.seq()), "after the refused gaps").await
    })
}

/// AUDB-70: 欠番を済みにしても未適用の無効化は越えず、その再適用の後に末尾まで進む。
pub(super) fn gaps_never_cross<S: TombstoneLedger + LedgerApplicationStore>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let base = drain(store).await?;
        let id = connection(tag("gap-waits", base))?;
        let changes = [
            LedgerChange::automatic_mark(),
            LedgerChange::connection_disable(id),
            LedgerChange::automatic_mark(),
            LedgerChange::automatic_mark(),
        ];
        let [first, disable, second, last] = appended(store, base, changes).await?;
        let view = Hidden {
            inner: store,
            hidden: vec![first.seq(), second.seq()],
        };
        settle(&view, store, base).await?;
        let stopped = before(disable.seq());
        expect_number(store, stopped, "before the unapplied record").await?;

        let only = std::slice::from_ref(&disable);
        let report = reapply(store, stopped, only, "gaps").await?;
        if report.applied_seq() != before(last.seq()) {
            return Err("reapplying did not follow the settled gaps".to_owned());
        }
        expect_lists(&report, only, only, "gaps")?;
        try_mark(store, &last)
            .await
            .map_err(|_| "the last mark was refused".to_owned())?;
        expect_number(store, Some(last.seq()), "after the last mark").await
    })
}

/// AUDB-70: 欠番で済みにした番号に適用すべき記録が来たら、再適用も印も拒む。
///
/// 書き手の ID が無い記録でも拒む。
pub(super) fn gap_refuses_late_record<S: TombstoneLedger + LedgerApplicationStore>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let base = drain(store).await?;
        let [hidden, last] = appended(store, base, marks()).await?;
        let view = Hidden {
            inner: store,
            hidden: vec![hidden.seq()],
        };
        settle(&view, store, base).await?;
        try_mark(store, &last)
            .await
            .map_err(|_| "the mark after the gap was refused".to_owned())?;
        let reached = Some(last.seq());
        expect_number(store, reached, "after the gap").await?;

        let id = connection(tag("gap-late", base))?;
        for writer in [hidden.writer(), None] {
            let record = altered(
                &hidden,
                LedgerChange::connection_disable(id.clone()),
                Some(principal_actor()?),
                writer,
            );
            expect_refused(store, base, record, "late record").await?;
            expect_number(store, reached, "late record").await?;
        }
        if try_mark(store, &hidden).await.is_ok() {
            return Err("a late mark for a gap was accepted".to_owned());
        }
        expect_number(store, reached, "late mark").await
    })
}

/// 同時に出した片方の結果。欠番の記録は `None`、再適用は結果を持つ。
type Raced = Result<Option<LedgerReapplyReport>, StoreError>;

/// 欠番の記録か再適用を 1 回出す。
fn attempt<'a, S: LedgerApplicationStore>(
    store: &'a S,
    gaps: &'a LedgerGaps,
    batch: &'a LedgerReapplyBatch,
    settling: bool,
) -> Pin<Box<dyn Future<Output = Raced> + Send + 'a>> {
    if settling {
        Box::pin(async move { store.settle_ledger_gaps(gaps).await.map(|()| None) })
    } else {
        Box::pin(async move { store.reapply_ledger_records(batch).await.map(Some) })
    }
}

/// 同時に出し、`Retryable` が残る側は譲ってからやり直す。戻り値は (欠番の記録, 再適用)。
async fn race<S: LedgerApplicationStore>(
    store: &S,
    gaps: &LedgerGaps,
    batch: &LedgerReapplyBatch,
    settle_first: bool,
) -> Result<(Raced, Raced), String> {
    let order = [settle_first, !settle_first];
    let futures = order.map(|settling| attempt(store, gaps, batch, settling));
    let mut results = join_all(futures.into()).await;
    for _ in 0..RETRIES {
        for (result, settling) in results.iter_mut().zip(order) {
            if matches!(result, Err(StoreError::Retryable)) {
                yield_once().await;
                *result = attempt(store, gaps, batch, settling).await;
            }
        }
    }
    let [first, second] = <[Raced; 2]>::try_from(results).map_err(|_| "race: results")?;
    if [&first, &second]
        .iter()
        .any(|r| matches!(r, Err(StoreError::Retryable)))
    {
        return Err("race: retries exhausted".to_owned());
    }
    Ok(if settle_first {
        (first, second)
    } else {
        (second, first)
    })
}

/// AUDB-70: 同じ番号の欠番の記録と再適用を同時に出すと、成功は高々一方で、再適用の成功は効果を伴い、
/// 欠番の成功の後の再適用は拒まれて接続の状態も番号も変わらない。出す順は 2 通り。
pub(super) fn races_reapply<S: TombstoneLedger + LedgerApplicationStore>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for settle_first in [true, false] {
            let base = drain(store).await?;
            let id = connection(tag(&format!("gap-race-{settle_first}"), base))?;
            let enable = LedgerChange::connection_reenable(id.clone());
            let seed = appended(store, base, [enable]).await?;
            let report = reapply(store, base, &seed, "seed").await?;
            expect_applied(store, &report, &seed, "seed").await?;

            let after = applied(store).await?;
            let changes = [
                LedgerChange::connection_disable(id.clone()),
                LedgerChange::automatic_mark(),
            ];
            let [disable, _] = appended(store, after, changes).await?;
            let view = Hidden {
                inner: store,
                hidden: vec![disable.seq()],
            };
            let limit = NonZeroU32::new(PAGE).ok_or("page size")?;
            let gaps = LedgerGaps::from_ledger(&view, after, limit)
                .await
                .map_err(|_| "gaps: the ledger read was not confirmed".to_owned())?;
            let batch = LedgerReapplyBatch::new(after, vec![disable.clone()])
                .ok_or("race: the record is not after the read position")?;
            let (settled, reapplied) = race(store, &gaps, &batch, settle_first).await?;
            match (settled, reapplied) {
                (Ok(_), Ok(_)) => return Err("race: both succeeded".to_owned()),
                (_, Ok(report)) => {
                    let report = report.ok_or("race: report")?;
                    if !report.connections_to_disable().contains(&id) {
                        return Err("race: reapplying succeeded without its effect".to_owned());
                    }
                }
                (settled, Err(_)) => {
                    // 両方が拒まれたら何も書かれていないので、欠番の記録だけは成功する。
                    if settled.is_err() {
                        settle_once(store, &gaps)
                            .await
                            .map_err(|_| "race: nothing succeeded".to_owned())?;
                    }
                    let reached = applied(store).await?;
                    expect_refused(store, after, disable.clone(), "race: after settling").await?;
                    let state = reapply(store, base, &seed, "race state").await?;
                    if !state.connections_to_reenable().contains(&id) {
                        return Err("race: a refused record changed the state".to_owned());
                    }
                    expect_number(store, reached, "race: after settling").await?;
                }
            }
        }
        drain(store).await?;
        Ok(())
    })
}

/// AUDB-70: 欠番を済みにしても、確かめた番号は変わらない。
pub(super) fn keeps_confirmed<S: TombstoneLedger + LedgerApplicationStore>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        drain(store).await?;
        let previous = confirm_tail(store).await?;
        let base = applied(store).await?;
        let [hidden, last] = appended(store, base, marks()).await?;
        let view = Hidden {
            inner: store,
            hidden: vec![hidden.seq()],
        };
        try_mark(store, &last)
            .await
            .map_err(|_| "the mark after the gap was refused".to_owned())?;
        settle(&view, store, base).await?;
        expect_number(store, Some(last.seq()), "settled").await?;
        if confirmed(store).await? != Some(previous) {
            return Err("settling moved the confirmed seq".to_owned());
        }
        Ok(())
    })
}

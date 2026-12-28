//! 欠番と「適用しない」記録のケース（`AUDB-70`。ケース表は親の module）。
//!
//! - 欠番と actor の無い記録は、台帳の読み取りを差し替える [`Altered`] で作る（台帳の行は変えない）。
//!   元から飛び番になる台帳でも成り立つように、期待値は読み戻した番号から作る。
//! - どのケースも、番号が止まらない状態で終える。
//! - 欠番・「適用しない」の区分は、台帳に適用すべき記録がある番号にも残る。その番号より前からの再適用は、
//!   同じ保存先では `Err` になる。

use super::mark::{altered, appended, drain, expect_number, try_mark};
use super::{RETRIES, applied, connection, expect_applied, expect_lists, reapply};
use crate::contract::tombstone_ledger::{principal_actor, tag};
use crate::runner::CaseFuture;
use fandhe_auth_core::db_contract::{
    DeclinedLedgerEntry, LedgerApplicationStore, LedgerChange, LedgerGaps, LedgerOperatorId,
    LedgerReapplyBatch, LedgerRecord, LedgerSeq, LedgerWriterId, NewLedgerEntry, StoreError,
    TombstoneLedger,
};
use std::num::NonZeroU32;

/// 欠番の 1 回の読み取りの件数（試験の値）。
const PAGE: u32 = 1_000;
/// 欠番の確定を繰り返す回数の上限（試験の値）。
const ROUNDS: usize = 100;

/// 読み取りから記録を隠すか、actor を外して返す台帳。
struct Altered<'a, S> {
    inner: &'a S,
    hidden: Vec<LedgerSeq>,
    stripped: Option<LedgerSeq>,
    /// actor を外した記録の書き手を差し替える。`None` は元のまま。
    rewritten: Option<LedgerWriterId>,
}

impl<S: TombstoneLedger> TombstoneLedger for Altered<'_, S> {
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
        let records = self.inner.read_ledger_records_after(after, limit).await?;
        Ok(records
            .into_iter()
            .filter(|r| !self.hidden.contains(&r.seq()))
            .map(|r| {
                if Some(r.seq()) == self.stripped {
                    let writer = self.rewritten.or(r.writer());
                    altered(&r, change_of(&r), None, writer)
                } else {
                    r
                }
            })
            .collect())
    }
}

/// actor だけを外した記録。
fn without_actor(record: &LedgerRecord) -> LedgerRecord {
    let change = change_of(record);
    altered(record, change, None, record.writer())
}

/// 対象だけを引き継ぐ変更。種類は保たない（Connection の対象は無効化、ほかは自動の印）。
fn change_of(record: &LedgerRecord) -> LedgerChange {
    use fandhe_auth_core::db_contract::LedgerTarget;
    match record.target() {
        LedgerTarget::Connection(id) => LedgerChange::connection_disable(id.clone()),
        _ => LedgerChange::automatic_mark(),
    }
}

/// 台帳を読み、`after` より後の欠番を確定して、尽きるまで済みにする。戻り値は確定した件数。
async fn settle<L: TombstoneLedger, S: LedgerApplicationStore>(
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

async fn confirm<L: TombstoneLedger>(
    ledger: &L,
    seq: LedgerSeq,
) -> Result<Option<DeclinedLedgerEntry>, String> {
    let operator = LedgerOperatorId::new(b"audb70-operator".to_vec()).ok_or("operator id")?;
    DeclinedLedgerEntry::from_ledger(ledger, seq, operator, 1)
        .await
        .map_err(|_| "declined: the ledger read was not confirmed".to_owned())
}

async fn decline<S: LedgerApplicationStore>(
    store: &S,
    entry: &DeclinedLedgerEntry,
) -> Result<(), String> {
    decline_once(store, entry)
        .await
        .map_err(|_| "declined: recording failed".to_owned())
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

async fn decline_once<S: LedgerApplicationStore>(
    store: &S,
    entry: &DeclinedLedgerEntry,
) -> Result<(), StoreError> {
    let mut result = Err(StoreError::Retryable);
    for _ in 0..RETRIES {
        result = store.decline_ledger_entry(entry).await;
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
        let view = Altered {
            inner: store,
            hidden: vec![hidden.seq()],
            stripped: None,
            rewritten: None,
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
        let view = Altered {
            inner: store,
            hidden: vec![done.seq(), fresh.seq()],
            stripped: None,
            rewritten: None,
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
        let view = Altered {
            inner: store,
            hidden: vec![first.seq(), second.seq()],
            stripped: None,
            rewritten: None,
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
        let view = Altered {
            inner: store,
            hidden: vec![hidden.seq()],
            stripped: None,
            rewritten: None,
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

/// AUDB-70: actor の無い記録は「適用しない」と記録するまで越えず、記録しても状態を変えず、未適用は越えない。
/// 適用済みの番号と、別の書き手で記録済みの番号は拒む。
pub(super) fn declined_only_after_confirmation<S: TombstoneLedger + LedgerApplicationStore>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let base = drain(store).await?;
        let name = tag("declined", base);
        let id = connection(name.clone())?;
        let seed = appended(store, base, [LedgerChange::connection_reenable(id.clone())]).await?;
        let report = reapply(store, base, &seed, "seed").await?;
        expect_applied(store, &report, &seed, "seed").await?;

        // 手前が適用済みの記録。
        let after = applied(store).await?;
        let changes = [
            LedgerChange::connection_disable(id),
            LedgerChange::automatic_mark(),
        ];
        let [target, mark] = appended(store, after, changes).await?;
        let view = Altered {
            inner: store,
            hidden: Vec::new(),
            stripped: Some(target.seq()),
            rewritten: None,
        };
        settle(store, store, after).await?;
        let stopped = before(target.seq());
        let records = [without_actor(&target), mark.clone()];
        let report = reapply(store, stopped, &records, "before declining").await?;
        if report.halted_at_skipped() != Some(target.seq()) {
            return Err("the record without an actor was not skipped".to_owned());
        }
        try_mark(store, &mark)
            .await
            .map_err(|_| "the mark was refused".to_owned())?;
        expect_number(store, stopped, "before declining").await?;
        if confirm(store, target.seq()).await?.is_some() {
            return Err("a record with a human actor was declinable".to_owned());
        }
        let entry = confirm(&view, target.seq())
            .await?
            .ok_or("the record without an actor was not declinable")?;
        for ctx in ["declined", "declined again"] {
            decline(store, &entry).await?;
            expect_number(store, Some(mark.seq()), ctx).await?;
        }
        let [seeded] = &seed;
        let other = Some(LedgerWriterId::new([0x62; 16]));
        for (seq, rewritten, ctx) in [
            (seeded.seq(), None, "declining an applied record"),
            (target.seq(), other, "declining by another writer"),
        ] {
            let view = Altered {
                inner: store,
                hidden: Vec::new(),
                stripped: Some(seq),
                rewritten,
            };
            let conflicting = confirm(&view, seq)
                .await?
                .ok_or("the record without an actor was not declinable")?;
            expect_conflict(decline_once(store, &conflicting).await, ctx)?;
            expect_number(store, Some(mark.seq()), ctx).await?;
        }
        // 拒んだ後も、区分と書き手は元のまま。
        decline(store, &entry).await?;
        let state = reapply(store, base, &seed, "state").await?;
        expect_applied(store, &state, &seed, "state").await?;
        expect_lists(&state, &seed, &seed, "state")?;

        // 手前に未適用が残る記録。
        let after = applied(store).await?;
        let changes = [
            LedgerChange::connection_disable(connection(format!("{name}-waiting"))?),
            LedgerChange::connection_disable(connection(format!("{name}-skipped"))?),
            LedgerChange::automatic_mark(),
        ];
        let [waiting, target, mark] = appended(store, after, changes).await?;
        let view = Altered {
            inner: store,
            hidden: Vec::new(),
            stripped: Some(target.seq()),
            rewritten: None,
        };
        settle(store, store, after).await?;
        let stopped = before(waiting.seq());
        let entry = confirm(&view, target.seq())
            .await?
            .ok_or("the record without an actor was not declinable")?;
        decline(store, &entry).await?;
        expect_number(store, stopped, "declined behind an unapplied record").await?;
        let records = [waiting.clone(), without_actor(&target), mark.clone()];
        let report = reapply(store, stopped, &records, "declined").await?;
        if !report.skipped_without_actor().contains(&target.seq()) {
            return Err("the declined record was not reported as skipped".to_owned());
        }
        decline(store, &entry).await?;
        expect_number(store, Some(mark.seq()), "declined after reapplying").await
    })
}

/// AUDB-70: 「適用しない」とした番号に適用すべき記録が来たら、再適用も印も拒む。
pub(super) fn declined_refuses_applicable<S: TombstoneLedger + LedgerApplicationStore>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let base = drain(store).await?;
        let [target] = appended(store, base, marks()).await?;
        let view = Altered {
            inner: store,
            hidden: Vec::new(),
            stripped: Some(target.seq()),
            rewritten: None,
        };
        settle(store, store, base).await?;
        let entry = confirm(&view, target.seq())
            .await?
            .ok_or("the record without an actor was not declinable")?;
        decline(store, &entry).await?;
        let reached = Some(target.seq());
        expect_number(store, reached, "declined").await?;

        let id = connection(tag("declined-late", base))?;
        let other_writer = Some(LedgerWriterId::new([0x62; 16]));
        for writer in [target.writer(), other_writer] {
            let record = altered(
                &target,
                LedgerChange::connection_disable(id.clone()),
                Some(principal_actor()?),
                writer,
            );
            expect_refused(store, base, record, "applicable record").await?;
            expect_number(store, reached, "applicable record").await?;
        }
        if try_mark(store, &target).await.is_ok() {
            return Err("a mark for a declined number was accepted".to_owned());
        }
        expect_number(store, reached, "mark for a declined number").await
    })
}

//! 欠番を済みと数えるケース（`AUDB-70`。ケース表は親の module）。
//!
//! - 欠番は、台帳の読み取りから記録を隠す [`Hidden`] で作る（台帳の行は変えない）。
//!   元から飛び番になる台帳でも成り立つように、期待値は読み戻した番号から作る。
//! - どのケースも、番号が止まらない状態で終える。
//! - 欠番の区分は、台帳に適用すべき記録がある番号にも残る。その番号より前からの再適用は、同じ保存先では
//!   `Err` になる。

use super::confirm::{confirm_tail, confirmed};
use super::mark::{altered, appended, drain, expect_number, try_mark};
use super::{RETRIES, applied, connection, expect_applied, expect_lists, reapply, rows};
use crate::contract::tombstone_ledger::{principal_actor, tag};
use crate::contract::{join_all, yield_once};
use crate::runner::CaseFuture;
use fandhe_auth_core::db_contract::{
    LedgerApplicationStore, LedgerApplyError, LedgerChange, LedgerGapSettlement, LedgerGaps,
    LedgerHead, LedgerOperatorId, LedgerPage, LedgerReapplyReport, LedgerReceipt, LedgerRecord,
    LedgerSeq, NewLedgerEntry, StoreError, TombstoneLedger,
};
use std::future::Future;
use std::num::NonZeroU32;
use std::pin::Pin;

/// 欠番の 1 回の読み取りの件数（試験の値）。
const PAGE: u32 = 1_000;
/// 欠番の確定を繰り返す回数の上限（試験の値）。
const ROUNDS: usize = 100;
/// 担当の番号と時刻（試験の値）。
const OPERATOR: u8 = 1;
const AT: i64 = 1;

/// 運用担当が番号を見て確かめた役。試験なので、欠番の番号をそのまま見せた番号にする。
pub(crate) fn approved(
    gaps: LedgerGaps,
    operator: u8,
    at_ms: i64,
) -> Result<LedgerGapSettlement, String> {
    let (ledger, shown) = (gaps.ledger(), gaps.numbers().to_vec());
    LedgerOperatorId::new(vec![operator])
        .and_then(|operator| LedgerGapSettlement::new(gaps, ledger, &shown, operator, at_ms))
        .ok_or_else(|| "gaps: the settlement was not confirmed".to_owned())
}

/// 読み取りから記録を隠す台帳。
pub(crate) struct Hidden<'a, S> {
    pub(crate) inner: &'a S,
    pub(crate) hidden: Vec<LedgerSeq>,
}

impl<S: TombstoneLedger> TombstoneLedger for Hidden<'_, S> {
    async fn append_ledger_entry(
        &self,
        entry: &NewLedgerEntry,
    ) -> Result<LedgerReceipt, StoreError> {
        self.inner.append_ledger_entry(entry).await
    }

    async fn ledger_head(&self) -> Result<LedgerHead, StoreError> {
        self.inner.ledger_head().await
    }

    async fn read_ledger_records_after(
        &self,
        after: Option<LedgerSeq>,
        limit: NonZeroU32,
    ) -> Result<LedgerPage, StoreError> {
        let read = self.inner.read_ledger_records_after(after, limit).await?;
        let id = read.ledger();
        let mut records = read.into_records();
        records.retain(|r| !self.hidden.contains(&r.seq()));
        Ok(LedgerPage::new(id, records))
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
        rows::prepare_ledger_id(ledger, store).await?;
        let (numbers, through) = (gaps.numbers().len(), gaps.through());
        let settlement = approved(gaps, OPERATOR, AT)?;
        let mut result = Err(LedgerApplyError::Store(StoreError::Retryable));
        for _ in 0..RETRIES {
            result = store.settle_ledger_gaps(&settlement).await;
            if result != Err(LedgerApplyError::Store(StoreError::Retryable)) {
                break;
            }
        }
        result.map_err(|_| "gaps: settling failed".to_owned())?;
        count += numbers;
        if through == after {
            return Ok(count);
        }
        after = through;
    }
    Err("gaps: the ledger did not end".to_owned())
}

/// 適用すべき記録を再適用に渡すと、`Retryable` でない誤りになる。
async fn expect_refused<S: TombstoneLedger + LedgerApplicationStore>(
    store: &S,
    after: Option<LedgerSeq>,
    records: Vec<LedgerRecord>,
    ctx: &str,
) -> Result<(), String> {
    let id = rows::prepare_ledger_id(store, store).await?;
    let batch = rows::batch_of(id, after, &records)
        .await
        .ok_or_else(|| format!("{ctx}: the record is not after the read position"))?;
    for _ in 0..RETRIES {
        match store.reapply_ledger_records(&batch).await {
            Err(LedgerApplyError::Store(StoreError::Retryable)) => {}
            Err(LedgerApplyError::Store(_)) => return Ok(()),
            // 台帳の ID の拒否は、記録の食い違いの拒否に数えない。
            Err(_) => return Err(format!("{ctx}: refused for the ledger id")),
            Ok(_) => return Err(format!("{ctx}: accepted")),
        }
    }
    Err(format!("{ctx}: reapply retries exhausted"))
}

/// 記録済みの番号と食い違う操作は `Retryable` でない誤りになる。
fn expect_conflict(result: Result<(), LedgerApplyError>, ctx: &str) -> Result<(), String> {
    match result {
        Err(LedgerApplyError::Store(StoreError::Retryable)) => {
            Err(format!("{ctx}: retries exhausted"))
        }
        Err(LedgerApplyError::Store(_)) => Ok(()),
        Err(_) => Err(format!("{ctx}: refused for the ledger id")),
        Ok(()) => Err(format!("{ctx}: accepted")),
    }
}

pub(crate) async fn settle_once<S: LedgerApplicationStore>(
    store: &S,
    gaps: &LedgerGapSettlement,
) -> Result<(), LedgerApplyError> {
    let mut result = Err(LedgerApplyError::Store(StoreError::Retryable));
    for _ in 0..RETRIES {
        result = store.settle_ledger_gaps(gaps).await;
        if result != Err(LedgerApplyError::Store(StoreError::Retryable)) {
            break;
        }
    }
    result
}

/// 同時に出す 2 つの操作の誤りの型を合わせる。台帳の ID は先に登録するので、ID の拒否は成否不明として扱う
/// （どちらの枝も、その後の状態と番号を確かめる）。
pub(crate) fn as_store<R>(result: Result<R, LedgerApplyError>) -> Result<R, StoreError> {
    result.map_err(|e| match e {
        LedgerApplyError::Store(e) => e,
        _ => StoreError::Unknown,
    })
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

        // 適用済みの番号を、前後の未記録の番号とまとめて欠番にする。後ろで食い違っても手前を残さない。
        let previous = lag_confirmed(store).await?;
        let after = applied(store).await?;
        let [fresh, done, rest, tail] = appended(store, after, marks()).await?;
        try_mark(store, &done)
            .await
            .map_err(|_| "the mark before the conflict was refused".to_owned())?;
        let reached = applied(store).await?;
        let view = Hidden {
            inner: store,
            hidden: vec![fresh.seq(), done.seq(), rest.seq()],
        };
        let limit = NonZeroU32::new(PAGE).ok_or("page size")?;
        let gaps = LedgerGaps::from_ledger(&view, after, limit)
            .await
            .map_err(|_| "gaps: the ledger read was not confirmed".to_owned())?;
        let gaps = approved(gaps, OPERATOR, AT)?;
        expect_conflict(
            settle_once(store, &gaps).await,
            "a gap over an applied record",
        )?;
        expect_number(store, reached, "refused gaps").await?;
        if confirmed(store).await? != Some(previous) {
            return Err("refused gaps moved the confirmed seq".to_owned());
        }
        for record in [&fresh, &done, &rest] {
            try_mark(store, record)
                .await
                .map_err(|_| "a number of the refused gaps was written".to_owned())?;
        }
        settle(store, store, after).await?;
        try_mark(store, &tail)
            .await
            .map_err(|_| "the last mark was refused".to_owned())?;
        expect_number(store, Some(tail.seq()), "after the refused gaps").await?;
        // 全部が適用済みの番号以下になった後も、同じ欠番は食い違いで拒む。
        expect_conflict(
            settle_once(store, &gaps).await,
            "a gap over applied numbers below the number",
        )?;
        expect_number(store, Some(tail.seq()), "refused below the number").await?;
        if confirmed(store).await? != Some(previous) {
            return Err("refused gaps moved the confirmed seq".to_owned());
        }
        Ok(())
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

/// AUDB-70: 欠番で済みにした番号に適用すべき記録が来たら、再適用も印も拒み、同じ並びの前後の記録も
/// 書かない。番号と確かめた番号も変えない。欠番が適用済みの番号より後ろにある間と、番号が越えた後の
/// 両方で確かめる。
///
/// 書き手の ID が無い記録でも拒む。
pub(super) fn gap_refuses_late_record<S: TombstoneLedger + LedgerApplicationStore>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        drain(store).await?;
        let previous = lag_confirmed(store).await?;
        let id = connection(tag("gap-late", applied(store).await?))?;
        let enable = LedgerChange::connection_reenable(id.clone());
        let seed_after = applied(store).await?;
        let seed = appended(store, seed_after, [enable]).await?;
        let report = reapply(store, seed_after, &seed, "seed").await?;
        expect_applied(store, &report, &seed, "seed").await?;

        let after = applied(store).await?;
        let changes = [
            LedgerChange::connection_disable(id.clone()),
            LedgerChange::automatic_mark(),
            LedgerChange::automatic_mark(),
        ];
        let [disable, hidden, tail] = appended(store, after, changes).await?;
        let view = Hidden {
            inner: store,
            hidden: vec![hidden.seq()],
        };
        settle(&view, store, after).await?;
        let stopped = before(disable.seq());
        expect_number(store, stopped, "after the gap").await?;

        for writer in [hidden.writer(), None] {
            let record = altered(
                &hidden,
                LedgerChange::connection_disable(id.clone()),
                Some(principal_actor()?),
                writer,
            );
            let around = vec![disable.clone(), record.clone(), tail.clone()];
            expect_refused(store, after, around, "late record between others").await?;
            expect_refused(store, after, vec![record], "late record").await?;
            expect_number(store, stopped, "late record").await?;
        }
        let around = vec![disable.clone(), hidden.clone(), tail.clone()];
        expect_refused(store, after, around, "late mark between others").await?;
        if try_mark(store, &hidden).await.is_ok() {
            return Err("a late mark for a gap was accepted".to_owned());
        }
        // 再適用し直すと番号が続きまで進むので、手前の行が残っていればここで番号も動く。
        let state = reapply(store, seed_after, &seed, "late state").await?;
        if !state.connections_to_reenable().contains(&id) {
            return Err("a refused batch changed the state".to_owned());
        }
        expect_number(store, stopped, "late state").await?;
        if confirmed(store).await? != Some(previous) {
            return Err("a refused record moved the confirmed seq".to_owned());
        }
        let only = std::slice::from_ref(&disable);
        let report = reapply(store, after, only, "after refusing").await?;
        if !report.connections_to_disable().contains(&id) {
            return Err("the record before the gap was left as applied".to_owned());
        }
        expect_number(store, before(tail.seq()), "after refusing").await?;
        try_mark(store, &tail)
            .await
            .map_err(|_| "the last mark was refused".to_owned())?;
        let reached = Some(tail.seq());
        expect_number(store, reached, "after the last mark").await?;

        // 欠番が適用済みの番号以下になった後も、後から来た記録は拒む。
        for writer in [hidden.writer(), None] {
            let change = LedgerChange::connection_reenable(id.clone());
            let late = altered(&hidden, change, Some(principal_actor()?), writer);
            expect_refused(store, after, vec![late], "late record below the number").await?;
        }
        let late = vec![hidden.clone()];
        expect_refused(store, after, late, "late mark below the number").await?;
        if try_mark(store, &hidden).await.is_ok() {
            return Err("a late mark below the number was accepted".to_owned());
        }
        let report = reapply(store, after, only, "refused below the number").await?;
        if !report.connections_to_disable().contains(&id) {
            return Err("a refused record below the number changed the state".to_owned());
        }
        expect_number(store, reached, "refused below the number").await?;
        if confirmed(store).await? != Some(previous) {
            return Err("a refused record below the number moved the confirmed seq".to_owned());
        }
        Ok(())
    })
}

/// 同時に出した片方の操作。
pub(crate) type Attempt<'a, R> = Pin<Box<dyn Future<Output = Result<R, StoreError>> + Send + 'a>>;

/// 欠番の記録（`attempt(true)`）と相手（`attempt(false)`）を同時に出し、`Retryable` が残る側は譲ってから
/// やり直す。勝つ側は決めない。戻り値は (欠番の記録, 相手)。
pub(crate) async fn race<'a, R: Send + 'a>(
    attempt: impl Fn(bool) -> Attempt<'a, R>,
    settle_first: bool,
) -> Result<(Result<R, StoreError>, Result<R, StoreError>), String> {
    let order = [settle_first, !settle_first];
    let mut results = join_all(order.map(&attempt).into()).await;
    for _ in 0..RETRIES {
        for (result, settling) in results.iter_mut().zip(order) {
            if matches!(result, Err(StoreError::Retryable)) {
                yield_once().await;
                *result = attempt(settling).await;
            }
        }
    }
    let mut results = results.into_iter();
    let (Some(first), Some(second)) = (results.next(), results.next()) else {
        return Err("race: results".to_owned());
    };
    if matches!(first, Err(StoreError::Retryable)) || matches!(second, Err(StoreError::Retryable)) {
        return Err("race: retries exhausted".to_owned());
    }
    Ok(if settle_first {
        (first, second)
    } else {
        (second, first)
    })
}

/// AUDB-70: 同じ番号の欠番の記録と再適用を同時に出すと、成功は高々一方で、再適用の成功は効果を伴って
/// 番号を欠番として残さず、欠番の成功の後の再適用は拒まれて接続の状態も番号も変わらない。出す順は 2 通り。
/// 実際の DB では重なりが確率的で、合格は重なりの証明にならない。
pub(super) fn races_reapply<S: TombstoneLedger + LedgerApplicationStore>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for settle_first in [true, false] {
            let base = drain(store).await?;
            let id = connection(tag(&format!("gap-race-{settle_first}"), base))?;
            // 欠番と重なる番号も接続の無効化にし、拒んだ操作がその番号の効果を残せば見えるようにする。
            let other = connection(tag(&format!("gap-race-other-{settle_first}"), base))?;
            let enables = [&id, &other].map(|c| LedgerChange::connection_reenable(c.clone()));
            let seed = appended(store, base, enables).await?;
            let report = reapply(store, base, &seed, "seed").await?;
            expect_applied(store, &report, &seed, "seed").await?;

            let previous = lag_confirmed(store).await?;

            let after = applied(store).await?;
            let changes = [
                LedgerChange::connection_disable(id.clone()),
                LedgerChange::connection_disable(other.clone()),
                LedgerChange::automatic_mark(),
            ];
            let [disable, target, mark] = appended(store, after, changes).await?;
            let gaps = gaps_hiding(store, after, &[target.seq()]).await?;
            let records = [disable.clone(), target.clone(), mark.clone()];
            let ledger = rows::prepare_ledger_id(store, store).await?;
            let batch = rows::batch_of(ledger, after, &records)
                .await
                .ok_or("race: the records are not after the read position")?;
            let attempt = |settling| -> Attempt<'_, Option<LedgerReapplyReport>> {
                let (gaps, batch) = (&gaps, &batch);
                if settling {
                    Box::pin(async move {
                        as_store(store.settle_ledger_gaps(gaps).await).map(|()| None)
                    })
                } else {
                    Box::pin(async move {
                        as_store(store.reapply_ledger_records(batch).await).map(Some)
                    })
                }
            };
            let (settled, reapplied) = race(attempt, settle_first).await?;
            match (settled, reapplied) {
                (Ok(_), Ok(_)) => return Err("race: both succeeded".to_owned()),
                (_, Ok(report)) => {
                    let report = report.ok_or("race: report")?;
                    let off = report.connections_to_disable();
                    if !off.contains(&id) || !off.contains(&other) {
                        return Err("race: reapplying succeeded without its effect".to_owned());
                    }
                    expect_applied(store, &report, &records, "race").await?;
                    expect_number(store, Some(mark.seq()), "race: reapplied").await?;
                    let again = reapply(store, after, &records, "race again").await?;
                    let off = again.connections_to_disable();
                    if !off.contains(&id) || !off.contains(&other) {
                        return Err("race: the applied number was left as a gap".to_owned());
                    }
                }
                (settled, Err(_)) => {
                    // 両方が拒まれたら何も書かれていないので、欠番の記録だけは成功する。
                    if settled.is_err() {
                        settle_once(store, &gaps)
                            .await
                            .map_err(|_| "race: nothing succeeded".to_owned())?;
                    }
                    let reached = before(disable.seq());
                    expect_number(store, reached, "race: settled").await?;
                    expect_refused(store, after, records.to_vec(), "race: after settling").await?;
                    let state = reapply(store, base, &seed, "race state").await?;
                    let on = state.connections_to_reenable();
                    if !on.contains(&id) || !on.contains(&other) {
                        return Err("race: a refused batch changed the state".to_owned());
                    }
                    expect_number(store, reached, "race: after refusing").await?;
                    // 次の順の回に欠番の番号を残さないよう、手前の記録を適用して番号を越えさせる。
                    let only = std::slice::from_ref(&disable);
                    let report = reapply(store, after, only, "race: the record before").await?;
                    if !report.connections_to_disable().contains(&id) {
                        return Err(
                            "race: the record before the gap was left as applied".to_owned()
                        );
                    }
                    expect_number(store, before(mark.seq()), "race: the record before").await?;
                }
            }
            if confirmed(store).await? != Some(previous) {
                return Err("race: the confirmed seq moved".to_owned());
            }
        }
        drain(store).await?;
        Ok(())
    })
}

/// AUDB-70: 同じ番号の欠番の記録と印を同時に出すと、成功は高々一方で、印の成功は番号を欠番として
/// 残さず（手前が未適用なので番号は進まない）、欠番の成功の後の印は拒まれて番号も確かめた番号も変わらない。出す順は 2 通り。
/// 実際の DB では重なりが確率的で、合格は重なりの証明にならない。
pub(super) fn races_mark<S: TombstoneLedger + LedgerApplicationStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for settle_first in [true, false] {
            drain(store).await?;
            let previous = lag_confirmed(store).await?;
            let after = applied(store).await?;
            // 欠番の 3 件のうち真ん中だけが印と重なる。前後の番号の行が残れば後の適用が拒まれる。
            let [front, target, back, tail] = appended(store, after, marks()).await?;
            let hidden = [front.seq(), target.seq(), back.seq()];
            let gaps = gaps_hiding(store, after, &hidden).await?;
            let attempt = |settling| -> Attempt<'_, ()> {
                let (gaps, target) = (&gaps, &target);
                if settling {
                    Box::pin(async move { as_store(store.settle_ledger_gaps(gaps).await) })
                } else {
                    Box::pin(async move { as_store(store.apply_ledger_mark(target).await) })
                }
            };
            let (settled, marked) = race(attempt, settle_first).await?;
            let records = [front.clone(), target.clone(), back.clone()];
            match (settled, marked) {
                (Ok(()), Ok(())) => return Err("race: both succeeded".to_owned()),
                (_, Ok(())) => {
                    // 手前の番号は未適用なので、番号は進まない。
                    expect_number(store, after, "race: marked").await?;
                    let report = reapply(store, after, &records, "race: after the mark").await?;
                    expect_applied(store, &report, &records, "race: after the mark").await?;
                }
                (settled, Err(_)) => {
                    if settled.is_err() {
                        settle_once(store, &gaps)
                            .await
                            .map_err(|_| "race: nothing succeeded".to_owned())?;
                    }
                    let reached = before(tail.seq());
                    expect_number(store, reached, "race: settled").await?;
                    if try_mark(store, &target).await.is_ok() {
                        return Err("race: a mark for a gap was accepted".to_owned());
                    }
                    expect_number(store, reached, "race: after refusing").await?;
                }
            }
            if confirmed(store).await? != Some(previous) {
                return Err("race: the confirmed seq moved".to_owned());
            }
        }
        drain(store).await?;
        Ok(())
    })
}

/// 末尾まで確かめた後に印を 1 件適用し、確かめた番号を適用済みの番号より小さくする。拒まれた操作が
/// 確かめた番号を動かせば見える状態にする。戻り値は確かめた番号。
pub(in crate::contract) async fn lag_confirmed<S: TombstoneLedger + LedgerApplicationStore>(
    store: &S,
) -> Result<LedgerSeq, String> {
    let previous = confirm_tail(store).await?;
    let after = applied(store).await?;
    appended(store, after, marks::<1>()).await?;
    drain(store).await?;
    Ok(previous)
}

/// `hidden` を読み取りから隠して、`after` より後の欠番を確定する。
pub(crate) async fn gaps_hiding<S: TombstoneLedger + LedgerApplicationStore>(
    store: &S,
    after: Option<LedgerSeq>,
    hidden: &[LedgerSeq],
) -> Result<LedgerGapSettlement, String> {
    rows::prepare_ledger_id(store, store).await?;
    let view = Hidden {
        inner: store,
        hidden: hidden.to_vec(),
    };
    let limit = NonZeroU32::new(PAGE).ok_or("page size")?;
    let gaps = LedgerGaps::from_ledger(&view, after, limit)
        .await
        .map_err(|_| "gaps: the ledger read was not confirmed".to_owned())?;
    approved(gaps, OPERATOR, AT)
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

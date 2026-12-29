//! 再適用を 2 回続けて・同時に出すケース（`AUDB-68` の (d)・`ORST-5`・`ORST-10`。ケース表は親の module）。
//!
//! 適用済みの番号・再適用の報告・接続の一覧で見る（本人・資格情報・鍵の状態は [`crate::contract::ledger_effects`]）。
//! 番号の絶対値と連続は期待に置かない（欠番を許す。`D-2026-10-30-3`）。

use super::mark::drain;
use super::{applied, connection, connection_states, expect_applied, expect_lists, reapply};
use crate::contract::join_all;
use crate::contract::tombstone_ledger::{
    all_changes, append, entry, last, principal_actor, read_rest, tag,
};
use crate::runner::CaseFuture;
use fandhe_auth_core::db_contract::{
    LedgerActor, LedgerApplicationStore, LedgerChange, LedgerReapplyReport, LedgerRecord,
    LedgerSeq, PrincipalId, TombstoneLedger,
};
use fandhe_auth_core::external_login::ConnectionId;
use std::future::Future;
use std::pin::Pin;

/// 同時の間に適用済みの番号を読む回数（試験の値）。
const WATCHES: usize = 16;

/// 追記した記録。`head` 件までの前半は、どの接続も 1 件目を含み、状態が変わる前で終わる。
struct Seeded {
    base: Option<LedgerSeq>,
    all: Vec<LedgerRecord>,
    head: usize,
}

impl Seeded {
    fn head(&self) -> Result<&[LedgerRecord], String> {
        self.all
            .get(..self.head)
            .ok_or_else(|| "the appended records were not read back".to_owned())
    }

    fn end(&self) -> Option<LedgerSeq> {
        self.all.last().map(LedgerRecord::seq)
    }
}

/// 対象の ID の型がある 10 種類、途中で状態が変わる接続 2 つと本人の停止・再開、最後に自動の印。
async fn seed<S: TombstoneLedger + LedgerApplicationStore>(
    store: &S,
    case: &str,
) -> Result<Seeded, String> {
    let base = drain(store).await?;
    let tag = tag(case, base);
    let off_on = connection(format!("{tag}-off-on"))?;
    let on_off = connection(format!("{tag}-on-off"))?;
    let principal = PrincipalId::new(format!("{tag}-again").into_bytes()).ok_or("principal id")?;

    let mut changes = all_changes(&tag)?;
    changes.push(LedgerChange::connection_disable(off_on.clone()));
    changes.push(LedgerChange::connection_reenable(on_off.clone()));
    changes.push(LedgerChange::principal_suspension(principal.clone()));
    let head = changes.len();
    changes.push(LedgerChange::connection_reenable(off_on));
    changes.push(LedgerChange::connection_disable(on_off));
    changes.push(LedgerChange::principal_reactivation(principal));
    changes.push(LedgerChange::automatic_mark());

    let person = principal_actor()?;
    let appended = changes.len();
    for (change, at_ms) in changes.into_iter().zip(1_i64..) {
        let actor = if change == LedgerChange::automatic_mark() {
            LedgerActor::AutomaticMark
        } else {
            person.clone()
        };
        append(store, &entry(change, actor, at_ms)?).await?;
    }
    let all = read_rest(store, base).await?;
    if all.len() != appended || last(store).await? != all.last().map(LedgerRecord::seq) {
        return Err("the appended records were not read back".to_owned());
    }
    Ok(Seeded { base, all, head })
}

fn expect_no_skip(report: &LedgerReapplyReport, ctx: &str) -> Result<(), String> {
    if report.halted_at_skipped().is_some() || !report.skipped_without_actor().is_empty() {
        return Err(format!("{ctx}: a record was skipped"));
    }
    Ok(())
}

/// `records` の接続が 2 つの一覧を合わせてちょうど 1 回現れる。どちらの側かは問わない。
fn expect_listed_once(
    report: &LedgerReapplyReport,
    records: &[LedgerRecord],
    ctx: &str,
) -> Result<(), String> {
    let members = connection_states(records);
    let listed: Vec<&ConnectionId> = report
        .connections_to_disable()
        .iter()
        .chain(report.connections_to_reenable())
        .collect();
    let off = members
        .keys()
        .filter(|id| listed.iter().filter(|c| c.as_str() == **id).count() != 1)
        .count();
    if off != 0 || listed.len() != members.len() {
        return Err(format!(
            "{ctx}: batch {}, listed {}, not exactly once {off}",
            members.len(),
            listed.len()
        ));
    }
    Ok(())
}

/// AUDB-68 (d): 再適用を 2 回続けて出しても、古い前半だけを渡し直しても、番号は戻らず接続の状態は変わらない。
pub(super) fn twice<S: TombstoneLedger + LedgerApplicationStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let seeded = seed(store, "twice").await?;
        let (all, head) = (&seeded.all[..], seeded.head()?);
        // (渡す並び, 文脈)。どの回も、返る接続の状態は全部の記録の後の状態。
        let calls = [
            (all, "first"),
            (all, "second"),
            (head, "older half"),
            (all, "all again"),
        ];
        let mut went_back = 0_usize;
        let mut reached = seeded.base;
        for (records, ctx) in calls {
            let report = reapply(store, seeded.base, records, ctx).await?;
            expect_no_skip(&report, ctx)?;
            went_back += usize::from(report.applied_seq() < reached);
            reached = report.applied_seq();
            if went_back == 0 {
                expect_applied(store, &report, records, ctx).await?;
                if reached != seeded.end() {
                    return Err(format!("{ctx}: applied seq is not the last seq"));
                }
            }
            expect_lists(&report, records, all, ctx)?;
        }
        if went_back != 0 {
            return Err(format!("applied seq went back {went_back} times"));
        }
        Ok(())
    })
}

type StepFuture<'a> = Pin<Box<dyn Future<Output = Result<Step, String>> + Send + 'a>>;

enum Step {
    Reapplied(LedgerReapplyReport),
    /// 適用済みの番号が前に読んだ値より小さかった回数。
    WentBack(usize),
}

/// AUDB-68 (d): 長さの違う並びの再適用を同時に出しても、番号は戻らず、古い記録を後から適用し直さない。
///
/// 同時の呼び出しは 1 つのタスクから出す。実際の DB では重なりが確率的で、合格は重なりの確かめにならない
/// （必ず重ねる形は参照実装の側の試験が持つ）。
pub(super) fn concurrent_once<S: TombstoneLedger + LedgerApplicationStore>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let seeded = seed(store, "race").await?;
        let base = seeded.base;
        let (all, head) = (&seeded.all[..], seeded.head()?);
        // 前半を最後に置き、古い読みの書き戻しを後に起こす。
        let runs = [
            (all, "race all"),
            (head, "race half"),
            (all, "race all again"),
            (head, "race half again"),
        ];
        let mut futs: Vec<StepFuture<'_>> = Vec::new();
        for (records, ctx) in runs {
            futs.push(Box::pin(async move {
                reapply(store, base, records, ctx)
                    .await
                    .map(Step::Reapplied)
            }));
        }
        futs.push(Box::pin(async move {
            let (mut prev, mut went_back) = (base, 0);
            for _ in 0..WATCHES {
                let now = applied(store).await?;
                went_back += usize::from(now < prev);
                prev = now;
            }
            Ok(Step::WentBack(went_back))
        }));

        for (at, step) in join_all(futs).await.into_iter().enumerate() {
            match step? {
                Step::Reapplied(report) => {
                    let (records, ctx) = *runs.get(at).ok_or("unexpected result")?;
                    expect_no_skip(&report, ctx)?;
                    let reached = report.applied_seq();
                    if reached < records.last().map(LedgerRecord::seq) || reached > seeded.end() {
                        return Err(format!("{ctx}: applied seq is out of range"));
                    }
                    expect_listed_once(&report, records, ctx)?;
                    if records.len() == all.len() {
                        expect_lists(&report, records, all, ctx)?;
                    }
                }
                Step::WentBack(0) => {}
                Step::WentBack(n) => return Err(format!("applied seq went back {n} times")),
            }
        }
        if applied(store).await? != seeded.end() {
            return Err("applied seq is not the last seq after the race".to_owned());
        }
        let report = reapply(store, base, all, "after the race").await?;
        expect_no_skip(&report, "after the race")?;
        expect_applied(store, &report, all, "after the race").await?;
        if report.applied_seq() != seeded.end() {
            return Err("after the race: applied seq moved".to_owned());
        }
        expect_lists(&report, all, all, "after the race")
    })
}

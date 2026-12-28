//! 台帳への同時の追記の駆動・集計・判定（TASK-617 2/8・3/8。AUDB-68・ORST-3。名前は仮称）。
//!
//! - 本物の別プロセスと途中停止は実装側の試験が起こし、事象と番号だけを返す。
//! - 親子は同じ追記を [`planned_entry`] で組み立てる。ID をプロセス間で渡さない。
//! - 欠番の有無は期待に置かない（`D-2026-10-30-3`）。不合格の理由は件数だけで、ID を出さない（SECR-23）。
//! - 番号の順は、同じプロセスの「応答の後に始めた追記」と途中の写しだけで見る。応答の並びと時刻は使わない。
//! - 前提は、流している間にほかの書き手が追記しないこと。
//! - 規模は試験の値で要件の値ではない。合格は AUDB-68 の確定にならない（ACPT-7）。

use super::{all_changes, append, principal_actor, read_rest, same};
use crate::contract::consume_once::PROCESSES;
use crate::contract::join_all;
use fandhe_auth_core::db_contract::{
    LedgerRecord, LedgerSeq, LedgerWriterId, NewLedgerEntry, TombstoneLedger,
};
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};

/// 書き手の ID の先頭の値。インスタンスの番号を足して、記録から追記した側を引く。
const WRITER_BASE: u8 = 0xA0;

fn writer_of(instance: usize) -> Result<LedgerWriterId, String> {
    u8::try_from(instance)
        .ok()
        .and_then(|i| WRITER_BASE.checked_add(i))
        .map(|byte| LedgerWriterId::new([byte; 16]))
        .ok_or_else(|| "instance out of range".to_owned())
}

/// 試行 `run` のインスタンス `instance` が `index` 番目に追記する内容。同じ引数には同じ内容を返す。
///
/// 種類は ID の型がある 10 種類を `index` で巡回する。`at_ms` は `index`、書き手の ID はインスタンスを表す。
pub fn planned_entry(run: u32, instance: usize, index: u32) -> Result<NewLedgerEntry, String> {
    let mut changes = all_changes(&format!("audb68-race-{run}-{instance}-{index}"))?;
    let at = usize::try_from(index).map_err(|_| "index out of range")? % changes.len();
    NewLedgerEntry::new(
        changes.swap_remove(at),
        principal_actor()?,
        i64::from(index),
        writer_of(instance)?,
    )
    .map_err(|_| "new entry refused a human actor".to_owned())
}

/// 追記の 1 件の進み。`index` は [`planned_entry`] の引数。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AppendEvent {
    /// 呼び出しを始める前。
    Started(u32),
    /// 番号の応答を得た。
    Acked(u32, LedgerSeq),
    /// 失敗した。
    Failed(u32),
}

/// 1 プロセス（インスタンス）分の追記の控え。
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct ProcessAppends {
    /// 始めた追記。
    pub started: BTreeSet<u32>,
    /// 応答のあった追記と番号（受けた順）。
    pub acked: Vec<(u32, LedgerSeq)>,
    /// 失敗した追記。
    pub failed: BTreeSet<u32>,
    /// 途中で停止させた（応答の無い追記があってよい）。
    pub killed: bool,
    /// 停止させた側に入れる、後始末の後に読んだ台帳の最後の番号。
    pub last_after_stop: Option<LedgerSeq>,
    max_acked: Option<LedgerSeq>,
    /// 追記ごとの、開始の時点で応答を受けていた番号の最大。
    floors: BTreeMap<u32, LedgerSeq>,
}

impl ProcessAppends {
    /// 事象を 1 件足す。順の判定に使うので、起きた順に呼ぶ。
    pub fn record(&mut self, event: AppendEvent) {
        match event {
            AppendEvent::Started(index) => {
                self.started.insert(index);
                if let Some(max) = self.max_acked {
                    self.floors.insert(index, max);
                }
            }
            AppendEvent::Acked(index, seq) => {
                self.max_acked = self.max_acked.max(Some(seq));
                self.acked.push((index, seq));
            }
            AppendEvent::Failed(index) => {
                self.failed.insert(index);
            }
        }
    }
}

type Lane<'a> = Pin<Box<dyn Future<Output = ()> + Send + 'a>>;

/// `stores` の各インスタンスから `lanes` 本ずつ、番号を順に取って同時に追記する。
///
/// - `first_instance`: `stores[0]` の番号（子プロセスは自分の番号を渡す）。
/// - 終わり: インスタンスごとに `limit` 件か、`stop` が true を返したとき。
/// - `report` は呼び出しの前後に呼ぶ。`Retryable` だけ上限つきでやり直し、ほかの誤りは失敗にする（AUDB-28）。
/// - エラー: インスタンス 0 個・本数 0・件数 0・番号が `PROCESSES` 以上なら、何も書かない（AUDB-6）。
pub async fn run_appenders<S: TombstoneLedger>(
    stores: &[&S],
    lanes: usize,
    run: u32,
    first_instance: usize,
    limit: u32,
    stop: &(dyn Fn() -> bool + Sync),
    report: &(dyn Fn(usize, AppendEvent) + Sync),
) -> Result<(), String> {
    let end = first_instance.saturating_add(stores.len());
    if stores.is_empty() || lanes == 0 || limit == 0 || end > PROCESSES {
        return Err("nothing to run".to_owned());
    }
    let next: Vec<AtomicU32> = stores.iter().map(|_| AtomicU32::new(0)).collect();
    let mut futs: Vec<Lane<'_>> = Vec::with_capacity(stores.len() * lanes);
    for _ in 0..lanes {
        for (offset, (store, next)) in stores.iter().zip(&next).enumerate() {
            let instance = first_instance + offset;
            futs.push(Box::pin(async move {
                while !stop() {
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    if index >= limit {
                        break;
                    }
                    report(instance, AppendEvent::Started(index));
                    let result = match planned_entry(run, instance, index) {
                        Ok(new) => append(*store, &new).await,
                        Err(e) => Err(e),
                    };
                    report(
                        instance,
                        match result {
                            Ok(seq) => AppendEvent::Acked(index, seq),
                            Err(_) => AppendEvent::Failed(index),
                        },
                    );
                }
            }));
        }
    }
    join_all(futs).await;
    Ok(())
}

/// `after` より後の全件を番号順に読む（途中の写しと最後の読み。読むだけ）。
///
/// エラー: 読めないか、番号が狭義の昇順でない。
pub async fn read_records_after<S: TombstoneLedger>(
    store: &S,
    after: Option<LedgerSeq>,
) -> Result<Vec<LedgerRecord>, String> {
    read_rest(store, after).await
}

/// 同時の追記の件数。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct LedgerRaceTally {
    /// プロセスごとの応答の件数。
    pub acked: Vec<usize>,
    /// 最後の読みの、基準より後の記録の件数。
    pub records: usize,
    /// 空でない途中の写しの数。
    pub snapshots: usize,
    /// 応答の番号の重複と、最後の読みの番号の重複。
    pub duplicate_seqs: usize,
    /// 途中の写しにあって、最後の読みで消えたか内容が違う記録（番号の数）。
    pub changed: usize,
    /// 応答のあった追記が、その番号・その内容で残っていない件数。
    pub missing_acked: usize,
    /// 始めていない追記の記録、2 件目の記録、内容の食い違い、基準以下の番号の応答。
    pub unexpected: usize,
    /// 停止させた側の、応答の無い追記のうち記録が残った件数（合否に入れない）。
    pub unacked_present: usize,
    /// 停止させた側の、応答の無い追記のうち記録が無い件数（合否に入れない）。
    pub unacked_absent: usize,
    /// 停止させていない側の、応答も失敗も無い追記。
    pub unanswered: usize,
    /// 失敗した追記。
    pub failed: usize,
    /// 全部の組で、応答の番号の範囲が重なっている。
    pub overlapped: bool,
    /// 開始の前に受けた応答の番号と、自分の番号を比べた追記の件数。
    pub order_checked: usize,
    /// 比べた追記のうち、番号が大きくなっていない件数。
    pub not_increasing: usize,
    /// 空でない途中の写しのうち、最後の読みの最後の記録より前に取ったものの数。
    pub early_snapshots: usize,
    /// 途中の写しの最大の番号以下なのに写しに無く、最後の読みにある記録（番号の数）。
    pub late_records: usize,
    /// 停止させたプロセスの数。
    pub stopped: usize,
    /// 停止の後始末より後に始めて応答を得た、停止させていない側の追記（停止させた側ごとの最小）。
    pub resumed: usize,
}

/// 書き手の ID から、追記したインスタンスを引く。
fn instance_of(record: &LedgerRecord, processes: usize) -> Option<usize> {
    let writer = record.writer()?;
    (0..processes).find(|&i| writer_of(i) == Ok(writer))
}

/// 控え・途中の写し・最後の読みから件数を数える。
///
/// `base` は流す前の最後の番号、`final_records` は `base` より後の全件（[`read_records_after`]）、`snapshots` は途中の同じ読み。
pub fn tally_ledger_race(
    run: u32,
    base: Option<LedgerSeq>,
    processes: &[ProcessAppends],
    snapshots: &[Vec<LedgerRecord>],
    final_records: &[LedgerRecord],
) -> LedgerRaceTally {
    let mut t = LedgerRaceTally {
        records: final_records.len(),
        snapshots: snapshots.iter().filter(|s| !s.is_empty()).count(),
        ..LedgerRaceTally::default()
    };

    let mut by_seq: BTreeMap<LedgerSeq, Vec<&LedgerRecord>> = BTreeMap::new();
    for record in final_records {
        by_seq.entry(record.seq()).or_default().push(record);
    }
    t.duplicate_seqs = final_records.len() - by_seq.len();

    let changed: BTreeSet<LedgerSeq> = snapshots
        .iter()
        .flatten()
        .filter(|r| !by_seq.get(&r.seq()).is_some_and(|found| found.contains(r)))
        .map(LedgerRecord::seq)
        .collect();
    t.changed = changed.len();

    let last = by_seq.keys().next_back().copied();
    let mut late = BTreeSet::new();
    for snapshot in snapshots {
        let seqs: BTreeSet<LedgerSeq> = snapshot.iter().map(LedgerRecord::seq).collect();
        let Some(&max) = seqs.iter().next_back() else {
            continue;
        };
        if Some(max) < last {
            t.early_snapshots += 1;
        }
        late.extend(
            by_seq
                .range(..=max)
                .map(|(&s, _)| s)
                .filter(|s| !seqs.contains(s)),
        );
    }
    t.late_records = late.len();

    let mut seen_seqs = BTreeSet::new();
    let mut ranges = Vec::new();
    for (instance, p) in processes.iter().enumerate() {
        t.acked.push(p.acked.len());
        t.failed += p.failed.len();
        let mut range: Option<(LedgerSeq, LedgerSeq)> = None;
        for &(index, seq) in &p.acked {
            if !seen_seqs.insert(seq) {
                t.duplicate_seqs += 1;
            }
            if Some(seq) <= base {
                t.unexpected += 1;
            }
            let kept = planned_entry(run, instance, index).is_ok_and(|new| {
                by_seq
                    .get(&seq)
                    .is_some_and(|found| found.iter().any(|r| same(r, seq, &new)))
            });
            if !kept {
                t.missing_acked += 1;
            }
            range = Some(range.map_or((seq, seq), |(lo, hi)| (lo.min(seq), hi.max(seq))));
        }
        ranges.push(range);
    }
    t.overlapped = ranges.len() > 1
        && ranges.iter().enumerate().all(|(i, a)| {
            ranges
                .iter()
                .skip(i + 1)
                .all(|b| matches!((a, b), (Some(a), Some(b)) if a.0 <= b.1 && b.0 <= a.1))
        });

    let mut present = BTreeMap::new();
    for record in final_records {
        let found = instance_of(record, processes.len()).and_then(|instance| {
            let index = u32::try_from(record.at_ms()).ok()?;
            let new = planned_entry(run, instance, index).ok()?;
            let started = processes.get(instance)?.started.contains(&index);
            (started && same(record, record.seq(), &new)).then_some((instance, index))
        });
        match found {
            Some(key) if !present.contains_key(&key) => {
                present.insert(key, record.seq());
            }
            _ => t.unexpected += 1,
        }
    }

    for (instance, p) in processes.iter().enumerate() {
        let acked: BTreeMap<u32, LedgerSeq> = p.acked.iter().copied().collect();
        // 応答の無い追記も、記録が残っていればその番号で順を見る。
        for (&index, &floor) in &p.floors {
            let Some(&seq) = acked
                .get(&index)
                .or_else(|| present.get(&(instance, index)))
            else {
                continue;
            };
            t.order_checked += 1;
            if seq <= floor {
                t.not_increasing += 1;
            }
        }
        for index in &p.started {
            if acked.contains_key(index) || p.failed.contains(index) {
                continue;
            }
            match (p.killed, present.contains_key(&(instance, *index))) {
                (false, _) => t.unanswered += 1,
                (true, true) => t.unacked_present += 1,
                (true, false) => t.unacked_absent += 1,
            }
        }
    }

    t.stopped = processes.iter().filter(|p| p.killed).count();
    t.resumed = processes
        .iter()
        .filter(|p| p.killed)
        .map(|stopped| resumed_after(stopped.last_after_stop, processes))
        .min()
        .unwrap_or(0);
    t
}

/// 開始の時点で `mark` より大きい番号の応答を受けていて、自分も応答を得た、停止させていない側の追記の件数。
fn resumed_after(mark: Option<LedgerSeq>, processes: &[ProcessAppends]) -> usize {
    let Some(mark) = mark else {
        return 0;
    };
    processes
        .iter()
        .filter(|p| !p.killed)
        .map(|p| {
            p.acked
                .iter()
                .filter(|(index, _)| p.floors.get(index).is_some_and(|&floor| floor > mark))
                .count()
        })
        .sum()
}

/// 重複・書き換え・欠け・余り・番号の逆転が 0 件で、2 プロセスが実際に重なって追記したかの判定。
///
/// - 応答の無い追記は、停止させた側だけに許す。記録の件数と応答の件数の一致は求めない（AUDB-28）。
/// - 停止させた実行は、後始末より後に始めた追記が 1 件以上成功していることを求める。
/// - 参加の欠け・写しなし・最後の記録より前の写しなし・重なりなし・順を比べる対象なしの実行は不合格（AUDB-6）。
pub fn judge_ledger_race(t: &LedgerRaceTally) -> Result<(), String> {
    for (name, count) in [
        ("duplicate_seqs", t.duplicate_seqs),
        ("changed", t.changed),
        ("missing_acked", t.missing_acked),
        ("unexpected", t.unexpected),
        ("unanswered", t.unanswered),
        ("failed", t.failed),
        ("not_increasing", t.not_increasing),
        ("late_records", t.late_records),
    ] {
        if count != 0 {
            return Err(format!("{name}={count} (want 0)"));
        }
    }
    if t.acked.len() != PROCESSES || t.acked.contains(&0) {
        return Err(format!(
            "not every process was answered (acked={:?})",
            t.acked
        ));
    }
    if t.snapshots == 0 {
        return Err("no snapshot with records".to_owned());
    }
    if !t.overlapped {
        return Err("the processes did not overlap".to_owned());
    }
    if t.order_checked == 0 {
        return Err("no append was compared for order".to_owned());
    }
    if t.early_snapshots == 0 {
        return Err("every snapshot already had the last record".to_owned());
    }
    if t.stopped > 0 && t.resumed == 0 {
        return Err("no append started and finished after the stop".to_owned());
    }
    Ok(())
}

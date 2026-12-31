//! 台帳への同時の追記の駆動と判定（TASK-617 2/8・3/8。AUDB-68・ORST-3）の陽性・陰性を、試験専用の偽の台帳と作った控えで確かめる。
//! 偽の台帳はメモリ実装（TASK-716）でも DB の実装でもなく、`tests/` の中だけに置く。

use fandhe_auth_core::db_contract::{
    LedgerChange, LedgerEntryKind, LedgerHead, LedgerId, LedgerPage, LedgerReceipt, LedgerRecord,
    LedgerSeq, LedgerTarget, LedgerWriterId, NewLedgerEntry, StoreError, TombstoneLedger,
};
use fandhe_auth_db_tests::contract::tombstone_ledger::race::{
    AppendEvent, LedgerRaceTally, ProcessAppends, judge_ledger_race, planned_entry, run_appenders,
    tally_ledger_race,
};
use std::future::Future;
use std::num::NonZeroU32;
use std::pin::Pin;
use std::sync::{Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};

const RUN: u32 = 7;
const LANES: usize = 4;
const LIMIT: u32 = 40;

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

/// 偽の台帳の ID。この試験は ID を照らさない。
const LEDGER_ID: LedgerId = LedgerId::new([3; 16]);

/// 一度だけ `Pending` を返してから進む future（並行の割り込みを起こす）。
struct YieldOnce(bool);
impl Future for YieldOnce {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            Poll::Ready(())
        } else {
            self.0 = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Correct,
    /// 採番と追記を 2 往復に分ける。
    SplitSeq,
    /// 追記のときに直前の記録を書き換える。
    RewritesPrevious,
    /// 番号を大きい方から配る。
    Decreasing,
    /// 書き手ごとに番号の区画を取る。
    BlockPerWriter,
}

/// 区画の大きさ。写しを取る時点（応答 20 件）で使い切らない大きさ。
const BLOCK: i64 = 16;

#[derive(Default)]
struct State {
    counter: i64,
    /// 書き手ごとの、使った番号と区画の終わり。
    blocks: Vec<(LedgerWriterId, i64, i64)>,
    records: Vec<LedgerRecord>,
}

impl State {
    fn next_in_block(&mut self, writer: LedgerWriterId) -> i64 {
        let at = self.blocks.iter().position(|b| b.0 == writer);
        let at = at.unwrap_or_else(|| {
            self.blocks.push((writer, 0, 0));
            self.blocks.len() - 1
        });
        if self.blocks[at].1 == self.blocks[at].2 {
            self.blocks[at] = (writer, self.counter, self.counter + BLOCK);
            self.counter += BLOCK;
        }
        self.blocks[at].1 += 1;
        self.blocks[at].1
    }
}

struct Fake(Mode, Mutex<State>);

impl Fake {
    fn new(mode: Mode) -> Self {
        Self(mode, Mutex::default())
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.1.lock().expect("lock")
    }

    fn dump(&self) -> Vec<LedgerRecord> {
        let mut records = self.state().records.clone();
        records.sort_by_key(LedgerRecord::seq);
        records
    }
}

fn change_of(entry: &NewLedgerEntry) -> Result<LedgerChange, StoreError> {
    use LedgerEntryKind as K;
    use LedgerTarget as T;
    Ok(match (entry.kind(), entry.target().clone()) {
        (K::CredentialRemoval, T::Credential(id)) => LedgerChange::credential_removal(id),
        (K::RecoveryCredentialRemoval, T::Credential(id)) => {
            LedgerChange::recovery_credential_removal(id)
        }
        (K::PrincipalSuspension, T::Principal(id)) => LedgerChange::principal_suspension(id),
        (K::PrincipalReactivation, T::Principal(id)) => LedgerChange::principal_reactivation(id),
        (K::PrincipalDeletion, T::Principal(id)) => LedgerChange::principal_deletion(id),
        (K::PrincipalApiKeysRevocation, T::Principal(id)) => {
            LedgerChange::principal_api_keys_revocation(id)
        }
        (K::ContactChange, T::Principal(id)) => LedgerChange::contact_change(id),
        (K::SigningKeyRetirement, T::SigningKey(id)) => LedgerChange::signing_key_retirement(id),
        (K::ConnectionDisable, T::Connection(id)) => LedgerChange::connection_disable(id),
        (K::ConnectionReenable, T::Connection(id)) => LedgerChange::connection_reenable(id),
        _ => return Err(StoreError::Unknown),
    })
}

fn record_of(seq: LedgerSeq, entry: &NewLedgerEntry) -> Result<LedgerRecord, StoreError> {
    Ok(LedgerRecord::new(
        LEDGER_ID,
        seq,
        change_of(entry)?,
        Some(entry.actor().clone()),
        entry.at_ms(),
        Some(entry.writer()),
    ))
}

impl TombstoneLedger for Fake {
    async fn append_ledger_entry(
        &self,
        entry: &NewLedgerEntry,
    ) -> Result<LedgerReceipt, StoreError> {
        YieldOnce(false).await;
        let seq = if self.0 == Mode::SplitSeq {
            let next = self.state().counter + 1;
            YieldOnce(false).await;
            self.state().counter = next;
            next
        } else if self.0 == Mode::BlockPerWriter {
            self.state().next_in_block(entry.writer())
        } else {
            let mut state = self.state();
            state.counter += 1;
            if self.0 == Mode::Decreasing {
                1_000 - state.counter
            } else {
                state.counter
            }
        };
        let number = LedgerSeq::new(seq).ok_or(StoreError::Unknown)?;
        let record = record_of(number, entry)?;
        let mut state = self.state();
        if self.0 == Mode::RewritesPrevious
            && let Some(previous) = state.records.last_mut()
        {
            *previous = LedgerRecord::new(
                previous.ledger(),
                previous.seq(),
                change_of(entry)?,
                previous.actor().cloned(),
                previous.at_ms(),
                previous.writer(),
            );
        }
        state.records.push(record);
        Ok(LedgerReceipt::new(LEDGER_ID, number))
    }

    async fn ledger_head(&self) -> Result<LedgerHead, StoreError> {
        let last = self.dump().last().map(LedgerRecord::seq);
        Ok(LedgerHead::new(LEDGER_ID, last))
    }

    async fn read_ledger_records_after(
        &self,
        after: Option<LedgerSeq>,
        limit: NonZeroU32,
    ) -> Result<LedgerPage, StoreError> {
        let limit = usize::try_from(limit.get()).map_err(|_| StoreError::Unknown)?;
        let records = self.dump().into_iter().filter(|r| Some(r.seq()) > after);
        Ok(LedgerPage::new(LEDGER_ID, records.take(limit).collect()))
    }
}

/// 2 インスタンスから 1 つの偽の台帳へ流し、途中の写しを 1 つ取って数える。
fn race(mode: Mode) -> LedgerRaceTally {
    let fake = Fake::new(mode);
    let processes = Mutex::new(vec![ProcessAppends::default(); 2]);
    let snapshots = Mutex::new(Vec::new());
    let report = |instance: usize, event: AppendEvent| {
        let mut p = processes.lock().expect("lock");
        p[instance].record(event);
        let acked: usize = p.iter().map(|p| p.acked.len()).sum();
        let mut snapshots = snapshots.lock().expect("lock");
        if acked == 20 && snapshots.is_empty() {
            snapshots.push(fake.dump());
        }
    };
    let stores = [&fake, &fake];
    block_on(run_appenders(
        &stores,
        LANES,
        RUN,
        0,
        LIMIT,
        &|| false,
        &report,
    ))
    .expect("run");
    let processes = processes.into_inner().expect("lock");
    let snapshots = snapshots.into_inner().expect("lock");
    tally_ledger_race(RUN, None, &processes, &snapshots, &fake.dump())
}

#[test]
fn a_correct_ledger_passes_under_two_instances() {
    let t = race(Mode::Correct);
    assert_eq!(t.acked, [40, 40]);
    assert_eq!(t.records, 80);
    assert!(t.order_checked > 0 && t.early_snapshots > 0);
    judge_ledger_race(&t).expect("correct");
}

#[test]
fn splitting_the_sequence_from_the_append_fails() {
    let t = race(Mode::SplitSeq);
    assert!(t.duplicate_seqs > 0);
    assert!(judge_ledger_race(&t).is_err());
}

#[test]
fn rewriting_the_previous_record_fails() {
    let t = race(Mode::RewritesPrevious);
    assert!(t.changed > 0);
    assert!(judge_ledger_race(&t).is_err());
}

#[test]
fn a_decreasing_sequence_fails() {
    let t = race(Mode::Decreasing);
    assert_eq!(t.duplicate_seqs, 0);
    assert!(t.not_increasing > 0);
    let error = judge_ledger_race(&t).expect_err("decreasing");
    assert!(error.contains("not_increasing"), "{error}");
}

#[test]
fn blocks_per_writer_fail_only_across_processes() {
    let t = race(Mode::BlockPerWriter);
    assert_eq!((t.duplicate_seqs, t.not_increasing), (0, 0));
    assert!(t.overlapped && t.late_records > 0);
    let error = judge_ledger_race(&t).expect_err("blocks");
    assert!(error.contains("late_records"), "{error}");
}

#[test]
fn invalid_shapes_run_nothing() {
    let fake = Fake::new(Mode::Correct);
    let no = || false;
    let ignore = |_: usize, _: AppendEvent| {};
    let none: [&Fake; 0] = [];
    let one = [&fake];
    for result in [
        block_on(run_appenders(&none, 1, RUN, 0, 1, &no, &ignore)),
        block_on(run_appenders(&one, 0, RUN, 0, 1, &no, &ignore)),
        block_on(run_appenders(&one, 1, RUN, 0, 0, &no, &ignore)),
        block_on(run_appenders(&one, 1, RUN, 2, 1, &no, &ignore)),
    ] {
        assert!(result.is_err());
    }
    assert!(fake.dump().is_empty());
}

/// 作った控えと記録。番号は 2 インスタンスが交互で、欠番を 1 つ含む。
struct Sample {
    processes: Vec<ProcessAppends>,
    snapshots: Vec<Vec<LedgerRecord>>,
    records: Vec<LedgerRecord>,
}

const BASE: i64 = 100;

fn seq(n: i64) -> LedgerSeq {
    LedgerSeq::new(n).expect("seq")
}

fn planned(n: i64, instance: usize, index: u32) -> LedgerRecord {
    let new = planned_entry(RUN, instance, index).expect("planned");
    record_of(seq(n), &new).expect("record")
}

impl Sample {
    fn correct() -> Self {
        let mut processes = vec![ProcessAppends::default(); 2];
        let mut records = Vec::new();
        for (n, instance, index) in [(101, 0, 0), (102, 1, 0), (103, 0, 1), (105, 1, 1)] {
            processes[instance].record(AppendEvent::Started(index));
            processes[instance].record(AppendEvent::Acked(index, seq(n)));
            records.push(planned(n, instance, index));
        }
        let snapshots = vec![records[..2].to_vec()];
        Self {
            processes,
            snapshots,
            records,
        }
    }

    /// 停止させた側に、応答の無い追記を 1 件足す。後始末の後の追記はまだ無い。
    fn stopped(present: bool) -> Self {
        let mut s = Self::correct();
        s.processes[1].killed = true;
        s.processes[1].record(AppendEvent::Started(2));
        if present {
            s.records.push(planned(106, 1, 2));
        }
        s.processes[1].last_after_stop = s.records.last().map(LedgerRecord::seq);
        s
    }

    /// [`Self::stopped`] の後に、生き残る側が順に 2 件を始めて終える。
    fn killed(present: bool) -> Self {
        let mut s = Self::stopped(present);
        for (n, index) in [(107, 2), (108, 3)] {
            s.processes[0].record(AppendEvent::Started(index));
            s.processes[0].record(AppendEvent::Acked(index, seq(n)));
            s.records.push(planned(n, 0, index));
        }
        s
    }

    fn tally(&self) -> LedgerRaceTally {
        let base = Some(seq(BASE));
        tally_ledger_race(RUN, base, &self.processes, &self.snapshots, &self.records)
    }
}

#[test]
fn gaps_and_unanswered_appends_of_a_killed_process_pass() {
    judge_ledger_race(&Sample::correct().tally()).expect("gaps");
    let present = Sample::killed(true).tally();
    assert_eq!((present.unacked_present, present.unacked_absent), (1, 0));
    assert_eq!((present.stopped, present.resumed), (1, 1));
    judge_ledger_race(&present).expect("killed, record left");
    let absent = Sample::killed(false).tally();
    assert_eq!((absent.unacked_present, absent.unacked_absent), (0, 1));
    judge_ledger_race(&absent).expect("killed, no record");
}

#[test]
fn a_stop_without_later_appends_fails() {
    let mut no_mark = Sample::killed(true);
    no_mark.processes[1].last_after_stop = None;
    // 後始末より前に始めた追記だけが成功する形。
    let mut started_before = Sample::stopped(true);
    for index in [2, 3] {
        started_before.processes[0].record(AppendEvent::Started(index));
    }
    for (n, index) in [(107, 2), (108, 3)] {
        started_before.processes[0].record(AppendEvent::Acked(index, seq(n)));
        started_before.records.push(planned(n, 0, index));
    }
    for sample in [no_mark, Sample::stopped(true), started_before] {
        let t = sample.tally();
        assert_eq!((t.stopped, t.resumed), (1, 0));
        let error = judge_ledger_race(&t).expect_err("stop");
        assert!(error.contains("after the stop"), "{error}");
    }
}

#[test]
fn a_record_left_by_a_killed_process_is_checked_for_order() {
    let mut s = Sample::killed(false);
    s.records.push(planned(104, 1, 2));
    let t = s.tally();
    assert_eq!(t.not_increasing, 1);
    assert!(judge_ledger_race(&t).is_err());
}

type Break = (&'static str, fn(&mut Sample));

#[test]
fn every_broken_shape_fails_for_its_reason() {
    let breaks: [Break; 16] = [
        ("duplicate_seqs", |s| {
            s.processes[1].acked[0].1 = seq(101);
        }),
        ("duplicate_seqs", |s| {
            let again = s.records[3].clone();
            s.records.push(again);
        }),
        ("changed", |s| s.snapshots[0][0] = planned(101, 0, 9)),
        ("changed", |s| s.snapshots[0].push(planned(104, 0, 9))),
        ("missing_acked", |s| {
            s.records.pop();
        }),
        ("unexpected", |s| {
            s.records.push(planned(106, 0, 0));
        }),
        ("unexpected", |s| s.records.push(planned(106, 0, 9))),
        ("unanswered", |s| {
            s.processes[0].record(AppendEvent::Started(9));
        }),
        ("failed", |s| {
            s.processes[0].record(AppendEvent::Started(9));
            s.processes[0].record(AppendEvent::Failed(9));
        }),
        ("not every process", |s| {
            s.processes[1] = ProcessAppends::default();
            s.records
                .retain(|r| r.seq() == seq(101) || r.seq() == seq(103));
            s.snapshots[0].truncate(1);
        }),
        ("no snapshot", |s| s.snapshots = vec![Vec::new()]),
        ("overlap", |s| {
            // 一方が全部終わってから他方が始まった形。
            s.records = vec![
                planned(101, 0, 0),
                planned(102, 0, 1),
                planned(103, 1, 0),
                planned(104, 1, 1),
            ];
            s.processes[0].acked = vec![(0, seq(101)), (1, seq(102))];
            s.processes[1].acked = vec![(0, seq(103)), (1, seq(104))];
            s.snapshots = vec![s.records[..1].to_vec()];
        }),
        ("not_increasing", |s| {
            s.processes[0] = ProcessAppends::default();
            for (n, index) in [(103, 0), (101, 1)] {
                s.processes[0].record(AppendEvent::Started(index));
                s.processes[0].record(AppendEvent::Acked(index, seq(n)));
            }
            s.records[0] = planned(101, 0, 1);
            s.records[2] = planned(103, 0, 0);
            s.snapshots = vec![s.records[..2].to_vec()];
        }),
        ("late_records", |s| {
            s.snapshots = vec![vec![s.records[0].clone(), s.records[2].clone()]];
        }),
        ("compared for order", |s| {
            // 2 件とも、応答を受ける前に始めた形。
            for (p, seqs) in s.processes.iter_mut().zip([[101, 103], [102, 105]]) {
                *p = ProcessAppends::default();
                p.record(AppendEvent::Started(0));
                p.record(AppendEvent::Started(1));
                p.record(AppendEvent::Acked(0, seq(seqs[0])));
                p.record(AppendEvent::Acked(1, seq(seqs[1])));
            }
        }),
        ("already had the last record", |s| {
            s.snapshots = vec![s.records.clone()];
        }),
    ];
    for (i, (reason, break_it)) in breaks.into_iter().enumerate() {
        let mut sample = Sample::correct();
        break_it(&mut sample);
        let error = judge_ledger_race(&sample.tally()).expect_err(reason);
        assert!(error.contains(reason), "case {i}: {error} (want {reason})");
    }
}

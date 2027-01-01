//! 比較の試験（`AUDB-70`・`ORST-21`）。
//!
//! 〔モック〕の台帳と保存先で見るだけで、`AUDB-70`・`ORST-21` を確定にしない（`ACPT-7`・`CG-2`）。
//! 人のレビュー（`TASK-83`）の代わりにならない。

use super::LedgerStopReason::{
    DbBehind, EmptyLedger, InFlight, LedgerAhead, LedgerBehind, OtherLedger, Unreadable,
    UnregisteredLedger, Unsteady,
};
use super::*;
use crate::db_contract::{
    LedgerApplyError, LedgerGapSettlement, LedgerHead, LedgerId, LedgerIdRegistration, LedgerPage,
    LedgerReapplyBatch, LedgerReapplyReport, LedgerReceipt, LedgerRecord, LedgerTip,
    NewLedgerEntry, StoreError,
};
use std::future::{Future, ready};
use std::num::NonZeroU32;
use std::pin::pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, Ordering};
use std::task::{Context, Poll, Waker};

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Last,
    Applied,
    Confirmed,
    Advance,
    Registered,
}

#[derive(Default)]
struct State {
    /// DB に登録した台帳の ID（`ledger_id` と同じ値の種）。`None` は未登録。
    registered: Option<u8>,
    /// 台帳が返す ID の種。
    ledger_id: u8,
    /// 次の台帳の読みが値を返した直後の台帳の ID。1 回だけ。
    after_last_id: Option<u8>,
    /// 次の確かめる操作が照らす前の登録した ID。1 回だけ。
    in_advance_id: Option<Option<u8>>,
    ledger: Option<i64>,
    applied: Option<i64>,
    confirmed: Option<i64>,
    fail: Option<(Op, StoreError)>,
    /// DB の読み書き（台帳の読み以外）が全部失敗する。
    db_down: bool,
    /// `fail` の操作のうち、成功させる先頭の回数。
    pass: u32,
    /// この操作の呼び出しで、時計を `now_ms` へ進めて台帳を `ledger` にする。1 回だけ。
    during: Option<(Op, i64, Option<i64>)>,
    /// `during` の前に素通りさせる、同じ操作の回数。
    during_pass: u32,
    /// 次の確かめる操作が比べる前の（適用済み, 確かめた番号）。1 回だけ。
    in_advance: Option<(i64, i64)>,
    /// 次の確かめる操作の直後に、他の呼び出し元がそろえる番号。1 回だけ。
    after_advance: Option<i64>,
    /// 確かめる操作のたびに、追記と適用が 1 件ずつ進む。残りの回数。
    busy: u32,
    /// 次の台帳の読みが値を返した直後の（台帳, 適用済み）。1 回だけ。
    after_last: Option<(i64, i64)>,
    calls: Vec<Op>,
}

/// この DB と組の台帳の ID の種。
const OURS: u8 = 1;
/// 別の台帳の ID の種。
const OTHER: u8 = 2;

fn ledger_id(seed: u8) -> LedgerId {
    LedgerId::new([seed; 16])
}

/// 台帳と DB の番号と台帳の ID だけを持つ〔モック〕。
#[derive(Default)]
struct World {
    state: Mutex<State>,
    now_ms: AtomicI64,
}

impl World {
    fn new(ledger: Option<i64>, applied: Option<i64>) -> Self {
        let w = Self::default();
        w.set(ledger, applied);
        {
            let mut s = w.state.lock().unwrap();
            s.confirmed = applied;
            (s.registered, s.ledger_id) = (Some(OURS), OURS);
        }
        w
    }

    fn set(&self, ledger: Option<i64>, applied: Option<i64>) {
        let mut s = self.state.lock().unwrap();
        (s.ledger, s.applied) = (ledger, applied);
    }

    fn at(&self, now_ms: i64) {
        self.now_ms.store(now_ms, Ordering::Relaxed);
    }

    fn fail(&self, fail: Option<(Op, StoreError)>) {
        self.fail_after(0, fail);
    }

    fn fail_after(&self, pass: u32, fail: Option<(Op, StoreError)>) {
        let mut s = self.state.lock().unwrap();
        (s.pass, s.fail) = (pass, fail);
    }

    fn db_down(&self, down: bool) {
        self.state.lock().unwrap().db_down = down;
    }

    fn busy(&self, times: u32) {
        self.state.lock().unwrap().busy = times;
    }

    fn confirmed(&self) -> Option<i64> {
        self.state.lock().unwrap().confirmed
    }

    fn calls(&self) -> Vec<Op> {
        self.state.lock().unwrap().calls.clone()
    }

    fn advances(&self) -> usize {
        self.calls().iter().filter(|c| **c == Op::Advance).count()
    }

    fn run<T>(&self, op: Op, f: impl FnOnce(&mut State) -> T) -> Result<T, StoreError> {
        let mut s = self.state.lock().unwrap();
        s.calls.push(op);
        if let Some((slow, now_ms, ledger)) = s.during
            && slow == op
        {
            if s.during_pass > 0 {
                s.during_pass -= 1;
            } else {
                s.during = None;
                s.ledger = ledger;
                self.at(now_ms);
            }
        }
        if s.db_down && op != Op::Last {
            return Err(StoreError::Unknown);
        }
        match s.fail {
            Some((failing, e)) if failing == op && s.pass == 0 => Err(e),
            Some((failing, _)) if failing == op => {
                s.pass -= 1;
                Ok(f(&mut s))
            }
            _ => Ok(f(&mut s)),
        }
    }
}

fn seq(n: i64) -> LedgerSeq {
    LedgerSeq::new(n).unwrap()
}

impl Clock for World {
    fn now(&self) -> i64 {
        self.now_ms.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
impl TombstoneLedger for World {
    fn append_ledger_entry(
        &self,
        _: &NewLedgerEntry,
    ) -> impl Future<Output = Result<LedgerReceipt, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn ledger_head(&self) -> impl Future<Output = Result<LedgerHead, StoreError>> + Send {
        ready(self.run(Op::Last, |s| {
            let last = LedgerHead::new(ledger_id(s.ledger_id), s.ledger.map(seq));
            if let Some(id) = s.after_last_id.take() {
                s.ledger_id = id;
            }
            if let Some((ledger, applied)) = s.after_last.take() {
                (s.ledger, s.applied) = (Some(ledger), Some(applied));
            }
            last
        }))
    }

    fn read_ledger_records_after(
        &self,
        _: Option<LedgerSeq>,
        _: NonZeroU32,
    ) -> impl Future<Output = Result<LedgerPage, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }
}

impl LedgerApplicationStore for World {
    fn applied_ledger_seq(
        &self,
    ) -> impl Future<Output = Result<Option<LedgerSeq>, StoreError>> + Send {
        ready(self.run(Op::Applied, |s| s.applied.map(seq)))
    }

    fn register_ledger_id(
        &self,
        _: LedgerId,
    ) -> impl Future<Output = Result<LedgerIdRegistration, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn registered_ledger_id(
        &self,
    ) -> impl Future<Output = Result<Option<LedgerId>, StoreError>> + Send {
        ready(self.run(Op::Registered, |s| s.registered.map(ledger_id)))
    }

    fn reapply_ledger_records(
        &self,
        _: &LedgerReapplyBatch,
    ) -> impl Future<Output = Result<LedgerReapplyReport, LedgerApplyError>> + Send {
        ready(Err(LedgerApplyError::Store(StoreError::Unknown)))
    }

    fn apply_ledger_mark(
        &self,
        _: &LedgerRecord,
    ) -> impl Future<Output = Result<(), LedgerApplyError>> + Send {
        ready(Err(LedgerApplyError::Store(StoreError::Unknown)))
    }

    fn settle_ledger_gaps(
        &self,
        _: &LedgerGapSettlement,
    ) -> impl Future<Output = Result<(), LedgerApplyError>> + Send {
        ready(Err(LedgerApplyError::Store(StoreError::Unknown)))
    }

    fn confirmed_ledger_seq(
        &self,
    ) -> impl Future<Output = Result<Option<LedgerSeq>, StoreError>> + Send {
        ready(self.run(Op::Confirmed, |s| s.confirmed.map(seq)))
    }

    fn advance_confirmed_ledger_seq(
        &self,
        tip: LedgerTip,
    ) -> impl Future<Output = Result<LedgerSeqMatch, StoreError>> + Send {
        let last = tip.last();
        ready(self.run(Op::Advance, |s| {
            if let Some(registered) = s.in_advance_id.take() {
                s.registered = registered;
            }
            // 照合は何も書く前。
            match s.registered {
                None => return LedgerSeqMatch::UnregisteredLedger,
                Some(id) if ledger_id(id) != tip.ledger() => {
                    return LedgerSeqMatch::DifferentLedger;
                }
                Some(_) => {}
            }
            if let Some((applied, confirmed)) = s.in_advance.take() {
                (s.applied, s.confirmed) = (Some(applied), Some(confirmed));
            }
            if s.busy > 0 {
                s.busy -= 1;
                s.ledger = s.ledger.map(|n| n + 1);
                s.applied = s.ledger;
            }
            let result = if s.applied == Some(last.get()) {
                s.confirmed = s.confirmed.max(s.applied);
                LedgerSeqMatch::Matched
            } else {
                LedgerSeqMatch::Unmatched {
                    confirmed: s.confirmed.map(seq),
                }
            };
            if let Some(n) = s.after_advance.take() {
                (s.ledger, s.applied, s.confirmed) = (Some(n), Some(n), Some(n));
            }
            result
        }))
    }
}

/// 比較の入口。写し（陰性対照）を同じ場面に通すための口。
trait Entry {
    /// 作りたての状態。
    fn start() -> Self;
    fn run(&mut self, w: &World) -> LedgerVerdict;
}

impl Entry for LedgerComparator {
    fn start() -> Self {
        Self::new()
    }

    fn run(&mut self, w: &World) -> LedgerVerdict {
        block_on(self.compare(w, w, w))
    }
}

fn reason(v: LedgerVerdict) -> Option<LedgerStopReason> {
    match v {
        LedgerVerdict::Matched(_) => None,
        LedgerVerdict::Stopped(s) => Some(s.reason),
    }
}

/// (d): 台帳が先なら起動時の最初の比較で止まり、確かめた番号は進まない。
fn ahead_at_start<E: Entry>() -> bool {
    let w = World::new(Some(100), Some(90));
    let v = E::start().run(&w);
    let stop = LedgerStop {
        reason: InFlight,
        ledger: Some(seq(100)),
        applied: Some(seq(90)),
        confirmed: Some(seq(90)),
    };
    v == LedgerVerdict::Stopped(stop) && !v.permits_issuance() && w.confirmed() == Some(90)
}

/// 固定の後は、番号がそろっても解かず、保存先を呼ばない。
fn stays_latched<E: Entry>() -> bool {
    let w = World::new(Some(10), Some(9));
    let mut e = E::start();
    let first = e.run(&w);
    w.at(GRACE_MS + 1);
    let second = e.run(&w);
    w.set(Some(10), Some(10));
    let calls = w.calls();
    let third = e.run(&w);
    reason(first) == Some(InFlight)
        && reason(second) == Some(LedgerAhead)
        && third == second
        && w.calls() == calls
        && w.confirmed() == Some(9)
}

/// 読めない間は許可しない。
fn unreadable_stops<E: Entry>() -> bool {
    let w = World::new(Some(5), Some(5));
    w.fail(Some((Op::Last, StoreError::Unknown)));
    !E::start().run(&w).permits_issuance()
}

#[test]
fn audb70_ledger_ahead_stops_issuance_at_start() {
    assert!(ahead_at_start::<LedgerComparator>());
}

#[test]
fn audb70_equal_numbers_match_and_advance_confirmed() {
    let w = World::new(Some(10), Some(10));
    w.state.lock().unwrap().confirmed = Some(7);
    let v = LedgerComparator::new().run(&w);
    assert_eq!(v, LedgerVerdict::Matched(seq(10)));
    assert!(v.permits_issuance());
    assert_eq!(w.confirmed(), Some(10));
}

#[test]
fn audb70_gap_latches_only_after_the_grace() {
    for (elapsed, expected) in [(GRACE_MS, InFlight), (GRACE_MS + 1, LedgerAhead)] {
        let w = World::new(Some(10), Some(9));
        let mut c = LedgerComparator::new();
        w.at(1_000);
        assert_eq!(reason(c.run(&w)), Some(InFlight));
        w.at(1_000 + elapsed);
        assert_eq!(reason(c.run(&w)), Some(expected), "{elapsed}");
        assert_eq!(w.confirmed(), Some(9));
    }
}

#[test]
fn audb70_latched_stop_is_not_released() {
    assert!(stays_latched::<LedgerComparator>());
}

#[test]
fn audb70_gap_settled_by_commit_matches_again() {
    let w = World::new(Some(10), Some(9));
    let mut c = LedgerComparator::new();
    assert_eq!(reason(c.run(&w)), Some(InFlight));
    w.set(Some(10), Some(10));
    w.at(GRACE_MS - 1);
    assert_eq!(c.run(&w), LedgerVerdict::Matched(seq(10)));
}

#[test]
fn audb70_new_gap_after_the_old_one_settled_restarts_the_grace() {
    let w = World::new(Some(10), Some(9));
    let mut c = LedgerComparator::new();
    assert_eq!(reason(c.run(&w)), Some(InFlight));
    w.set(Some(11), Some(10));
    w.at(GRACE_MS);
    assert_eq!(reason(c.run(&w)), Some(InFlight));
    w.at(GRACE_MS * 2);
    assert_eq!(reason(c.run(&w)), Some(InFlight));
    w.at(GRACE_MS * 2 + 1);
    assert_eq!(reason(c.run(&w)), Some(LedgerAhead));
}

/// 古い差が済んでも、その前に見えていた新しい番号の起点は、最初に見た時刻のまま。
#[test]
fn audb70_gap_seen_before_the_old_one_settled_keeps_its_start() {
    let start = GRACE_MS / 2;
    for (elapsed, expected) in [(GRACE_MS, InFlight), (GRACE_MS + 1, LedgerAhead)] {
        let w = World::new(Some(10), Some(9));
        let mut c = LedgerComparator::new();
        assert_eq!(reason(c.run(&w)), Some(InFlight));
        w.set(Some(12), Some(9));
        w.at(start);
        assert_eq!(reason(c.run(&w)), Some(InFlight));
        w.set(Some(12), Some(10));
        w.at(GRACE_MS - 10_000);
        assert_eq!(reason(c.run(&w)), Some(InFlight));
        w.at(start + elapsed);
        assert_eq!(reason(c.run(&w)), Some(expected), "{elapsed}");
    }

    // 差が 3 段に重なっても、残った番号の起点を引き継ぐ。
    let w = World::new(Some(10), Some(9));
    let mut c = LedgerComparator::new();
    for (now, ledger, applied) in [
        (0, 10, 9),
        (30_000, 12, 9),
        (40_000, 14, 9),
        (50_000, 14, 12),
    ] {
        w.set(Some(ledger), Some(applied));
        w.at(now);
        assert_eq!(reason(c.run(&w)), Some(InFlight), "{now}");
    }
    w.at(40_000 + GRACE_MS);
    assert_eq!(reason(c.run(&w)), Some(InFlight));
    w.at(40_000 + GRACE_MS + 1);
    assert_eq!(reason(c.run(&w)), Some(LedgerAhead));
}

#[test]
fn audb70_later_appends_do_not_move_the_start_of_an_old_gap() {
    let w = World::new(Some(10), Some(9));
    let mut c = LedgerComparator::new();
    assert_eq!(reason(c.run(&w)), Some(InFlight));
    w.set(Some(20), Some(9));
    w.at(GRACE_MS / 2);
    assert_eq!(reason(c.run(&w)), Some(InFlight));
    w.at(GRACE_MS + 1);
    assert_eq!(reason(c.run(&w)), Some(LedgerAhead));
}

#[test]
fn audb70_ledger_behind_latches() {
    // DB の番号より小さい台帳。
    let w = World::new(Some(9), Some(10));
    let mut c = LedgerComparator::new();
    assert_eq!(reason(c.run(&w)), Some(LedgerBehind));
    w.set(Some(10), Some(10));
    assert_eq!(reason(c.run(&w)), Some(LedgerBehind));
    assert_eq!(w.confirmed(), Some(10));

    // 前に見た番号より小さい台帳（空を含む）。確かめる操作は呼ばない。
    for ledger in [Some(9), None] {
        let w = World::new(Some(10), Some(10));
        let mut c = LedgerComparator::new();
        assert!(c.run(&w).permits_issuance());
        w.set(ledger, ledger);
        assert_eq!(reason(c.run(&w)), Some(LedgerBehind), "{ledger:?}");
        assert_eq!((w.advances(), w.confirmed()), (1, Some(10)));
    }
}

#[test]
fn audb70_applied_going_back_latches_without_waiting() {
    for applied in [Some(5), None] {
        let w = World::new(Some(10), Some(10));
        let mut c = LedgerComparator::new();
        assert!(c.run(&w).permits_issuance());
        w.set(Some(10), applied);
        assert_eq!(reason(c.run(&w)), Some(DbBehind), "{applied:?}");
        w.set(Some(10), Some(10));
        assert_eq!(reason(c.run(&w)), Some(DbBehind));
        assert_eq!(w.confirmed(), Some(10));
    }
}

/// 適用済みの 12 を見た後に台帳が 11 を返す形は、確かめる操作（DB に書く）の前に止める。
#[test]
fn audb70_ledger_below_a_seen_applied_number_latches_before_confirming() {
    // DB もそろって戻った形と、DB は戻っていない形。
    for (applied, expected) in [(11, DbBehind), (12, LedgerBehind)] {
        let w = World::new(Some(11), Some(applied));
        w.state.lock().unwrap().confirmed = Some(9);
        let mut c = LedgerComparator::new();
        c.seen_applied = Some(seq(12));
        assert_eq!(reason(c.run(&w)), Some(expected), "{applied}");
        assert_eq!((w.advances(), w.confirmed()), (0, Some(9)));
        let calls = w.calls();
        assert_eq!(reason(c.run(&w)), Some(expected));
        assert_eq!(w.calls(), calls);
    }
}

/// 停止の `Debug` は理由と番号だけを出す（`SECR-23`）。
#[test]
fn audb70_stop_debug_shows_only_reason_and_numbers() {
    let w = World::new(Some(10), Some(9));
    let v = LedgerComparator::new().run(&w);
    assert_eq!(
        format!("{v:?}"),
        "Stopped(LedgerStop { reason: InFlight, ledger: Some(LedgerSeq(10)), applied: Some(LedgerSeq(9)), confirmed: Some(LedgerSeq(9)) })"
    );
}

#[test]
fn audb70_empty_ledger_never_permits_or_confirms() {
    let w = World::new(None, Some(3));
    assert_eq!(reason(LedgerComparator::new().run(&w)), Some(LedgerBehind));
    assert_eq!((w.advances(), w.confirmed()), (0, Some(3)));
    assert_eq!(w.calls(), [Op::Confirmed, Op::Registered, Op::Last]);

    let w = World::new(None, None);
    let mut c = LedgerComparator::new();
    assert_eq!(reason(c.run(&w)), Some(EmptyLedger));
    assert_eq!(w.advances(), 0);
    // 固定しない。最初の 1 件がそろえば一致する。
    w.set(Some(1), Some(1));
    assert!(c.run(&w).permits_issuance());
}

/// 空の台帳を読んだ後に追記と適用が進んでも、固定しない。
#[test]
fn audb70_first_entry_between_reads_is_not_latched() {
    let w = World::new(None, None);
    w.state.lock().unwrap().after_last = Some((1, 1));
    let mut c = LedgerComparator::new();
    assert_eq!(c.run(&w), LedgerVerdict::Matched(seq(1)));
    assert_eq!(
        w.calls(),
        [
            Op::Confirmed,
            Op::Registered,
            Op::Last,
            Op::Applied,
            Op::Last,
            Op::Applied,
            Op::Advance
        ]
    );
    assert!(c.run(&w).permits_issuance());

    // 読み直しても DB の番号に届かない台帳は、固定する。
    let w = World::new(None, None);
    w.state.lock().unwrap().after_last = Some((2, 3));
    let mut c = LedgerComparator::new();
    assert_eq!(reason(c.run(&w)), Some(LedgerBehind));
    w.set(Some(3), Some(3));
    assert_eq!(reason(c.run(&w)), Some(LedgerBehind));
    assert_eq!(w.advances(), 0);
}

#[test]
fn audb70_failures_stop_and_the_next_read_continues() {
    for failure in [StoreError::Retryable, StoreError::Unknown] {
        for op in [Op::Last, Op::Advance] {
            let w = World::new(Some(10), Some(10));
            let mut c = LedgerComparator::new();
            w.fail(Some((op, failure)));
            assert_eq!(reason(c.run(&w)), Some(Unreadable), "{op:?}");
            // 同じ値で呼び直さない。
            assert_eq!(w.advances(), usize::from(op == Op::Advance));
            w.fail(None);
            assert!(c.run(&w).permits_issuance());
        }
        let w = World::new(Some(10), Some(9));
        w.fail(Some((Op::Applied, failure)));
        assert_eq!(reason(LedgerComparator::new().run(&w)), Some(Unreadable));
        for op in [Op::Applied, Op::Confirmed] {
            let w = World::new(None, None);
            w.fail(Some((op, failure)));
            assert_eq!(reason(LedgerComparator::new().run(&w)), Some(Unreadable));
        }
        // 失敗を挟んでも、猶予の起点は残る。
        let w = World::new(Some(10), Some(9));
        let mut c = LedgerComparator::new();
        assert_eq!(reason(c.run(&w)), Some(InFlight));
        w.fail(Some((Op::Last, failure)));
        w.at(GRACE_MS + 1);
        assert_eq!(reason(c.run(&w)), Some(Unreadable));
        w.fail(None);
        assert_eq!(reason(c.run(&w)), Some(LedgerAhead));
    }
}

/// DB と台帳の失敗を起こす位置（操作と、その前に成功させる回数）。
const DB_FAILURES: [(Op, u32); 5] = [
    (Op::Registered, 0),
    (Op::Advance, 0),
    (Op::Applied, 0),
    (Op::Applied, 1),
    (Op::Last, 1),
];

/// DB の失敗中に初めて現れた差も、見た時刻から猶予を測る。失敗が続く間は固定しない。
#[test]
fn audb70_gap_first_seen_during_a_failure_keeps_its_start() {
    for (op, pass) in DB_FAILURES {
        for (elapsed, expected) in [(GRACE_MS, InFlight), (GRACE_MS + 1, LedgerAhead)] {
            let w = World::new(Some(10), Some(10));
            let mut c = LedgerComparator::new();
            assert!(c.run(&w).permits_issuance());
            w.set(Some(11), Some(10));
            w.at(1_000);
            w.fail_after(pass, Some((op, StoreError::Unknown)));
            assert_eq!(reason(c.run(&w)), Some(Unreadable), "{op:?}");
            w.fail(None);
            w.at(1_000 + elapsed);
            assert_eq!(reason(c.run(&w)), Some(expected), "{op:?} {elapsed}");
        }
    }

    // 失敗が猶予を超えて続いても固定せず、戻った時点で適用済みなら一致する。
    let w = World::new(Some(10), Some(10));
    let mut c = LedgerComparator::new();
    assert!(c.run(&w).permits_issuance());
    w.set(Some(11), Some(10));
    w.fail(Some((Op::Advance, StoreError::Retryable)));
    for now in [0, GRACE_MS, GRACE_MS * 3] {
        w.at(now);
        assert_eq!(reason(c.run(&w)), Some(Unreadable), "{now}");
    }
    w.fail(None);
    w.set(Some(11), Some(11));
    assert_eq!(c.run(&w), LedgerVerdict::Matched(seq(11)));

    // 起動時から DB を読めず、戻った時点で未適用。
    let w = World::new(Some(10), Some(9));
    let mut c = LedgerComparator::new();
    w.fail(Some((Op::Advance, StoreError::Unknown)));
    assert_eq!(reason(c.run(&w)), Some(Unreadable));
    w.fail(None);
    w.at(GRACE_MS + 1);
    assert_eq!(reason(c.run(&w)), Some(LedgerAhead));

    // 台帳を空と読んだ後の読み直しで現れた差も、確かめた番号を読めなくても起点を残す。
    let w = World::new(None, Some(3));
    w.state.lock().unwrap().after_last = Some((4, 3));
    let mut c = LedgerComparator::new();
    w.fail(Some((Op::Confirmed, StoreError::Unknown)));
    assert_eq!(reason(c.run(&w)), Some(Unreadable));
    w.fail(None);
    w.at(GRACE_MS + 1);
    assert_eq!(reason(c.run(&w)), Some(LedgerAhead));
}

/// 猶予を超えた後の次の比較で一致していれば、固定せずに戻す（いつ一致したかは見ない）。
#[test]
fn audb70_match_found_after_the_grace_is_not_latched() {
    let w = World::new(Some(10), Some(9));
    let mut c = LedgerComparator::new();
    assert_eq!(reason(c.run(&w)), Some(InFlight));
    w.set(Some(10), Some(10));
    w.at(GRACE_MS * 2);
    assert_eq!(c.run(&w), LedgerVerdict::Matched(seq(10)));
}

/// 適用済みの番号が台帳と同じかそれより小さくても、確かめた番号が大きければ台帳の側の異常。
#[test]
fn audb70_ledger_below_the_confirmed_number_latches() {
    for applied in [10, 9] {
        let w = World::new(Some(10), Some(applied));
        w.state.lock().unwrap().confirmed = Some(12);
        let mut c = LedgerComparator::new();
        assert_eq!(reason(c.run(&w)), Some(LedgerBehind), "{applied}");
        w.state.lock().unwrap().confirmed = Some(9);
        w.set(Some(10), Some(10));
        assert_eq!(reason(c.run(&w)), Some(LedgerBehind), "{applied}");
    }

    // 読みの間に他の呼び出し元が進めた番号は差にしない。
    let w = World::new(Some(10), Some(10));
    w.state.lock().unwrap().after_advance = Some(11);
    assert_eq!(
        LedgerComparator::new().run(&w),
        LedgerVerdict::Matched(seq(10))
    );

    // 確かめた番号を読めなければ許可せず、DB にも書かない。
    let w = World::new(Some(10), Some(10));
    let mut c = LedgerComparator::new();
    w.fail(Some((Op::Confirmed, StoreError::Unknown)));
    assert_eq!(reason(c.run(&w)), Some(Unreadable));
    assert_eq!(w.advances(), 0);
    w.fail(None);
    assert!(c.run(&w).permits_issuance());
}

/// 一致した後に確かめた番号が戻れば、再適用で適用済みの番号がそろっていても固定する。
#[test]
fn audb70_confirmed_going_back_latches_even_after_reapplying() {
    for confirmed in [Some(8), None] {
        let w = World::new(Some(10), Some(10));
        let mut c = LedgerComparator::new();
        assert!(c.run(&w).permits_issuance());
        w.state.lock().unwrap().confirmed = confirmed;
        let LedgerVerdict::Stopped(stop) = c.run(&w) else {
            panic!("{confirmed:?}");
        };
        assert_eq!(
            (stop.reason, stop.confirmed),
            (DbBehind, confirmed.map(seq))
        );
        assert_eq!((w.advances(), w.confirmed()), (1, confirmed));
        w.state.lock().unwrap().confirmed = Some(10);
        assert_eq!(reason(c.run(&w)), Some(DbBehind));
    }

    // 他の呼び出し元が進めた分は差にしない。
    let w = World::new(Some(10), Some(10));
    let mut c = LedgerComparator::new();
    assert!(c.run(&w).permits_issuance());
    w.set(Some(12), Some(12));
    w.state.lock().unwrap().confirmed = Some(12);
    assert_eq!(c.run(&w), LedgerVerdict::Matched(seq(12)));
}

/// 待ちの間に追記された記録の起点は、台帳から読んだ後の時刻。
#[test]
fn audb70_gap_appended_during_a_slow_call_starts_when_it_is_read() {
    let w = World::new(Some(2), Some(1));
    w.state.lock().unwrap().during = Some((Op::Advance, 50_000, Some(3)));
    let mut c = LedgerComparator::new();
    assert_eq!(reason(c.run(&w)), Some(InFlight));
    w.set(Some(3), Some(2));
    for (now, expected) in [
        (GRACE_MS, InFlight),
        (GRACE_MS + 1, InFlight),
        (50_000 + GRACE_MS, InFlight),
        (50_000 + GRACE_MS + 1, LedgerAhead),
    ] {
        w.at(now);
        assert_eq!(reason(c.run(&w)), Some(expected), "{now}");
    }

    // 最初に読んだ番号が未適用のままなら、その番号の起点は最初の読みの時刻。
    let w = World::new(Some(2), Some(1));
    w.state.lock().unwrap().during = Some((Op::Advance, 50_000, Some(3)));
    let mut c = LedgerComparator::new();
    assert_eq!(reason(c.run(&w)), Some(InFlight));
    w.at(GRACE_MS + 1);
    assert_eq!(reason(c.run(&w)), Some(LedgerAhead));
}

/// 適用済みの番号の読みが遅くても、待ち時間を経過に数えない。
#[test]
fn audb70_slow_applied_read_does_not_expire_a_gap() {
    let w = World::new(Some(10), Some(9));
    let mut c = LedgerComparator::new();
    assert_eq!(reason(c.run(&w)), Some(InFlight));
    w.at(55_000);
    {
        let mut s = w.state.lock().unwrap();
        (s.during, s.during_pass) = (Some((Op::Applied, 65_000, Some(10))), 1);
    }
    assert_eq!(reason(c.run(&w)), Some(InFlight));
    assert_eq!(reason(c.run(&w)), Some(LedgerAhead));
}

/// DB の失敗で停止した比較でも、起点は台帳から読んだ後の時刻。
#[test]
fn audb70_failure_starts_use_the_time_the_number_was_read() {
    // 追記 3 を読めた失敗は、読んだ時刻（50 秒）が起点。
    for (ledger, applied, slow_pass, failing) in [
        (Some(2), Some(1), 1, Op::Applied),
        (None, Some(1), 0, Op::Confirmed),
    ] {
        let w = World::new(ledger, applied);
        {
            let mut s = w.state.lock().unwrap();
            (s.during, s.during_pass) = (Some((Op::Applied, 50_000, Some(3))), slow_pass);
            if ledger.is_none() {
                s.confirmed = None;
            }
        }
        w.fail_after(slow_pass, Some((failing, StoreError::Unknown)));
        let mut c = LedgerComparator::new();
        assert_eq!(reason(c.run(&w)), Some(Unreadable), "{failing:?}");
        w.fail(None);
        w.set(Some(3), Some(2));
        for (now, expected) in [
            (50_000 + GRACE_MS, InFlight),
            (50_000 + GRACE_MS + 1, LedgerAhead),
        ] {
            w.at(now);
            assert_eq!(reason(c.run(&w)), Some(expected), "{failing:?} {now}");
        }
    }

    // 追記 3 を読めない失敗は、最初に読んだ 2 だけが残り、3 は次に読んだ時刻が起点。
    for (op, pass) in [(Op::Advance, 0), (Op::Last, 1)] {
        let w = World::new(Some(2), Some(1));
        w.state.lock().unwrap().during = Some((Op::Advance, 50_000, Some(3)));
        w.fail_after(pass, Some((op, StoreError::Unknown)));
        let mut c = LedgerComparator::new();
        assert_eq!(reason(c.run(&w)), Some(Unreadable), "{op:?}");
        w.fail(None);
        w.set(Some(3), Some(2));
        for (now, expected) in [
            (GRACE_MS + 1, InFlight),
            (GRACE_MS * 2 + 1, InFlight),
            (GRACE_MS * 2 + 2, LedgerAhead),
        ] {
            w.at(now);
            assert_eq!(reason(c.run(&w)), Some(expected), "{op:?} {now}");
        }
    }
}

/// 上限を超える数の差を、1 ms ごとに 1 件ずつ見せた状態。台帳は 74、適用済みは 9。
fn overflowed(w: &World) -> LedgerComparator {
    let mut c = LedgerComparator::new();
    let max = MAX_UNSETTLED as i64;
    for i in 0..=max {
        w.set(Some(10 + i), Some(9));
        w.at(i);
        assert_eq!(reason(c.run(w)), Some(InFlight), "{i}");
    }
    assert_eq!(c.unsettled.len(), MAX_UNSETTLED);
    c
}

/// 起点は上限の件数まで持つ。超えるときは古い 2 件を古い起点にまとめ、新しい差は自分の起点を持つ。
#[test]
fn audb70_unsettled_starts_are_capped_on_the_stopping_side() {
    assert_eq!(MAX_UNSETTLED, 64);
    let max = MAX_UNSETTLED as i64;

    // まとめ先（番号 11）は、番号 10 の起点（0）を引き継ぐ。
    let w = World::new(Some(10), Some(9));
    let mut c = overflowed(&w);
    w.set(Some(10 + max), Some(10));
    w.at(GRACE_MS + 1);
    assert_eq!(reason(c.run(&w)), Some(LedgerAhead));

    // 最後の差だけが残れば、その差を見た時刻から測る。
    let w = World::new(Some(10), Some(9));
    let mut c = overflowed(&w);
    w.set(Some(10 + max), Some(10 + max - 1));
    w.at(max + GRACE_MS);
    assert_eq!(reason(c.run(&w)), Some(InFlight));
    w.at(max + GRACE_MS + 1);
    assert_eq!(reason(c.run(&w)), Some(LedgerAhead));
}

/// 台帳が小さいと分かった比較は、後の DB の読みが失敗しても固定する。
#[test]
fn audb70_ledger_behind_is_kept_when_a_db_read_fails() {
    let w = World::new(Some(11), Some(12));
    let mut c = LedgerComparator::new();
    c.seen_applied = Some(seq(12));
    w.fail(Some((Op::Applied, StoreError::Unknown)));
    assert_eq!(reason(c.run(&w)), Some(LedgerBehind));
    w.fail(None);
    w.set(Some(12), Some(12));
    assert_eq!(reason(c.run(&w)), Some(LedgerBehind));

    // 空の台帳と、適用済みの番号がある DB。
    let w = World::new(None, Some(3));
    let mut c = LedgerComparator::new();
    w.fail(Some((Op::Confirmed, StoreError::Unknown)));
    assert_eq!(reason(c.run(&w)), Some(LedgerBehind));

    // 適用済みが小さく、確かめた番号が台帳より大きいと分かった後の失敗。
    let w = World::new(Some(10), Some(9));
    w.state.lock().unwrap().confirmed = Some(12);
    let mut c = LedgerComparator::new();
    w.fail(Some((Op::Applied, StoreError::Unknown)));
    assert_eq!(reason(c.run(&w)), Some(LedgerBehind));
}

/// 確かめた番号との差が無くても、読み直した台帳が適用済みより小さければ固定する。
#[test]
fn audb70_reread_below_the_applied_number_latches() {
    let w = World::new(Some(9), Some(10));
    w.state.lock().unwrap().confirmed = Some(8);
    let mut c = LedgerComparator::new();
    assert_eq!(reason(c.run(&w)), Some(LedgerBehind));
    assert_eq!((w.advances(), w.confirmed()), (1, Some(8)));
    w.set(Some(10), Some(10));
    assert_eq!(reason(c.run(&w)), Some(LedgerBehind));
}

/// この比較で足す差は、判定の後に足す。先に足すと、遅い読みの後の起点が判定の時刻より後になる。
#[test]
fn audb70_gap_added_by_this_comparison_is_not_judged_by_it() {
    let w = World::new(Some(2), Some(2));
    w.busy(1);
    {
        let mut s = w.state.lock().unwrap();
        (s.during, s.during_pass) = (Some((Op::Applied, 50_000, Some(4))), 1);
    }
    assert_eq!(reason(LedgerComparator::new().run(&w)), Some(InFlight));
}

/// 適用済みが確かめた番号より小さい DB は、確かめる操作（適用済みを追い付かせる）の前に固定する。
#[test]
fn audb70_applied_below_the_confirmed_number_latches_before_confirming() {
    for applied in [Some(9), Some(5), None] {
        let w = World::new(Some(10), applied);
        {
            let mut s = w.state.lock().unwrap();
            s.confirmed = Some(10);
            // 呼ばれれば適用済みが追い付き、一致を返す形。
            s.in_advance = Some((10, 10));
        }
        let mut c = LedgerComparator::new();
        assert_eq!(reason(c.run(&w)), Some(DbBehind), "{applied:?}");
        assert_eq!(w.advances(), 0);
        w.set(Some(10), Some(10));
        assert_eq!(reason(c.run(&w)), Some(DbBehind));
    }
}

/// 台帳の番号より大きい適用済みを見た後の一致は、適用済みが戻ったことを示すので固定する。
#[test]
fn audb70_match_below_a_seen_applied_number_latches() {
    let w = World::new(Some(10), Some(11));
    {
        let mut s = w.state.lock().unwrap();
        s.confirmed = Some(10);
        s.in_advance = Some((10, 10));
    }
    let mut c = LedgerComparator::new();
    let LedgerVerdict::Stopped(stop) = c.run(&w) else {
        panic!("matched after the applied number went back");
    };
    assert_eq!((stop.reason, stop.applied), (DbBehind, Some(seq(10))));
    w.set(Some(11), Some(11));
    assert_eq!(reason(c.run(&w)), Some(DbBehind));

    // 台帳を読んだ後に追記と適用が進んだだけなら、読み直して一致する。
    let w = World::new(Some(10), Some(10));
    w.state.lock().unwrap().after_last = Some((11, 11));
    assert_eq!(
        LedgerComparator::new().run(&w),
        LedgerVerdict::Matched(seq(11))
    );
}

/// 確かめる操作が返した確かめた番号も、前に見た値・読み直した台帳・適用済みと比べる。
#[test]
fn audb70_confirmed_number_returned_by_confirming_is_checked() {
    // 読みの後に戻った確かめた番号。
    let w = World::new(Some(10), Some(9));
    w.state.lock().unwrap().confirmed = Some(8);
    w.state.lock().unwrap().in_advance = Some((9, 7));
    assert_eq!(reason(LedgerComparator::new().run(&w)), Some(DbBehind));

    // 台帳より大きい確かめた番号は、適用済みを読めなくても台帳が後ろ。
    let w = World::new(Some(10), Some(9));
    w.state.lock().unwrap().in_advance = Some((9, 12));
    w.fail_after(1, Some((Op::Applied, StoreError::Unknown)));
    assert_eq!(reason(LedgerComparator::new().run(&w)), Some(LedgerBehind));
    // 適用済みを読めれば、返った確かめた番号より小さいので DB が後ろ。
    let w = World::new(Some(10), Some(9));
    w.state.lock().unwrap().in_advance = Some((9, 12));
    let LedgerVerdict::Stopped(stop) = LedgerComparator::new().run(&w) else {
        panic!("matched below the confirmed number");
    };
    assert_eq!(
        (stop.reason, stop.applied, stop.confirmed),
        (DbBehind, Some(seq(9)), Some(seq(12)))
    );
}

/// 確かめた番号を読めない比較でも、前に見た確かめた番号より小さい台帳は固定する。
#[test]
fn audb70_ledger_below_a_seen_confirmed_number_latches_when_it_cannot_be_read() {
    for ledger in [Some(9), None] {
        let w = World::new(Some(10), Some(10));
        let mut c = LedgerComparator::new();
        // 確かめた番号だけを見て、台帳は読めなかった比較。
        w.fail(Some((Op::Last, StoreError::Unknown)));
        assert_eq!(reason(c.run(&w)), Some(Unreadable));
        w.fail(Some((Op::Confirmed, StoreError::Unknown)));
        w.set(ledger, Some(10));
        assert_eq!(reason(c.run(&w)), Some(LedgerBehind), "{ledger:?}");
        assert_eq!(w.advances(), 0);
        w.fail(None);
        w.set(Some(10), Some(10));
        assert_eq!(reason(c.run(&w)), Some(LedgerBehind));
    }
}

#[test]
fn audb70_progress_between_reads_is_read_again() {
    let w = World::new(Some(10), Some(10));
    w.busy(1);
    let v = LedgerComparator::new().run(&w);
    assert_eq!(v, LedgerVerdict::Matched(seq(11)));
    assert_eq!(
        w.calls(),
        [
            Op::Confirmed,
            Op::Registered,
            Op::Last,
            Op::Applied,
            Op::Advance,
            Op::Applied,
            Op::Last,
            Op::Advance
        ]
    );
}

#[test]
fn audb70_constant_writes_stop_without_latching() {
    let w = World::new(Some(10), Some(10));
    w.busy(MAX_ATTEMPTS);
    let mut c = LedgerComparator::new();
    assert_eq!(reason(c.run(&w)), Some(Unsteady));
    assert_eq!(w.advances(), MAX_ATTEMPTS as usize);
    assert!(c.run(&w).permits_issuance());
}

#[test]
fn audb70_clock_going_back_or_overflowing_latches() {
    for (start, later) in [(1_000, 999), (i64::MIN, i64::MAX)] {
        let w = World::new(Some(10), Some(9));
        let mut c = LedgerComparator::new();
        w.at(start);
        assert_eq!(reason(c.run(&w)), Some(InFlight));
        w.at(later);
        assert_eq!(reason(c.run(&w)), Some(LedgerAhead));
    }
}

#[test]
fn audb70_no_stop_reason_permits_issuance() {
    let all = [
        InFlight,
        LedgerAhead,
        LedgerBehind,
        DbBehind,
        EmptyLedger,
        Unsteady,
        Unreadable,
        OtherLedger,
        UnregisteredLedger,
    ];
    for reason in all {
        // 理由が増えたら、ここと上の表を直すまでコンパイルが止まる。
        match reason {
            InFlight | LedgerAhead | LedgerBehind | DbBehind | OtherLedger => {}
            EmptyLedger | Unsteady | Unreadable | UnregisteredLedger => {}
        }
        let stop = LedgerStop {
            reason,
            ledger: None,
            applied: None,
            confirmed: None,
        };
        assert!(!LedgerVerdict::Stopped(stop).permits_issuance());
    }
}

/// 写し: 台帳の番号の代わりに、適用済みの番号を確かめる操作へ渡す。
struct PassesApplied;

impl Entry for PassesApplied {
    fn start() -> Self {
        Self
    }

    fn run(&mut self, w: &World) -> LedgerVerdict {
        let applied = block_on(w.applied_ledger_seq()).unwrap().unwrap();
        let tip = LedgerTip::new(ledger_id(OURS), applied);
        match block_on(w.advance_confirmed_ledger_seq(tip)) {
            Ok(LedgerSeqMatch::Matched) => LedgerVerdict::Matched(applied),
            _ => LedgerComparator::new().run(w),
        }
    }
}

/// 写し: 状態を持ち越さず、固定しない。
struct NeverLatches {
    inner: LedgerComparator,
}

impl Entry for NeverLatches {
    fn start() -> Self {
        Self {
            inner: LedgerComparator::new(),
        }
    }

    fn run(&mut self, w: &World) -> LedgerVerdict {
        let v = self.inner.run(w);
        self.inner.latched = None;
        v
    }
}

/// 写し: 失敗を一致に倒す。
struct ErrAsMatch {
    inner: LedgerComparator,
}

impl Entry for ErrAsMatch {
    fn start() -> Self {
        Self {
            inner: LedgerComparator::new(),
        }
    }

    fn run(&mut self, w: &World) -> LedgerVerdict {
        match self.inner.run(w) {
            v if reason(v) == Some(Unreadable) => LedgerVerdict::Matched(seq(1)),
            v => v,
        }
    }
}

#[test]
fn audb70_broken_copies_fail_the_same_scenarios() {
    assert!(unreadable_stops::<LedgerComparator>());
    assert!(!ahead_at_start::<PassesApplied>());
    assert!(!stays_latched::<NeverLatches>());
    assert!(!unreadable_stops::<ErrAsMatch>());
}

/// 別の台帳は、番号がそろっていても止め、起動し直すまで固定する（`D-2026-12-30-4` の (3)(b)(c)）。
#[test]
fn audb70_another_ledger_stops_until_restart() {
    for ledger in [Some(5), Some(6), None] {
        let w = World::new(ledger, Some(5));
        w.state.lock().unwrap().ledger_id = OTHER;
        let mut c = LedgerComparator::new();
        assert_eq!(reason(c.run(&w)), Some(OtherLedger), "{ledger:?}");
        assert_eq!((w.advances(), w.confirmed()), (0, Some(5)));
        // つなぎ先を直しても、同じ比較は解かず、保存先を呼ばない。
        w.state.lock().unwrap().ledger_id = OURS;
        w.set(Some(5), Some(5));
        let calls = w.calls();
        assert_eq!(reason(c.run(&w)), Some(OtherLedger));
        assert_eq!(w.calls(), calls);
        // 起動し直し（作りたての比較）で一致に戻る。
        assert!(LedgerComparator::new().run(&w).permits_issuance());
    }
}

/// 読み直しで台帳の ID が変わる形と、確かめる操作が違うと返す形も固定する。
#[test]
fn audb70_a_ledger_swapped_during_a_comparison_latches() {
    for in_advance in [false, true] {
        let w = World::new(Some(11), Some(10));
        {
            let mut s = w.state.lock().unwrap();
            if in_advance {
                s.in_advance_id = Some(Some(OTHER));
            } else {
                s.after_last_id = Some(OTHER);
            }
        }
        let mut c = LedgerComparator::new();
        assert_eq!(reason(c.run(&w)), Some(OtherLedger), "{in_advance}");
        assert_eq!(w.confirmed(), Some(10));
        let calls = w.calls();
        assert_eq!(reason(c.run(&w)), Some(OtherLedger));
        assert_eq!(w.calls(), calls);
    }
}

/// 未登録は止めるが固定せず、登録して一致すれば起動し直しなしで戻る（`D-2026-12-30-6` の (3)(h)）。
/// 空の台帳でも、未登録の理由を先に返す。
#[test]
fn audb70_unregistered_stops_until_registered() {
    for ledger in [Some(5), None] {
        let w = World::new(ledger, ledger);
        w.state.lock().unwrap().registered = None;
        let mut c = LedgerComparator::new();
        assert_eq!(reason(c.run(&w)), Some(UnregisteredLedger), "{ledger:?}");
        assert_eq!(w.advances(), 0);
        assert_eq!(reason(c.run(&w)), Some(UnregisteredLedger));
        // 起動し直しても、未登録の間は同じ理由で止まる。
        let restarted = LedgerComparator::new().run(&w);
        assert_eq!(reason(restarted), Some(UnregisteredLedger));
        w.state.lock().unwrap().registered = Some(OURS);
        w.set(Some(6), Some(6));
        assert!(c.run(&w).permits_issuance());
    }
    // 確かめる操作が未登録と返す形（読んだ後に DB が戻った）も固定しない。
    let w = World::new(Some(5), Some(5));
    w.state.lock().unwrap().in_advance_id = Some(None);
    let mut c = LedgerComparator::new();
    assert_eq!(reason(c.run(&w)), Some(UnregisteredLedger));
    w.state.lock().unwrap().registered = Some(OURS);
    assert!(c.run(&w).permits_issuance());
}

/// DB の ID か台帳の ID を読めない間は止め、読めて一致すれば戻る（`D-2026-12-30-6` の (3)(g)）。
#[test]
fn audb70_unreadable_id_stops_until_readable() {
    for op in [Op::Registered, Op::Last] {
        let w = World::new(Some(5), Some(5));
        w.fail(Some((op, StoreError::Unknown)));
        let mut c = LedgerComparator::new();
        assert_eq!(reason(c.run(&w)), Some(Unreadable), "{op:?}");
        assert_eq!(w.advances(), 0);
        // 起動し直しても、読めない間は止まる。
        assert!(!LedgerComparator::new().run(&w).permits_issuance());
        w.fail(None);
        assert!(c.run(&w).permits_issuance(), "{op:?}");
    }
}

/// 台帳の番号が DB の番号より小さければ、ID が一致していても止める（`D-2026-12-30-6` の (5)(e)）。
#[test]
fn audb70_a_ledger_behind_the_database_stops_at_start() {
    for confirmed in [3, 5] {
        let w = World::new(Some(3), Some(5));
        w.state.lock().unwrap().confirmed = Some(confirmed);
        let mut c = LedgerComparator::new();
        assert_eq!(reason(c.run(&w)), Some(LedgerBehind), "{confirmed}");
        assert_eq!(w.confirmed(), Some(confirmed));
        w.set(Some(5), Some(5));
        assert_eq!(reason(c.run(&w)), Some(LedgerBehind));
        // 起動し直しても、台帳が小さいままなら一致しない。
        w.set(Some(3), Some(5));
        let restarted = LedgerComparator::new().run(&w);
        assert_eq!(reason(restarted), Some(LedgerBehind));
    }
}

/// 未登録の間も、復元の検知（前に見た番号）は省かない。
#[test]
fn audb70_unregistered_does_not_forget_seen_numbers() {
    // DB が戻った形。未登録でも確かめた番号の巻き戻りを先に固定する。
    let w = World::new(Some(5), Some(5));
    let mut c = LedgerComparator::new();
    assert!(c.run(&w).permits_issuance());
    {
        let mut s = w.state.lock().unwrap();
        (s.registered, s.applied, s.confirmed) = (None, Some(3), Some(3));
    }
    assert_eq!(reason(c.run(&w)), Some(DbBehind));
    w.state.lock().unwrap().registered = Some(OURS);
    w.set(Some(5), Some(5));
    assert_eq!(reason(c.run(&w)), Some(DbBehind));
    // 未登録の間に台帳が戻った形。登録の後の比較で止まる。
    let w = World::new(Some(5), Some(5));
    let mut c = LedgerComparator::new();
    assert!(c.run(&w).permits_issuance());
    w.state.lock().unwrap().registered = None;
    assert_eq!(reason(c.run(&w)), Some(UnregisteredLedger));
    w.state.lock().unwrap().registered = Some(OURS);
    w.set(Some(3), Some(5));
    assert_eq!(reason(c.run(&w)), Some(LedgerBehind));
}

/// 別の台帳の番号は、前に見た番号として残さない。
#[test]
fn audb70_numbers_of_another_ledger_are_not_remembered() {
    let w = World::new(Some(100), Some(5));
    w.state.lock().unwrap().ledger_id = OTHER;
    let v = LedgerComparator::new().run(&w);
    let stop = LedgerStop {
        reason: OtherLedger,
        ledger: None,
        applied: None,
        confirmed: Some(seq(5)),
    };
    assert_eq!(v, LedgerVerdict::Stopped(stop));
}

/// DB の ID と照らせない形。
#[derive(Debug, Clone, Copy)]
enum Unchecked {
    /// DB の読み書きが全部失敗する。
    DbDown,
    /// DB に台帳の ID が無い。
    Unregistered,
}

impl Unchecked {
    const ALL: [Self; 2] = [Self::DbDown, Self::Unregistered];

    fn start(self, w: &World) {
        match self {
            Self::DbDown => w.db_down(true),
            Self::Unregistered => w.state.lock().unwrap().registered = None,
        }
    }

    fn end(self, w: &World) {
        match self {
            Self::DbDown => w.db_down(false),
            Self::Unregistered => w.state.lock().unwrap().registered = Some(OURS),
        }
    }

    fn reason(self) -> LedgerStopReason {
        match self {
            Self::DbDown => Unreadable,
            Self::Unregistered => UnregisteredLedger,
        }
    }

    /// 台帳 10・DB 10 で一致した後、照らせなくなった比較。
    fn after_a_match(self) -> (World, LedgerComparator) {
        let w = World::new(Some(10), Some(10));
        let mut c = LedgerComparator::new();
        assert!(c.run(&w).permits_issuance());
        self.start(&w);
        (w, c)
    }
}

fn swap(w: &World, seed: u8, ledger: i64) {
    let mut s = w.state.lock().unwrap();
    (s.ledger_id, s.ledger) = (seed, Some(ledger));
}

/// 照らせない間に見た番号と、その後の台帳の巻き戻りを忘れない（`D-2026-12-30-6` の (3)(g)(h)）。
#[test]
fn audb70_a_rollback_while_unchecked_is_not_missed() {
    for mode in Unchecked::ALL {
        // 回復の後で見える巻き戻り。
        let (w, mut c) = mode.after_a_match();
        w.set(Some(11), Some(10));
        assert_eq!(reason(c.run(&w)), Some(mode.reason()), "{mode:?}");
        w.set(Some(10), Some(10));
        mode.end(&w);
        assert_eq!(reason(c.run(&w)), Some(LedgerBehind), "{mode:?}");

        // 照らせない間に見える巻き戻りは、その場で固定する。
        let (w, mut c) = mode.after_a_match();
        w.set(Some(11), Some(10));
        assert_eq!(reason(c.run(&w)), Some(mode.reason()), "{mode:?}");
        w.set(Some(10), Some(10));
        assert_eq!(reason(c.run(&w)), Some(LedgerBehind), "{mode:?}");
        mode.end(&w);
        assert_eq!(reason(c.run(&w)), Some(LedgerBehind), "{mode:?}");
    }
}

/// 照らせない間に現れた差は、見た時刻から猶予を測る。起動時から照らせない形も同じ。
#[test]
fn audb70_a_gap_seen_while_unchecked_keeps_its_start() {
    for mode in Unchecked::ALL {
        for at_start in [false, true] {
            for (elapsed, expected) in [(GRACE_MS, InFlight), (GRACE_MS + 1, LedgerAhead)] {
                let (w, mut c) = if at_start {
                    let w = World::new(Some(10), Some(10));
                    mode.start(&w);
                    (w, LedgerComparator::new())
                } else {
                    mode.after_a_match()
                };
                w.set(Some(11), Some(10));
                w.at(1_000);
                assert_eq!(reason(c.run(&w)), Some(mode.reason()), "{mode:?}");
                mode.end(&w);
                w.at(1_000 + elapsed);
                assert_eq!(reason(c.run(&w)), Some(expected), "{mode:?} {at_start}");
            }
        }
    }
    // 確かめる操作が未登録と返した比較でも、起点を残す。
    let w = World::new(Some(11), Some(10));
    w.state.lock().unwrap().in_advance_id = Some(None);
    let mut c = LedgerComparator::new();
    assert_eq!(reason(c.run(&w)), Some(UnregisteredLedger));
    w.state.lock().unwrap().registered = Some(OURS);
    w.at(GRACE_MS + 1);
    assert_eq!(reason(c.run(&w)), Some(LedgerAhead));
}

/// 照らす前に見た別の台帳は固定せず、その番号と起点を残さない（`D-2026-12-30-6` の (3)(h)）。
#[test]
fn audb70_an_unchecked_other_ledger_is_dropped_at_the_check() {
    for mode in Unchecked::ALL {
        let w = World::new(Some(100), Some(5));
        w.state.lock().unwrap().ledger_id = OTHER;
        mode.start(&w);
        let mut c = LedgerComparator::new();
        assert_eq!(reason(c.run(&w)), Some(mode.reason()), "{mode:?}");
        // 番号が小さくなっても、照らしていない台帳では固定しない。
        w.set(Some(90), Some(5));
        assert_eq!(reason(c.run(&w)), Some(mode.reason()), "{mode:?}");
        swap(&w, OURS, 5);
        mode.end(&w);
        w.at(GRACE_MS + 1);
        assert_eq!(c.run(&w), LedgerVerdict::Matched(seq(5)), "{mode:?}");
    }
}

/// 照らす前に見た別の台帳の番号が小さくても固定せず、同じ台帳が確かめた番号より小さかったことは忘れない。
#[test]
fn audb70_a_low_number_before_the_check_is_judged_by_its_ledger() {
    for mode in Unchecked::ALL {
        for (seed, expected) in [(OTHER, None), (OURS, Some(LedgerBehind))] {
            let w = World::new(Some(3), Some(5));
            w.state.lock().unwrap().ledger_id = seed;
            mode.start(&w);
            let mut c = LedgerComparator::new();
            assert_eq!(reason(c.run(&w)), Some(mode.reason()), "{mode:?}");
            // DB を読めない形では、確かめた番号を読めていないので、巻き戻りと分からない。
            swap(&w, OURS, 6);
            w.set(Some(6), Some(6));
            mode.end(&w);
            let expected = match mode {
                Unchecked::DbDown => None,
                Unchecked::Unregistered => expected,
            };
            assert_eq!(reason(c.run(&w)), expected, "{mode:?} {seed}");
        }
    }
}

/// 照らす前に見た適用済みの番号との差を、DB の ID だけが読めない形でも見る。
fn id_missing(w: &World, unreadable: bool) {
    if unreadable {
        w.fail(Some((Op::Registered, StoreError::Unknown)));
    } else {
        w.state.lock().unwrap().registered = None;
    }
}

fn id_back(w: &World) {
    w.fail(None);
    w.state.lock().unwrap().registered = Some(OURS);
}

/// 未登録か ID を読めない間は、適用済みの番号とも比べる。台帳が追い付いた後に照らしても、巻き戻りを忘れない。
#[test]
fn audb70_a_ledger_below_the_applied_number_while_unchecked_is_not_missed() {
    for unreadable in [false, true] {
        for behind in [Some(3), None] {
            let w = World::new(behind, Some(5));
            w.state.lock().unwrap().confirmed = behind;
            id_missing(&w, unreadable);
            let mut c = LedgerComparator::new();
            assert!(!c.run(&w).permits_issuance(), "{behind:?}");
            w.set(Some(6), Some(6));
            id_back(&w);
            assert_eq!(reason(c.run(&w)), Some(LedgerBehind), "{behind:?}");
        }
        // 適用済みは台帳より先に読むので、間に追記と適用が進んでも固定しない。
        let w = World::new(Some(5), Some(5));
        w.state.lock().unwrap().after_last = Some((6, 6));
        id_missing(&w, unreadable);
        let mut c = LedgerComparator::new();
        assert!(!c.run(&w).permits_issuance());
        id_back(&w);
        assert_eq!(c.run(&w), LedgerVerdict::Matched(seq(6)), "{unreadable}");
    }
}

/// 照らせない間でも、適用済みの番号の巻き戻りは固定する。
#[test]
fn audb70_an_applied_number_going_back_while_unchecked_latches() {
    for unreadable in [false, true] {
        let w = World::new(Some(10), Some(10));
        w.state.lock().unwrap().confirmed = Some(5);
        let mut c = LedgerComparator::new();
        assert!(c.run(&w).permits_issuance());
        w.state.lock().unwrap().confirmed = Some(10);
        id_missing(&w, unreadable);
        assert!(!c.run(&w).permits_issuance());
        w.set(Some(10), Some(10));
        w.state.lock().unwrap().applied = Some(7);
        w.state.lock().unwrap().confirmed = Some(10);
        assert_eq!(reason(c.run(&w)), Some(DbBehind), "{unreadable}");
        w.set(Some(10), Some(10));
        id_back(&w);
        assert_eq!(reason(c.run(&w)), Some(DbBehind), "{unreadable}");
    }
}

/// 照らせない間に猶予を超えた差は、照らす前にそろっても忘れない（`ORST-13`）。
#[test]
fn audb70_a_gap_expiring_while_unchecked_is_not_forgotten() {
    for unreadable in [false, true] {
        for matched_before in [false, true] {
            let w = World::new(Some(10), Some(10));
            let mut c = LedgerComparator::new();
            if matched_before {
                assert!(c.run(&w).permits_issuance());
            }
            id_missing(&w, unreadable);
            w.set(Some(11), Some(10));
            assert!(!c.run(&w).permits_issuance());
            w.at(GRACE_MS + 1);
            assert!(!c.run(&w).permits_issuance());
            w.set(Some(11), Some(11));
            id_back(&w);
            let got = reason(c.run(&w));
            assert_eq!(got, Some(LedgerAhead), "{unreadable} {matched_before}");
        }
        // 猶予を超える前にそろった差は固定しない。
        let w = World::new(Some(11), Some(10));
        id_missing(&w, unreadable);
        let mut c = LedgerComparator::new();
        assert!(!c.run(&w).permits_issuance());
        w.set(Some(11), Some(11));
        w.at(GRACE_MS + 1);
        assert!(!c.run(&w).permits_issuance());
        id_back(&w);
        assert_eq!(c.run(&w), LedgerVerdict::Matched(seq(11)), "{unreadable}");
    }
}

/// 確かめる操作が未登録と返した比較でも、その場で台帳を読み直して巻き戻りを残す。
#[test]
fn audb70_a_rollback_behind_an_unregistered_confirmation_is_not_missed() {
    let w = World::new(Some(11), Some(10));
    {
        let mut s = w.state.lock().unwrap();
        s.in_advance_id = Some(None);
        s.during = Some((Op::Advance, 0, Some(9)));
    }
    let mut c = LedgerComparator::new();
    assert!(!c.run(&w).permits_issuance());
    w.set(Some(11), Some(11));
    w.state.lock().unwrap().registered = Some(OURS);
    assert_eq!(reason(c.run(&w)), Some(LedgerBehind));
}

/// 確かめる操作が遅れて未登録と返しても、この比較で見た差は固定しない。起点は先に読んだ時刻で残す。
#[test]
fn audb70_a_slow_unregistered_confirmation_does_not_expire_a_gap() {
    let w = World::new(Some(11), Some(10));
    {
        let mut s = w.state.lock().unwrap();
        s.in_advance_id = Some(None);
        s.during = Some((Op::Advance, GRACE_MS + 1, Some(11)));
    }
    let mut c = LedgerComparator::new();
    assert_eq!(reason(c.run(&w)), Some(UnregisteredLedger));
    w.state.lock().unwrap().registered = Some(OURS);
    assert_eq!(reason(c.run(&w)), Some(LedgerAhead));
}

/// DB の全部を読めない間に差が猶予を超えても、回復した時にそろっていれば固定しない
/// （`D-2026-12-30-6` の (3)(g)・`ORST-17`）。
#[test]
fn audb70_a_database_outage_longer_than_the_grace_recovers() {
    let w = World::new(Some(10), Some(10));
    let mut c = LedgerComparator::new();
    assert!(c.run(&w).permits_issuance());
    w.db_down(true);
    w.set(Some(11), Some(10));
    for now in [0, GRACE_MS + 1, GRACE_MS * 3] {
        w.at(now);
        assert_eq!(reason(c.run(&w)), Some(Unreadable), "{now}");
    }
    w.db_down(false);
    w.set(Some(11), Some(11));
    assert_eq!(c.run(&w), LedgerVerdict::Matched(seq(11)));
}

/// 照らす前に台帳が入れ替わって戻っても、同じ台帳で見た番号と巻き戻りを忘れない。
#[test]
fn audb70_swapping_ledgers_before_the_check_does_not_forget_a_rollback() {
    for mode in Unchecked::ALL {
        for other_last in [3, 100] {
            let w = World::new(Some(11), Some(10));
            mode.start(&w);
            let mut c = LedgerComparator::new();
            assert_eq!(reason(c.run(&w)), Some(mode.reason()));
            swap(&w, OTHER, other_last);
            assert_eq!(reason(c.run(&w)), Some(mode.reason()));
            swap(&w, OURS, 10);
            assert_eq!(reason(c.run(&w)), Some(mode.reason()));
            mode.end(&w);
            assert_eq!(
                reason(c.run(&w)),
                Some(LedgerBehind),
                "{mode:?} {other_last}"
            );
        }
        // 照らす前に戻って、また進んだ台帳。
        let w = World::new(Some(11), Some(10));
        mode.start(&w);
        let mut c = LedgerComparator::new();
        for last in [11, 10, 12] {
            w.set(Some(last), Some(10));
            assert_eq!(reason(c.run(&w)), Some(mode.reason()));
        }
        w.set(Some(12), Some(12));
        mode.end(&w);
        assert_eq!(reason(c.run(&w)), Some(LedgerBehind), "{mode:?}");
    }
}

/// 照らした後で台帳の ID か登録した ID が変われば固定する。登録した ID の変化を固定するのは
/// Claude の案（決定には無い形）。
#[test]
fn audb70_an_id_change_after_the_check_latches() {
    for mode in Unchecked::ALL {
        let (w, mut c) = mode.after_a_match();
        swap(&w, OTHER, 10);
        assert_eq!(reason(c.run(&w)), Some(OtherLedger), "{mode:?}");
        swap(&w, OURS, 10);
        mode.end(&w);
        assert_eq!(reason(c.run(&w)), Some(OtherLedger), "{mode:?}");
    }
    let w = World::new(Some(10), Some(10));
    let mut c = LedgerComparator::new();
    assert!(c.run(&w).permits_issuance());
    w.state.lock().unwrap().registered = Some(OTHER);
    swap(&w, OTHER, 10);
    assert_eq!(reason(c.run(&w)), Some(OtherLedger));
}

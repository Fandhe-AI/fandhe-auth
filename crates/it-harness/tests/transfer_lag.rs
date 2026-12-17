//! TASK-482 6/8: 転送の遅れの計測点の試験（AAUD-11）。メモリの参照実装と試験内の偽の時計・包みで流す。
//! 試験専用の参照実装での合格で、AAUD-11 の確定に数えない（ACPT-7・CG-2）。件数・時間は試験の条件で要件の値ではない。

use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use fandhe_auth_it_harness::transfer::await_response::WaitClock;
use fandhe_auth_it_harness::transfer::lag::{
    LagClock, LagMeterError, MeteredSink, TRANSFER_LAG_FORMAT, limit_for,
};
use fandhe_auth_it_harness::transfer::memory::{MemoryAppendOnlySink, MemoryTransferSource};
use fandhe_auth_it_harness::transfer::mode::{
    AwaitPolicy, LagPolicy, MaxLag, RpoExceptionRef, TransferMode, WaitLimit,
};
use fandhe_auth_it_harness::transfer::pump::transfer_pass;
use fandhe_auth_it_harness::transfer::respond::{Responded, respond};
use fandhe_auth_it_harness::transfer::{
    AppendOnlySink, AppendOnlySinkError, AppendOutcome, TransferRecord, TransferSeq,
};

const LABEL: &str = "test-placeholder-rpo-exception";
const MS: u64 = 1_000_000;

fn nz(n: usize) -> NonZeroUsize {
    NonZeroUsize::new(n).unwrap()
}

fn rec(seq: u64) -> TransferRecord {
    TransferRecord::new(TransferSeq(seq), seq.to_be_bytes().to_vec())
}

/// 共有の偽の時計（ns）。眠らない。
#[derive(Clone, Default)]
struct Fake(Arc<AtomicU64>);

impl Fake {
    fn set_ms(&self, ms: u64) {
        self.0.store(ms * MS, Ordering::SeqCst);
    }
    fn set_ns(&self, n: u64) {
        self.0.store(n, Ordering::SeqCst);
    }
}

impl LagClock for Fake {
    fn now(&self) -> Duration {
        Duration::from_nanos(self.0.load(Ordering::SeqCst))
    }
}

impl WaitClock for Fake {
    fn elapsed(&mut self) -> Duration {
        Duration::ZERO
    }
    fn pause(&mut self, _interval: Duration) {}
}

fn bounded(ms: u64) -> TransferMode {
    TransferMode::BoundedLag(LagPolicy::new(
        MaxLag::new(Duration::from_millis(ms)).unwrap(),
        RpoExceptionRef::new(LABEL).unwrap(),
    ))
}

fn awaiting() -> TransferMode {
    TransferMode::AwaitBeforeResponse(
        AwaitPolicy::new(
            WaitLimit::new(Duration::from_millis(30)).unwrap(),
            Duration::from_millis(10),
            nz(4),
            nz(4),
        )
        .unwrap(),
    )
}

fn source(to: u64) -> MemoryTransferSource {
    let mut s = MemoryTransferSource::new();
    for i in 1..=to {
        s.push(rec(i)).unwrap();
    }
    s
}

fn metered(mode: &TransferMode) -> (MeteredSink<MemoryAppendOnlySink, Fake>, Fake) {
    let clock = Fake::default();
    (
        MeteredSink::new(MemoryAppendOnlySink::new(), clock.clone(), mode),
        clock,
    )
}

fn pass(src: &mut MemoryTransferSource, sink: &mut dyn AppendOnlySink) {
    transfer_pass(src, sink, nz(10), nz(10)).unwrap();
}

#[test]
fn aaud11_lag_distribution_is_recorded() {
    let (mut sink, clock) = metered(&awaiting());
    let mut src = source(5);
    // 到達は一括（100 ms）なので、位置ごとに commit の時刻を変えて遅れを作る。
    for (i, t) in [90u64, 80, 70, 60, 0].iter().enumerate() {
        clock.set_ms(*t);
        sink.note_commit(TransferSeq(i as u64 + 1)).unwrap();
    }
    clock.set_ms(100);
    pass(&mut src, &mut sink);
    // 遅れ = 10・20・30・40・100 ms。
    let r = sink.report().unwrap();
    assert_eq!((r.committed, r.transferred, r.pending), (5, 5, 0));
    let d = |ms| Some(Duration::from_millis(ms));
    assert_eq!(r.min, d(10));
    assert_eq!(r.p50, d(30));
    assert_eq!(r.p95, d(100));
    assert_eq!(r.p99, d(100));
    assert_eq!(r.max, d(100));
    assert_eq!(r.over_limit, None);
}

#[test]
fn aaud11_lag_over_limit_boundary() {
    let (mut sink, clock) = metered(&bounded(10));
    sink.note_commit(TransferSeq(1)).unwrap();
    sink.note_commit(TransferSeq(2)).unwrap();
    clock.set_ns(10 * MS);
    // 1 件目は遅れ = 上限ちょうど（範囲内）、2 件目は上限 + 1ns。
    sink.append(&[rec(1)]).unwrap();
    clock.set_ns(10 * MS + 1);
    sink.append(&[rec(2)]).unwrap();
    let r = sink.report().unwrap();
    assert_eq!(r.over_limit, Some(1));
    assert_eq!(r.max, Some(Duration::from_nanos(10 * MS + 1)));
}

/// 追記が常に届かない保存先。
struct Down(MemoryAppendOnlySink);

impl AppendOnlySink for Down {
    fn append(&mut self, _: &[TransferRecord]) -> Result<AppendOutcome, AppendOnlySinkError> {
        Err(AppendOnlySinkError::Unavailable)
    }
    fn last_seq(&self) -> Result<Option<TransferSeq>, AppendOnlySinkError> {
        self.0.last_seq()
    }
    fn count(&self) -> Result<u64, AppendOnlySinkError> {
        self.0.count()
    }
}

#[test]
fn aaud11_lag_pending_over_limit_counts_undelivered() {
    let clock = Fake::default();
    let mut sink = MeteredSink::new(
        Down(MemoryAppendOnlySink::new()),
        clock.clone(),
        &bounded(10),
    );
    sink.note_commit(TransferSeq(1)).unwrap();
    clock.set_ms(10);
    sink.note_commit(TransferSeq(2)).unwrap();
    clock.set_ms(15);
    let r = sink.report().unwrap();
    assert_eq!((r.committed, r.transferred, r.pending), (2, 0, 2));
    // 1 は経過 15 ms で超過、2 は 5 ms で範囲内。
    assert_eq!(r.pending_over_limit, Some(1));
    assert_eq!(r.over_limit, Some(0));
    assert_eq!(r.min, None);
    assert_eq!(
        sink.append(&[rec(1)]),
        Err(AppendOnlySinkError::Unavailable)
    );
}

#[test]
fn aaud11_lag_await_mode_has_no_limit() {
    let mode = awaiting();
    assert!(limit_for(&mode).is_none());
    let (mut sink, clock) = metered(&mode);
    let mut src = source(1);
    sink.note_commit(TransferSeq(1)).unwrap();
    clock.set_ms(5);
    let mut wait = clock.clone();
    let (v, how) = respond(&mode, "ok", TransferSeq(1), &mut src, &mut sink, &mut wait).unwrap();
    assert_eq!(v, "ok");
    assert!(matches!(how, Responded::AfterTransfer(_)));
    let r = sink.report().unwrap();
    assert_eq!(r.transferred, 1);
    assert_eq!(r.max, Some(Duration::from_millis(5)));
    assert_eq!((r.over_limit, r.pending_over_limit), (None, None));
}

#[test]
fn aaud11_lag_bounded_lag_via_respond() {
    let mode = bounded(10);
    let (mut sink, clock) = metered(&mode);
    let mut src = source(1);
    sink.note_commit(TransferSeq(1)).unwrap();
    let mut wait = clock.clone();
    let (_, how) = respond(&mode, (), TransferSeq(1), &mut src, &mut sink, &mut wait).unwrap();
    let Responded::BeforeTransfer(ticket) = how else {
        panic!("expected BeforeTransfer");
    };
    assert_eq!(sink.report().unwrap().transferred, 0);
    assert_eq!(limit_for(&mode), Some(ticket.max_lag()));
    clock.set_ms(11);
    pass(&mut src, &mut sink);
    let r = sink.report().unwrap();
    assert_eq!((r.transferred, r.over_limit), (1, Some(1)));
}

#[test]
fn aaud11_lag_out_of_order_commit_registration() {
    let (mut sink, clock) = metered(&bounded(100));
    sink.note_commit(TransferSeq(5)).unwrap();
    clock.set_ms(1);
    sink.note_commit(TransferSeq(3)).unwrap();
    clock.set_ms(11);
    sink.append(&[rec(3), rec(5)]).unwrap();
    let r = sink.report().unwrap();
    assert_eq!((r.transferred, r.pending, r.unmatched_arrivals), (2, 0, 0));
    assert_eq!(r.min, Some(Duration::from_millis(10)));
    assert_eq!(r.max, Some(Duration::from_millis(11)));
}

#[test]
fn aaud11_lag_first_arrival_only() {
    let (mut sink, clock) = metered(&bounded(100));
    sink.note_commit(TransferSeq(1)).unwrap();
    clock.set_ms(5);
    sink.append(&[rec(1)]).unwrap();
    clock.set_ms(50);
    let out = sink.append(&[rec(1)]).unwrap();
    assert_eq!(out.duplicates, 1);
    let r = sink.report().unwrap();
    assert_eq!((r.transferred, r.max), (1, Some(Duration::from_millis(5))));
    assert_eq!(r.unmatched_arrivals, 0);
}

/// last_seq の照会に時間がかかる保存先。
struct SlowLast(MemoryAppendOnlySink, Fake);

impl AppendOnlySink for SlowLast {
    fn append(&mut self, b: &[TransferRecord]) -> Result<AppendOutcome, AppendOnlySinkError> {
        self.0.append(b)
    }
    fn last_seq(&self) -> Result<Option<TransferSeq>, AppendOnlySinkError> {
        self.1.set_ms(40);
        self.0.last_seq()
    }
    fn count(&self) -> Result<u64, AppendOnlySinkError> {
        self.0.count()
    }
}

#[test]
fn aaud11_lag_commit_time_taken_before_sink_query() {
    let clock = Fake::default();
    let mut sink = MeteredSink::new(
        SlowLast(MemoryAppendOnlySink::new(), clock.clone()),
        clock.clone(),
        &bounded(100),
    );
    clock.set_ms(10);
    sink.note_commit(TransferSeq(1)).unwrap();
    clock.set_ms(50);
    sink.append(&[rec(1)]).unwrap();
    let r = sink.report().unwrap();
    assert_eq!(r.max, Some(Duration::from_millis(40)));
}

#[test]
fn aaud11_lag_unmatched_arrivals_counted() {
    let (mut sink, _clock) = metered(&bounded(100));
    let mut src = source(3);
    pass(&mut src, &mut sink);
    let r = sink.report().unwrap();
    assert_eq!(
        (r.committed, r.transferred, r.unmatched_arrivals),
        (0, 0, 3)
    );
}

#[test]
fn aaud11_lag_clock_reversal_counted_not_saturated() {
    let (mut sink, clock) = metered(&bounded(100));
    clock.set_ms(50);
    sink.note_commit(TransferSeq(1)).unwrap();
    clock.set_ms(10);
    sink.append(&[rec(1)]).unwrap();
    let r = sink.report().unwrap();
    assert_eq!((r.transferred, r.clock_reversed, r.pending), (1, 1, 0));
    assert_eq!(r.committed, r.transferred + r.pending);
    assert_eq!((r.min, r.max, r.over_limit), (None, None, Some(0)));
}

#[test]
fn aaud11_lag_rejects_duplicate_and_already_transferred_commit() {
    let (mut sink, _clock) = metered(&bounded(100));
    sink.note_commit(TransferSeq(2)).unwrap();
    assert_eq!(
        sink.note_commit(TransferSeq(2)),
        Err(LagMeterError::DuplicateCommit)
    );
    sink.append(&[rec(4)]).unwrap();
    assert_eq!(
        sink.note_commit(TransferSeq(3)),
        Err(LagMeterError::AlreadyTransferred)
    );
    let r = sink.report().unwrap();
    assert_eq!((r.committed, r.pending), (1, 1));
}

#[test]
fn aaud11_lag_failed_append_stamps_nothing() {
    let clock = Fake::default();
    let mut sink = MeteredSink::new(Down(MemoryAppendOnlySink::new()), clock, &bounded(10));
    sink.note_commit(TransferSeq(1)).unwrap();
    assert!(sink.append(&[rec(1)]).is_err());
    let r = sink.report().unwrap();
    assert_eq!((r.transferred, r.pending, r.unmatched_arrivals), (0, 1, 0));
}

#[test]
fn aaud11_lag_entries_have_fixed_keys() {
    let (empty, _c) = metered(&awaiting());
    let (mut busy, clock) = metered(&bounded(10));
    busy.note_commit(TransferSeq(1)).unwrap();
    clock.set_ms(1);
    busy.append(&[rec(1)]).unwrap();
    let a = empty.report().unwrap().entries().unwrap();
    let b = busy.report().unwrap().entries().unwrap();
    assert_eq!(a.len(), 12);
    let ka: Vec<_> = a.iter().map(|e| e.0).collect();
    let kb: Vec<_> = b.iter().map(|e| e.0).collect();
    assert_eq!(ka, kb);
    assert!(ka.iter().all(|k| k.starts_with("transfer_lag_")));
    assert_eq!(a[5], ("transfer_lag_min_ns", "none".to_string()));
    assert_eq!(a[10], ("transfer_lag_over_limit", "none".to_string()));
    assert_eq!(b[5], ("transfer_lag_min_ns", MS.to_string()));
    assert_eq!(b[10], ("transfer_lag_over_limit", "0".to_string()));
    assert!(TRANSFER_LAG_FORMAT.starts_with("fandhe-auth-it-transfer-lag/"));
}

#[test]
fn aaud11_lag_output_does_not_leak_positions() {
    let (mut sink, clock) = metered(&bounded(10));
    let marker = 987_654_321u64;
    sink.note_commit(TransferSeq(marker)).unwrap();
    clock.set_ms(1);
    let mut shown = format!("{sink:?}");
    let report = sink.report().unwrap();
    shown.push_str(&format!("{report} {report:?}"));
    for (k, v) in report.entries().unwrap() {
        shown.push_str(&format!("{k}={v}"));
    }
    shown.push_str(&LagMeterError::AlreadyTransferred.to_string());
    assert!(!shown.contains("987654321"));
    assert!(!shown.contains(LABEL));
}

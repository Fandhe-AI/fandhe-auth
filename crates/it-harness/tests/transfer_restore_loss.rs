//! TASK-482 7/8: 復元の前の転送で失う件数の計測点の試験（AAUD-11）。メモリの参照実装と試験内の偽の時計で流す。
//! 復元後の転送元は試験の中で別の `MemoryTransferSource` を作って表す（口を足さない）。
//! 件数は試験の条件で要件の値ではなく、合格は AAUD-11 の確定に数えない（ACPT-7・CG-2）。

use std::num::NonZeroUsize;
use std::time::Duration;

use fandhe_auth_it_harness::transfer::await_response::WaitClock;
use fandhe_auth_it_harness::transfer::lag::{LagClock, MeteredSink};
use fandhe_auth_it_harness::transfer::memory::{MemoryAppendOnlySink, MemoryTransferSource};
use fandhe_auth_it_harness::transfer::mode::{
    AwaitPolicy, LagPolicy, MaxLag, RpoExceptionRef, TransferMode, WaitLimit,
};
use fandhe_auth_it_harness::transfer::pump::transfer_pass;
use fandhe_auth_it_harness::transfer::respond::respond;
use fandhe_auth_it_harness::transfer::restore_loss::{
    AckLog, RestoreCut, RestoreLossError, RestoreLossReport, TRANSFER_RESTORE_LOSS_FORMAT,
    measure_restore_loss,
};
use fandhe_auth_it_harness::transfer::{
    TransferRecord, TransferSeq, TransferSource, TransferSourceError,
};

const LABEL: &str = "test-placeholder-rpo-exception";

fn nz(n: usize) -> NonZeroUsize {
    NonZeroUsize::new(n).unwrap()
}

fn rec(seq: u64) -> TransferRecord {
    TransferRecord::new(TransferSeq(seq), seq.to_be_bytes().to_vec())
}

struct Zero;

impl LagClock for Zero {
    fn now(&self) -> Duration {
        Duration::ZERO
    }
}

impl WaitClock for Zero {
    fn elapsed(&mut self) -> Duration {
        Duration::ZERO
    }
    fn pause(&mut self, _interval: Duration) {}
}

fn bounded() -> TransferMode {
    TransferMode::BoundedLag(LagPolicy::new(
        MaxLag::new(Duration::from_millis(10)).unwrap(),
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

fn source_of(seqs: &[u64]) -> MemoryTransferSource {
    let mut s = MemoryTransferSource::new();
    for q in seqs {
        s.push(rec(*q)).unwrap();
    }
    s
}

fn range(from: u64, to: u64) -> Vec<u64> {
    (from..=to).collect()
}

type Meter = MeteredSink<MemoryAppendOnlySink, Zero>;

fn meter(mode: &TransferMode) -> Meter {
    MeteredSink::new(MemoryAppendOnlySink::new(), Zero, mode)
}

/// (ii) で 1..=n を登録・応答し、先頭から `delivered` 件だけ保存先へ届ける。
fn bounded_scene(n: u64, delivered: usize) -> (Meter, AckLog) {
    let mode = bounded();
    let mut sink = meter(&mode);
    let mut src = source_of(&range(1, n));
    let mut acks = AckLog::new();
    for q in 1..=n {
        sink.note_commit(TransferSeq(q)).unwrap();
        respond(&mode, (), TransferSeq(q), &mut src, &mut sink, &mut Zero).unwrap();
        acks.note_acknowledged(TransferSeq(q)).unwrap();
    }
    transfer_pass(&mut src, &mut sink, nz(delivered), nz(1)).unwrap();
    (sink, acks)
}

fn measure(
    sink: &Meter,
    acks: &AckLog,
    restored: &mut dyn TransferSource,
) -> Result<RestoreLossReport, RestoreLossError> {
    let cut = RestoreCut::capture(sink).unwrap();
    measure_restore_loss(&cut, acks, restored, nz(3), nz(16))
}

#[test]
fn aaud11_restore_loss_counts_untransferred_commits_bounded_lag() {
    let (sink, acks) = bounded_scene(10, 4);
    let r = measure(&sink, &acks, &mut source_of(&range(1, 4))).unwrap();
    assert_eq!((r.committed, r.transferred, r.pending), (10, 4, 6));
    assert_eq!((r.restored, r.lost), (0, 6));
    assert_eq!((r.lost_acknowledged, r.lost_unacknowledged), (6, 0));
    assert_eq!((r.sink_only, r.unmatched_acknowledgements), (0, 0));
}

#[test]
fn aaud11_restore_loss_restored_untransferred_is_not_lost() {
    let (sink, acks) = bounded_scene(10, 4);
    let mut keep = range(1, 4);
    keep.extend(5..=7);
    let r = measure(&sink, &acks, &mut source_of(&keep)).unwrap();
    assert_eq!((r.restored, r.lost, r.lost_acknowledged), (3, 3, 3));
    // PITR 相当で全部残る。
    let r = measure(&sink, &acks, &mut source_of(&range(1, 10))).unwrap();
    assert_eq!((r.restored, r.lost, r.sink_only), (6, 0, 0));
}

#[test]
fn aaud11_restore_loss_transferred_but_not_restored_is_not_lost() {
    let (sink, acks) = bounded_scene(10, 4);
    let mut keep = range(1, 2);
    keep.extend(5..=10);
    let r = measure(&sink, &acks, &mut source_of(&keep)).unwrap();
    assert_eq!((r.lost, r.restored, r.sink_only), (0, 6, 2));
}

#[test]
fn aaud11_restore_loss_survival_is_by_membership_not_position_order() {
    let (sink, acks) = bounded_scene(10, 2);
    // 生き残りが飛び飛び（位置 2 は到達済み）。
    let r = measure(&sink, &acks, &mut source_of(&[2, 5, 9])).unwrap();
    assert_eq!((r.pending, r.restored, r.lost), (8, 2, 6));
    assert_eq!(r.sink_only, 1);
}

#[test]
fn aaud11_restore_loss_await_mode_has_no_acknowledged_loss() {
    let mode = awaiting();
    let mut sink = meter(&mode);
    let mut src = source_of(&range(1, 5));
    let mut acks = AckLog::new();
    // (i) は保存先へ先に届くことがあるので、位置は全て先に登録する。
    for q in 1..=5 {
        sink.note_commit(TransferSeq(q)).unwrap();
    }
    for q in 1..=5 {
        respond(&mode, (), TransferSeq(q), &mut src, &mut sink, &mut Zero).unwrap();
        acks.note_acknowledged(TransferSeq(q)).unwrap();
    }
    // 6..=8 は登録だけ（待ち中に失われた想定）。応答していない。
    for q in 6..=8 {
        src.push(rec(q)).unwrap();
        sink.note_commit(TransferSeq(q)).unwrap();
    }
    let r = measure(&sink, &acks, &mut source_of(&range(1, 5))).unwrap();
    assert_eq!(
        (r.lost, r.lost_acknowledged, r.lost_unacknowledged),
        (3, 0, 3)
    );
    assert_eq!(r.transferred, 5);
}

#[test]
fn aaud11_restore_loss_cut_is_a_snapshot() {
    let mode = bounded();
    let mut sink = meter(&mode);
    let mut src = source_of(&range(1, 6));
    for q in 1..=6 {
        sink.note_commit(TransferSeq(q)).unwrap();
    }
    let cut = RestoreCut::capture(&sink).unwrap();
    transfer_pass(&mut src, &mut sink, nz(6), nz(1)).unwrap();
    let acks = AckLog::new();
    let r = measure_restore_loss(&cut, &acks, &mut source_of(&[]), nz(3), nz(4)).unwrap();
    assert_eq!((r.transferred, r.pending, r.lost), (0, 6, 6));
}

struct Failing(Result<Vec<TransferRecord>, TransferSourceError>);

impl TransferSource for Failing {
    fn read_after(
        &mut self,
        _after: Option<TransferSeq>,
        _limit: NonZeroUsize,
    ) -> Result<Vec<TransferRecord>, TransferSourceError> {
        self.0.clone()
    }
}

#[test]
fn aaud11_restore_loss_empty_cut_does_not_read_source() {
    let sink = meter(&bounded());
    let mut acks = AckLog::new();
    acks.note_acknowledged(TransferSeq(1)).unwrap();
    let mut bad = Failing(Err(TransferSourceError::Unavailable));
    let r = measure(&sink, &acks, &mut bad).unwrap();
    assert_eq!((r.committed, r.pending, r.lost, r.sink_only), (0, 0, 0, 0));
    assert_eq!(r.unmatched_acknowledgements, 1);
}

#[test]
fn aaud11_restore_loss_source_errors_fail_closed() {
    let (sink, acks) = bounded_scene(5, 2);
    let e = measure(
        &sink,
        &acks,
        &mut Failing(Err(TransferSourceError::Unavailable)),
    );
    assert_eq!(
        e,
        Err(RestoreLossError::Source(TransferSourceError::Unavailable))
    );
    // 件数超過（limit 3 に 4 件）。
    let e = measure(&sink, &acks, &mut Failing(Ok((1..=4).map(rec).collect())));
    assert_eq!(e, Err(RestoreLossError::SourceContract));
    // 昇順でない。
    let e = measure(&sink, &acks, &mut Failing(Ok(vec![rec(3), rec(2)])));
    assert_eq!(e, Err(RestoreLossError::SourceContract));
    // 同じ位置の重複。
    let e = measure(&sink, &acks, &mut Failing(Ok(vec![rec(2), rec(2)])));
    assert_eq!(e, Err(RestoreLossError::SourceContract));
}

#[test]
fn aaud11_restore_loss_after_violation_is_contract_error() {
    let (sink, acks) = bounded_scene(10, 1);
    // 1 巡目は 1..=3 を返し、2 巡目も同じ（after 以下）を返す転送元。
    let e = measure(&sink, &acks, &mut Failing(Ok(vec![rec(1), rec(2), rec(3)])));
    assert_eq!(e, Err(RestoreLossError::SourceContract));
}

#[test]
fn aaud11_restore_loss_incomplete_scan_is_an_error() {
    let (sink, acks) = bounded_scene(10, 1);
    let cut = RestoreCut::capture(&sink).unwrap();
    let mut s = source_of(&range(1, 10));
    // batch 3 × 2 巡 = 6 件で最大の位置 10 に届かない。
    let e = measure_restore_loss(&cut, &acks, &mut s, nz(3), nz(2));
    assert_eq!(e, Err(RestoreLossError::Incomplete));
    let ok = measure_restore_loss(&cut, &acks, &mut s, nz(3), nz(4)).unwrap();
    assert_eq!(ok.lost, 0);
}

#[test]
fn aaud11_restore_loss_acknowledgement_checks() {
    let mut acks = AckLog::new();
    acks.note_acknowledged(TransferSeq(1)).unwrap();
    assert_eq!(
        acks.note_acknowledged(TransferSeq(1)),
        Err(RestoreLossError::DuplicateAcknowledgement)
    );
    assert_eq!(format!("{acks:?}"), "AckLog { len: 1 }");
    let mode = bounded();
    let mut sink = meter(&mode);
    sink.note_commit(TransferSeq(5)).unwrap();
    let r = measure(&sink, &acks, &mut source_of(&[5])).unwrap();
    assert_eq!(
        (r.unmatched_acknowledgements, r.restored, r.lost),
        (1, 1, 0)
    );
}

#[test]
fn aaud11_restore_loss_entries_have_fixed_keys() {
    let (sink, acks) = bounded_scene(4, 1);
    let r = measure(&sink, &acks, &mut source_of(&[1])).unwrap();
    let keys: Vec<&str> = r.entries().iter().map(|(k, _)| *k).collect();
    assert_eq!(
        keys,
        [
            "transfer_restore_loss_committed",
            "transfer_restore_loss_transferred",
            "transfer_restore_loss_pending",
            "transfer_restore_loss_restored",
            "transfer_restore_loss_lost",
            "transfer_restore_loss_lost_acknowledged",
            "transfer_restore_loss_lost_unacknowledged",
            "transfer_restore_loss_sink_only",
            "transfer_restore_loss_unmatched_acknowledgements",
        ]
    );
    assert_eq!(
        TRANSFER_RESTORE_LOSS_FORMAT,
        "fandhe-auth-it-transfer-restore-loss/1"
    );
    assert!(r.to_string().starts_with(TRANSFER_RESTORE_LOSS_FORMAT));
    assert_eq!(r.committed, r.transferred + r.pending);
    assert_eq!(r.pending, r.restored + r.lost);
    assert_eq!(r.lost, r.lost_acknowledged + r.lost_unacknowledged);
}

#[test]
fn aaud11_restore_loss_output_does_not_leak_positions() {
    let base = 0xDEAD_BEEF_0000u64;
    let mode = bounded();
    let mut sink = meter(&mode);
    let mut acks = AckLog::new();
    for q in base..base + 3 {
        sink.note_commit(TransferSeq(q)).unwrap();
        acks.note_acknowledged(TransferSeq(q)).unwrap();
    }
    let cut = RestoreCut::capture(&sink).unwrap();
    let r = measure_restore_loss(&cut, &acks, &mut source_of(&[]), nz(3), nz(4)).unwrap();
    let mut text = format!("{cut:?}{acks:?}{r:?}{r}");
    for (k, v) in r.entries() {
        text.push_str(k);
        text.push_str(&v);
    }
    for e in [
        RestoreLossError::DuplicateAcknowledgement,
        RestoreLossError::Source(TransferSourceError::Unavailable),
        RestoreLossError::SourceContract,
        RestoreLossError::Incomplete,
        RestoreLossError::Overflow,
    ] {
        text.push_str(&format!("{e}{e:?}"));
    }
    for needle in [
        base.to_string(),
        format!("{base:x}"),
        format!("{base:X}"),
        LABEL.to_string(),
    ] {
        assert!(!text.contains(&needle));
    }
}

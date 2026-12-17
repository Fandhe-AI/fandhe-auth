//! TASK-482 3/8: 転送の本体の試験（AAUD-11）。メモリの参照実装と試験内の包みで流す。
//! 試験専用の参照実装での合格で、AAUD-11 の確定に数えない（ACPT-7・CG-2）。件数は試験の条件で要件の値ではない。

use std::num::NonZeroUsize;

use fandhe_auth_it_harness::transfer::memory::{MemoryAppendOnlySink, MemoryTransferSource};
use fandhe_auth_it_harness::transfer::pump::{TransferErrorKind, transfer_pass};
use fandhe_auth_it_harness::transfer::{
    AppendOnlySink, AppendOnlySinkError, AppendOutcome, TransferRecord, TransferSeq,
    TransferSource, TransferSourceError,
};

fn rec(seq: u64) -> TransferRecord {
    TransferRecord::new(TransferSeq(seq), seq.to_be_bytes().to_vec())
}

fn nz(n: usize) -> NonZeroUsize {
    NonZeroUsize::new(n).unwrap()
}

fn fill(src: &mut MemoryTransferSource, from: u64, to: u64) {
    for i in from..=to {
        src.push(rec(i)).unwrap();
    }
}

/// k 回目（1 始まり）の `append` だけ `Unavailable` を返す包み。
struct FlakySink {
    inner: MemoryAppendOnlySink,
    calls: u32,
    fail_on: u32,
}

impl AppendOnlySink for FlakySink {
    fn append(&mut self, batch: &[TransferRecord]) -> Result<AppendOutcome, AppendOnlySinkError> {
        self.calls += 1;
        if self.calls == self.fail_on {
            return Err(AppendOnlySinkError::Unavailable);
        }
        self.inner.append(batch)
    }
    fn last_seq(&self) -> Result<Option<TransferSeq>, AppendOnlySinkError> {
        self.inner.last_seq()
    }
    fn count(&self) -> Result<u64, AppendOnlySinkError> {
        self.inner.count()
    }
}

/// 常に失敗する転送元。
struct DownSource;

impl TransferSource for DownSource {
    fn read_after(
        &mut self,
        _: Option<TransferSeq>,
        _: NonZeroUsize,
    ) -> Result<Vec<TransferRecord>, TransferSourceError> {
        Err(TransferSourceError::Unavailable)
    }
}

/// 契約に反するバッチを固定で返す転送元。
struct BrokenSource(Vec<u64>);

impl TransferSource for BrokenSource {
    fn read_after(
        &mut self,
        _: Option<TransferSeq>,
        _: NonZeroUsize,
    ) -> Result<Vec<TransferRecord>, TransferSourceError> {
        Ok(self.0.iter().map(|s| rec(*s)).collect())
    }
}

#[test]
fn aaud11_pump_transfers_all_in_batches() {
    let mut src = MemoryTransferSource::new();
    fill(&mut src, 1, 250);
    let mut sink = MemoryAppendOnlySink::new();
    let st = transfer_pass(&mut src, &mut sink, nz(100), nz(10)).unwrap();
    assert_eq!((st.read, st.appended, st.duplicates), (250, 250, 0));
    assert_eq!(st.batches, 3);
    assert!(st.caught_up);
    assert_eq!(sink.count(), Ok(250));
    assert_eq!(sink.last_seq(), Ok(Some(TransferSeq(250))));
}

#[test]
fn aaud11_pump_resumes_and_is_idempotent() {
    let mut src = MemoryTransferSource::new();
    fill(&mut src, 1, 10);
    let mut sink = MemoryAppendOnlySink::new();
    transfer_pass(&mut src, &mut sink, nz(4), nz(10)).unwrap();
    let again = transfer_pass(&mut src, &mut sink, nz(4), nz(10)).unwrap();
    assert_eq!((again.appended, again.read), (0, 0));
    assert!(again.caught_up);
    fill(&mut src, 11, 15);
    let inc = transfer_pass(&mut src, &mut sink, nz(4), nz(10)).unwrap();
    assert_eq!(inc.appended, 5);
    assert_eq!(sink.count(), Ok(15));
}

#[test]
fn aaud11_pump_stops_at_max_batches_then_continues() {
    let mut src = MemoryTransferSource::new();
    fill(&mut src, 1, 10);
    let mut sink = MemoryAppendOnlySink::new();
    let first = transfer_pass(&mut src, &mut sink, nz(3), nz(2)).unwrap();
    assert!(!first.caught_up);
    assert_eq!(first.appended, 6);
    let rest = transfer_pass(&mut src, &mut sink, nz(3), nz(10)).unwrap();
    assert!(rest.caught_up);
    assert_eq!(sink.count(), Ok(10));
}

#[test]
fn aaud11_pump_sink_failure_keeps_progress_and_recovers() {
    let mut src = MemoryTransferSource::new();
    fill(&mut src, 1, 10);
    let mut sink = FlakySink {
        inner: MemoryAppendOnlySink::new(),
        calls: 0,
        fail_on: 2,
    };
    let err = transfer_pass(&mut src, &mut sink, nz(4), nz(10)).unwrap_err();
    assert_eq!(
        err.kind,
        TransferErrorKind::Sink(AppendOnlySinkError::Unavailable)
    );
    assert_eq!(err.progress.appended, 4);
    assert_eq!(sink.count(), Ok(4));
    let st = transfer_pass(&mut src, &mut sink, nz(4), nz(10)).unwrap();
    assert!(st.caught_up);
    assert_eq!(sink.count(), Ok(10));
    assert_eq!(sink.last_seq(), Ok(Some(TransferSeq(10))));
}

#[test]
fn aaud11_pump_source_failure_leaves_sink_unchanged() {
    let mut sink = MemoryAppendOnlySink::new();
    let err = transfer_pass(&mut DownSource, &mut sink, nz(4), nz(10)).unwrap_err();
    assert_eq!(
        err.kind,
        TransferErrorKind::Source(TransferSourceError::Unavailable)
    );
    assert_eq!(sink.count(), Ok(0));
}

#[test]
fn aaud11_pump_rejects_source_contract_violations_without_writing() {
    // 非昇順・重複・件数超過。
    let cases: [Vec<u64>; 3] = [vec![3, 2], vec![2, 2], vec![1, 2, 3, 4, 5]];
    for seqs in cases {
        let mut sink = MemoryAppendOnlySink::new();
        let err = transfer_pass(&mut BrokenSource(seqs), &mut sink, nz(4), nz(10)).unwrap_err();
        assert_eq!(err.kind, TransferErrorKind::SourceContract);
        assert_eq!(sink.count(), Ok(0));
    }
    // 保存先が 5 まで進んだ後に、5 以下を返す転送元。
    let mut src = MemoryTransferSource::new();
    fill(&mut src, 1, 5);
    let mut sink = MemoryAppendOnlySink::new();
    transfer_pass(&mut src, &mut sink, nz(10), nz(10)).unwrap();
    let err = transfer_pass(&mut BrokenSource(vec![4, 5]), &mut sink, nz(4), nz(10)).unwrap_err();
    assert_eq!(err.kind, TransferErrorKind::SourceContract);
    assert_eq!(sink.count(), Ok(5));
}

#[test]
fn aaud11_pump_output_does_not_leak_payload() {
    let marker = b"MARKER-PAYLOAD-0123";
    let mut src = MemoryTransferSource::new();
    src.push(TransferRecord::new(TransferSeq(1), marker.to_vec()))
        .unwrap();
    let mut sink = FlakySink {
        inner: MemoryAppendOnlySink::new(),
        calls: 0,
        fail_on: 1,
    };
    let err = transfer_pass(&mut src, &mut sink, nz(4), nz(10)).unwrap_err();
    let ok = transfer_pass(&mut src, &mut sink, nz(4), nz(10)).unwrap();
    let text = format!("{err:?} {err} {ok:?}");
    assert!(!text.contains("MARKER"));
}

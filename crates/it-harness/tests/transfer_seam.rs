//! TASK-482 2/8: 転送元と追記専用の保存先の差し替え口の試験（AAUD-11）。
//! 実物の保存先の合格ではなく、AAUD-11 の確定に数えない（ACPT-7・CG-2）。

use std::num::NonZeroUsize;

use fandhe_auth_it_harness::transfer::memory::{MemoryAppendOnlySink, MemoryTransferSource};
use fandhe_auth_it_harness::transfer::{
    AppendOnlySink, AppendOnlySinkError, AppendOutcome, TransferRecord, TransferSeq, TransferSource,
};

fn rec(seq: u64, payload: &[u8]) -> TransferRecord {
    TransferRecord::new(TransferSeq(seq), payload)
}

fn lim(n: usize) -> NonZeroUsize {
    NonZeroUsize::new(n).unwrap()
}

fn source_with(n: u64) -> MemoryTransferSource {
    let mut s = MemoryTransferSource::new();
    for i in 1..=n {
        s.push(rec(i, &[i as u8])).unwrap();
    }
    s
}

/// 別の実装: 件数と最大位置だけを持つ。
#[derive(Default)]
struct CountingSink {
    count: u64,
    last: Option<TransferSeq>,
}

impl AppendOnlySink for CountingSink {
    fn append(&mut self, batch: &[TransferRecord]) -> Result<AppendOutcome, AppendOnlySinkError> {
        for r in batch {
            self.count += 1;
            self.last = Some(r.seq());
        }
        Ok(AppendOutcome {
            appended: batch.len() as u64,
            duplicates: 0,
        })
    }
    fn last_seq(&self) -> Result<Option<TransferSeq>, AppendOnlySinkError> {
        Ok(self.last)
    }
    fn count(&self) -> Result<u64, AppendOnlySinkError> {
        Ok(self.count)
    }
}

/// 試験用の呼び出し側（転送の本体ではない）。口だけを通して一度写す。
fn copy_once(src: &mut dyn TransferSource, sink: &mut dyn AppendOnlySink) {
    let after = sink.last_seq().unwrap();
    let batch = src.read_after(after, lim(100)).unwrap();
    sink.append(&batch).unwrap();
}

// AAUD-11: 保存先を差し替えられる。
#[test]
fn aaud11_sink_is_swappable_behind_dyn() {
    let sinks: Vec<Box<dyn AppendOnlySink>> = vec![
        Box::new(MemoryAppendOnlySink::new()),
        Box::new(CountingSink::default()),
    ];
    for mut sink in sinks {
        let mut src: Box<dyn TransferSource> = Box::new(source_with(5));
        copy_once(src.as_mut(), sink.as_mut());
        assert_eq!(sink.count().unwrap(), 5);
        assert_eq!(sink.last_seq().unwrap(), Some(TransferSeq(5)));
        // 再開: 位置の続きから読むので増えない。
        copy_once(src.as_mut(), sink.as_mut());
        assert_eq!(sink.count().unwrap(), 5);
    }
}

#[test]
fn aaud11_duplicate_same_payload_is_counted_not_written() {
    let mut sink = MemoryAppendOnlySink::new();
    sink.append(&[rec(1, b"a"), rec(2, b"b")]).unwrap();
    let out = sink.append(&[rec(2, b"b"), rec(3, b"c")]).unwrap();
    assert_eq!(
        out,
        AppendOutcome {
            appended: 1,
            duplicates: 1
        }
    );
    assert_eq!(sink.count().unwrap(), 3);
}

#[test]
fn aaud11_conflicting_payload_is_rejected_and_nothing_written() {
    let mut sink = MemoryAppendOnlySink::new();
    sink.append(&[rec(1, b"a")]).unwrap();
    let err = sink.append(&[rec(2, b"b"), rec(1, b"x")]).unwrap_err();
    assert_eq!(err, AppendOnlySinkError::InvalidBatch);
    let err = sink.append(&[rec(1, b"x"), rec(2, b"b")]).unwrap_err();
    assert_eq!(err, AppendOnlySinkError::Conflict);
    assert_eq!(sink.seqs(), vec![TransferSeq(1)]);
}

#[test]
fn aaud11_non_ascending_batch_is_rejected_whole() {
    let mut sink = MemoryAppendOnlySink::new();
    for batch in [
        vec![rec(2, b"b"), rec(1, b"a")],
        vec![rec(1, b"a"), rec(1, b"a")],
    ] {
        assert_eq!(
            sink.append(&batch).unwrap_err(),
            AppendOnlySinkError::InvalidBatch
        );
    }
    assert_eq!(sink.count().unwrap(), 0);
    assert_eq!(sink.last_seq().unwrap(), None);
}

#[test]
fn aaud11_empty_batch_appends_nothing() {
    let mut sink = MemoryAppendOnlySink::new();
    let out = sink.append(&[]).unwrap();
    assert_eq!((out.appended, out.duplicates), (0, 0));
}

#[test]
fn aaud11_source_reads_after_in_order_with_limit() {
    let mut src = source_with(5);
    let got = src.read_after(Some(TransferSeq(1)), lim(2)).unwrap();
    let seqs: Vec<_> = got.iter().map(|r| r.seq()).collect();
    assert_eq!(seqs, vec![TransferSeq(2), TransferSeq(3)]);
    assert_eq!(src.read_after(None, lim(10)).unwrap().len(), 5);
    assert!(
        src.read_after(Some(TransferSeq(5)), lim(10))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn aaud11_source_rejects_non_ascending_push() {
    let mut src = source_with(2);
    assert!(src.push(rec(2, b"x")).is_err());
    assert!(src.push(rec(1, b"x")).is_err());
    assert!(src.push(rec(3, b"x")).is_ok());
}

// SECR-23・AAUD-30: 出力に中身を載せない。
#[test]
fn secr23_outputs_do_not_contain_payload() {
    let marker: Vec<u8> = format!("m{}-zq", std::process::id()).into_bytes();
    let text = String::from_utf8(marker.clone()).unwrap();
    let r = rec(7, &marker);
    let mut sink = MemoryAppendOnlySink::new();
    sink.append(std::slice::from_ref(&r)).unwrap();
    let conflict = sink.append(&[rec(7, b"other")]).unwrap_err();
    let mut outs = vec![
        format!("{r:?}"),
        format!("{sink:?}"),
        format!("{:?}", source_with(1)),
    ];
    for e in [
        AppendOnlySinkError::Unavailable,
        AppendOnlySinkError::InvalidBatch,
        conflict,
        AppendOnlySinkError::Internal,
    ] {
        outs.push(format!("{e} {e:?}"));
    }
    for o in outs {
        assert!(!o.contains(&text), "payload leaked: {o}");
    }
}

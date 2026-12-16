//! 転送元・追記専用の保存先のメモリの参照実装（試験用。TASK-482 2/8）。実物の保存先ではない（ACPT-7）。

use std::collections::BTreeMap;
use std::fmt;
use std::num::NonZeroUsize;

use super::{
    AppendOnlySink, AppendOnlySinkError, AppendOutcome, TransferRecord, TransferSeq,
    TransferSource, TransferSourceError,
};

/// メモリの転送元。位置の昇順でだけ足せる。
#[derive(Default)]
pub struct MemoryTransferSource {
    records: Vec<TransferRecord>,
}

impl MemoryTransferSource {
    /// 空の転送元。
    pub fn new() -> Self {
        Self::default()
    }

    /// 末尾に足す。直前の位置以下なら `Internal` で拒否する。
    pub fn push(&mut self, record: TransferRecord) -> Result<(), TransferSourceError> {
        if self.records.last().is_some_and(|l| l.seq() >= record.seq()) {
            return Err(TransferSourceError::Internal);
        }
        self.records.push(record);
        Ok(())
    }
}

impl fmt::Debug for MemoryTransferSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryTransferSource")
            .field("len", &self.records.len())
            .finish()
    }
}

impl TransferSource for MemoryTransferSource {
    fn read_after(
        &mut self,
        after: Option<TransferSeq>,
        limit: NonZeroUsize,
    ) -> Result<Vec<TransferRecord>, TransferSourceError> {
        Ok(self
            .records
            .iter()
            .filter(|r| after.is_none_or(|a| r.seq() > a))
            .take(limit.get())
            .cloned()
            .collect())
    }
}

/// メモリの追記専用の保存先。
#[derive(Default)]
pub struct MemoryAppendOnlySink {
    stored: BTreeMap<TransferSeq, Box<[u8]>>,
}

impl MemoryAppendOnlySink {
    /// 空の保存先。
    pub fn new() -> Self {
        Self::default()
    }

    /// 保存済みの位置の一覧（昇順）。中身は返さない。
    pub fn seqs(&self) -> Vec<TransferSeq> {
        self.stored.keys().copied().collect()
    }
}

impl fmt::Debug for MemoryAppendOnlySink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryAppendOnlySink")
            .field("len", &self.stored.len())
            .finish()
    }
}

impl AppendOnlySink for MemoryAppendOnlySink {
    fn append(&mut self, batch: &[TransferRecord]) -> Result<AppendOutcome, AppendOnlySinkError> {
        if batch.windows(2).any(|w| w[0].seq() >= w[1].seq()) {
            return Err(AppendOnlySinkError::InvalidBatch);
        }
        // 全部か無し: 書く前に矛盾を全て確かめる。
        let mut fresh = Vec::new();
        let mut duplicates = 0u64;
        for r in batch {
            match self.stored.get(&r.seq()) {
                Some(p) if **p == *r.payload() => duplicates += 1,
                Some(_) => return Err(AppendOnlySinkError::Conflict),
                None => fresh.push(r),
            }
        }
        let appended = fresh.len() as u64;
        for r in fresh {
            self.stored.insert(r.seq(), r.payload().into());
        }
        Ok(AppendOutcome {
            appended,
            duplicates,
        })
    }

    fn last_seq(&self) -> Result<Option<TransferSeq>, AppendOnlySinkError> {
        Ok(self.stored.keys().next_back().copied())
    }

    fn count(&self) -> Result<u64, AppendOnlySinkError> {
        Ok(self.stored.len() as u64)
    }
}

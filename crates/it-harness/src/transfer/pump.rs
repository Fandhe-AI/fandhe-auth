//! 転送元から追記専用の保存先へ記録を写す本体（TASK-482 3/8。AAUD-11）。試験専用で、本番のビルドには入らない。
//!
//! 役割: 保存先の最大の位置から再開し、転送元をバッチで読んで保存先へ追記する。同期・std だけで、
//! 時刻・スレッド・環境変数・設定を持たない（DPOL-30〜32）。方式の選び（`TASK-29`）はしない。
//!
//! 安全: 転送元の記録を消さず印も付けない（AAUD-9）。保存先は追記だけ（AAUD-11）。
//! 誤り・`Debug` は固定の文言と件数だけで、中身を載せない（SECR-23・AAUD-30）。名前・形は仮称で、人が確認する。

use std::fmt;
use std::num::NonZeroUsize;

use super::{
    AppendOnlySink, AppendOnlySinkError, TransferRecord, TransferSeq, TransferSource,
    TransferSourceError,
};

/// 1 回の転送で進んだ件数。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransferStats {
    /// 読んだバッチの数。
    pub batches: u64,
    /// 転送元から読んだ件数。
    pub read: u64,
    /// 保存先に新しく書いた件数。
    pub appended: u64,
    /// 保存済みと同じで書かなかった件数。
    pub duplicates: u64,
    /// 転送元の末尾まで追いついたか。
    pub caught_up: bool,
}

/// 転送が止まった理由。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransferErrorKind {
    /// 転送元の誤り。
    Source(TransferSourceError),
    /// 保存先の誤り。
    Sink(AppendOnlySinkError),
    /// 転送元が契約に反した（件数超過・位置が `after` 以下・昇順でない）。何も書かずに止める。
    SourceContract,
}

/// 転送の誤り。止まるまでの進みを持つ。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransferError {
    /// 止まった理由。
    pub kind: TransferErrorKind,
    /// 止まるまでに保存先へ書いた分の進み。
    pub progress: TransferStats,
}

impl fmt::Display for TransferError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.kind {
            TransferErrorKind::Source(_) => "transfer stopped: source error",
            TransferErrorKind::Sink(_) => "transfer stopped: sink error",
            TransferErrorKind::SourceContract => "transfer stopped: source contract violation",
        })
    }
}

impl std::error::Error for TransferError {}

/// 転送元の契約（件数・`after` より大きい・狭義の昇順）を確かめる。
fn check_batch(batch: &[TransferRecord], after: Option<TransferSeq>, limit: usize) -> bool {
    if batch.len() > limit {
        return false;
    }
    let mut prev = after;
    for r in batch {
        if prev.is_some_and(|p| r.seq() <= p) {
            return false;
        }
        prev = Some(r.seq());
    }
    true
}

/// 保存先の最大の位置から、最大 `max_batches` バッチ（1 バッチ最大 `batch_limit` 件）を転送する。
///
/// - 開始の位置は毎回 `sink.last_seq()`。途中で止まっても次の呼び出しが保存先の位置から再開する。
/// - 転送元は「返した最大の位置以下の記録を後から返さない」ことが前提（`TransferSource::read_after` の doc）。
/// - 空のバッチで `caught_up = true`。`max_batches` に達したら `caught_up = false` で返す。
/// - 保存先の `append` は全部か無しなので、失敗したバッチは進みに数えない。
pub fn transfer_pass(
    src: &mut dyn TransferSource,
    sink: &mut dyn AppendOnlySink,
    batch_limit: NonZeroUsize,
    max_batches: NonZeroUsize,
) -> Result<TransferStats, TransferError> {
    let mut stats = TransferStats::default();
    let fail = |kind, progress| TransferError { kind, progress };
    let mut cursor = sink
        .last_seq()
        .map_err(|e| fail(TransferErrorKind::Sink(e), stats))?;
    for _ in 0..max_batches.get() {
        let batch = src
            .read_after(cursor, batch_limit)
            .map_err(|e| fail(TransferErrorKind::Source(e), stats))?;
        let Some(last) = batch.last().map(TransferRecord::seq) else {
            stats.caught_up = true;
            return Ok(stats);
        };
        if !check_batch(&batch, cursor, batch_limit.get()) {
            return Err(fail(TransferErrorKind::SourceContract, stats));
        }
        let out = sink
            .append(&batch)
            .map_err(|e| fail(TransferErrorKind::Sink(e), stats))?;
        stats.batches = stats.batches.saturating_add(1);
        stats.read = stats.read.saturating_add(batch.len() as u64);
        stats.appended = stats.appended.saturating_add(out.appended);
        stats.duplicates = stats.duplicates.saturating_add(out.duplicates);
        cursor = Some(last);
    }
    Ok(stats)
}

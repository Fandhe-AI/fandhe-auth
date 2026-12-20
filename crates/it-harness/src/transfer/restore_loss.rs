//! 復元の前の転送で失われる記録の件数の計測点（TASK-482 7/8。AAUD-11）。試験専用で、本番のビルドには入らない。
//!
//! 役割: 切断点（業務の DB を失う瞬間）の [`MeteredSink`] の写し [`RestoreCut`] と、復元後の転送元・成功を返した位置の記録
//! [`AckLog`] から、未到達のうち復元後に残らない件数（lost）を [`RestoreLossReport`] に数える。
//! 生き残るかは位置の大小でなく、復元後の転送元を走査した位置の集合で決める。数えるだけで判定しない（`TASK-29`・ACPT-7・CG-2）。
//! 名前・キー名・形は仮称で、人が確認する。
//!
//! 前提: 全 commit を `note_commit` で登録済みで、復元の直後・新しい commit の前に測る（位置の使い回しを区別しない）。
//! 安全: 読むだけで、転送元・保存先に削除・巻き戻しの口を足さない（AAUD-9・AAUD-11）。出力・`Debug`・誤りは固定の文言と件数だけで、
//! 位置・中身・RPO の例外のラベルを載せない（SECR-23・AAUD-30）。環境変数・設定・feature を持たない（DPOL-30〜32）。

use std::collections::BTreeSet;
use std::fmt;
use std::num::NonZeroUsize;

use super::lag::{LagClock, MeteredSink};
use super::{AppendOnlySink, TransferSeq, TransferSource, TransferSourceError};

/// 出力の形式の識別子（仮置き）。
pub const TRANSFER_RESTORE_LOSS_FORMAT: &str = "fandhe-auth-it-transfer-restore-loss/1";

/// 計測の誤り。固定の文言だけで、値を載せない。報告は返さない（fail-closed）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestoreLossError {
    /// 同じ位置の応答を 2 回記録した。
    DuplicateAcknowledgement,
    /// 復元後の転送元の誤り。
    Source(TransferSourceError),
    /// 復元後の転送元が口の契約（件数・`after` より大・狭義の昇順）に外れた。
    SourceContract,
    /// 走査の上限内で切断点の最大の位置に届かなかった。
    Incomplete,
    /// 件数が表せる範囲を超えた。
    Overflow,
}

impl fmt::Display for RestoreLossError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::DuplicateAcknowledgement => "restore loss: acknowledgement already recorded",
            Self::Source(_) => "restore loss: source error",
            Self::SourceContract => "restore loss: source violated its contract",
            Self::Incomplete => "restore loss: scan incomplete",
            Self::Overflow => "restore loss: value out of range",
        })
    }
}

impl std::error::Error for RestoreLossError {}

/// 呼び出し元へ成功を返した位置の記録。試験は `respond` が `Ok` を返した後にだけ記録する。
#[derive(Default)]
pub struct AckLog {
    acked: BTreeSet<TransferSeq>,
}

impl AckLog {
    /// 空の記録。
    pub fn new() -> Self {
        Self::default()
    }

    /// 成功を返した位置を記録する。同じ位置の 2 回目は誤りで、状態を変えない。
    pub fn note_acknowledged(&mut self, seq: TransferSeq) -> Result<(), RestoreLossError> {
        if self.acked.insert(seq) {
            Ok(())
        } else {
            Err(RestoreLossError::DuplicateAcknowledgement)
        }
    }
}

impl fmt::Debug for AckLog {
    /// 件数だけを出す。
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AckLog")
            .field("len", &self.acked.len())
            .finish()
    }
}

/// 切断点の写し。取った後の転送で値が変わらない。位置を返す口は置かない。
#[derive(Clone)]
pub struct RestoreCut {
    pending: BTreeSet<TransferSeq>,
    arrived: BTreeSet<TransferSeq>,
    committed: u64,
}

impl RestoreCut {
    /// 今の [`MeteredSink`] の状態を写す。計測側が件数のあふれを抱えていれば `Overflow`。
    pub fn capture<S: AppendOnlySink, C: LagClock>(
        sink: &MeteredSink<S, C>,
    ) -> Result<Self, RestoreLossError> {
        let (pending, arrived, committed) = sink.positions().ok_or(RestoreLossError::Overflow)?;
        Ok(Self {
            pending,
            arrived,
            committed,
        })
    }

    /// 未到達の位置（crate 内。位置を公開 API に出さない）。
    pub(super) fn pending(&self) -> &BTreeSet<TransferSeq> {
        &self.pending
    }
}

impl fmt::Debug for RestoreCut {
    /// 件数だけを出す（位置を出さない）。
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RestoreCut")
            .field("committed", &self.committed)
            .field("pending", &self.pending.len())
            .field("arrived", &self.arrived.len())
            .finish()
    }
}

/// 件数の集計。committed = transferred + pending、pending = restored + lost、lost = lost_acknowledged + lost_unacknowledged。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RestoreLossReport {
    /// 登録した commit の件数。
    pub committed: u64,
    /// 切断点までに保存先へ最初に届いた件数。
    pub transferred: u64,
    /// 切断点で未到達の件数。
    pub pending: u64,
    /// 未到達のうち復元後の転送元に残る件数（後で転送でき、欠けない）。
    pub restored: u64,
    /// 未到達のうち復元後の転送元に無い件数（転送の前に復元して失う記録）。
    pub lost: u64,
    /// lost のうち成功を返した件数（RPO 0 との差の材料。読みは仮）。
    pub lost_acknowledged: u64,
    /// lost のうち成功を返していない件数。
    pub lost_unacknowledged: u64,
    /// 到達済みだが復元後の転送元に無い件数（記録は保存先にある）。
    pub sink_only: u64,
    /// 登録していない位置への応答の件数（試験の組み立ての誤りの印）。
    pub unmatched_acknowledgements: u64,
}

impl RestoreLossReport {
    /// 固定のキーと値（件数）の組。キーと順は固定。
    pub fn entries(&self) -> Vec<(&'static str, String)> {
        vec![
            (
                "transfer_restore_loss_committed",
                self.committed.to_string(),
            ),
            (
                "transfer_restore_loss_transferred",
                self.transferred.to_string(),
            ),
            ("transfer_restore_loss_pending", self.pending.to_string()),
            ("transfer_restore_loss_restored", self.restored.to_string()),
            ("transfer_restore_loss_lost", self.lost.to_string()),
            (
                "transfer_restore_loss_lost_acknowledged",
                self.lost_acknowledged.to_string(),
            ),
            (
                "transfer_restore_loss_lost_unacknowledged",
                self.lost_unacknowledged.to_string(),
            ),
            (
                "transfer_restore_loss_sink_only",
                self.sink_only.to_string(),
            ),
            (
                "transfer_restore_loss_unmatched_acknowledgements",
                self.unmatched_acknowledgements.to_string(),
            ),
        ]
    }
}

impl fmt::Display for RestoreLossReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{TRANSFER_RESTORE_LOSS_FORMAT}: committed={} pending={} lost={} lost_acknowledged={}",
            self.committed, self.pending, self.lost, self.lost_acknowledged
        )
    }
}

fn to_u64(n: usize) -> Result<u64, RestoreLossError> {
    u64::try_from(n).map_err(|_| RestoreLossError::Overflow)
}

fn sub(a: u64, b: u64) -> Result<u64, RestoreLossError> {
    a.checked_sub(b).ok_or(RestoreLossError::Overflow)
}

/// 復元後の転送元を走査し、切断点の未到達・到達済みのうち残る位置を集める。最大の位置に達するか空のバッチで止める。
fn scan_survivors(
    cut: &RestoreCut,
    restored: &mut dyn TransferSource,
    batch_limit: NonZeroUsize,
    max_batches: NonZeroUsize,
) -> Result<BTreeSet<TransferSeq>, RestoreLossError> {
    let top = cut.pending.iter().chain(cut.arrived.iter()).max().copied();
    let mut found = BTreeSet::new();
    let Some(top) = top else {
        return Ok(found);
    };
    let mut after: Option<TransferSeq> = None;
    for _ in 0..max_batches.get() {
        let batch = restored
            .read_after(after, batch_limit)
            .map_err(RestoreLossError::Source)?;
        if batch.len() > batch_limit.get() {
            return Err(RestoreLossError::SourceContract);
        }
        let mut prev = after;
        for r in &batch {
            let seq = r.seq();
            if prev.is_some_and(|p| seq <= p) {
                return Err(RestoreLossError::SourceContract);
            }
            prev = Some(seq);
            if cut.pending.contains(&seq) || cut.arrived.contains(&seq) {
                found.insert(seq);
            }
        }
        // 空のバッチか最大の位置への到達で走査を終える。
        match batch.last() {
            Some(last) if last.seq() < top => after = Some(last.seq()),
            _ => return Ok(found),
        }
    }
    Err(RestoreLossError::Incomplete)
}

/// 切断点・成功を返した位置の記録・復元後の転送元から件数を数える。誤り・契約違反・走査の未完了は報告を返さない。
pub fn measure_restore_loss(
    cut: &RestoreCut,
    acks: &AckLog,
    restored: &mut dyn TransferSource,
    batch_limit: NonZeroUsize,
    max_batches: NonZeroUsize,
) -> Result<RestoreLossReport, RestoreLossError> {
    measure_restore_loss_detailed(cut, acks, restored, batch_limit, max_batches).map(|(r, _)| r)
}

/// [`measure_restore_loss`] と同じ数え方で、失う位置の集合も返す（crate 内。位置を公開 API に出さない）。
pub(super) fn measure_restore_loss_detailed(
    cut: &RestoreCut,
    acks: &AckLog,
    restored: &mut dyn TransferSource,
    batch_limit: NonZeroUsize,
    max_batches: NonZeroUsize,
) -> Result<(RestoreLossReport, BTreeSet<TransferSeq>), RestoreLossError> {
    let survivors = scan_survivors(cut, restored, batch_limit, max_batches)?;

    let pending = to_u64(cut.pending.len())?;
    let transferred = to_u64(cut.arrived.len())?;
    let committed = pending
        .checked_add(transferred)
        .ok_or(RestoreLossError::Overflow)?;
    if committed != cut.committed {
        return Err(RestoreLossError::Overflow);
    }
    let mut lost = 0u64;
    let mut lost_acknowledged = 0u64;
    let mut lost_set = BTreeSet::new();
    for seq in cut.pending.iter().filter(|s| !survivors.contains(s)) {
        lost_set.insert(*seq);
        lost = lost.checked_add(1).ok_or(RestoreLossError::Overflow)?;
        if acks.acked.contains(seq) {
            lost_acknowledged = lost_acknowledged
                .checked_add(1)
                .ok_or(RestoreLossError::Overflow)?;
        }
    }
    let sink_only = to_u64(
        cut.arrived
            .iter()
            .filter(|s| !survivors.contains(s))
            .count(),
    )?;
    let unmatched = to_u64(
        acks.acked
            .iter()
            .filter(|s| !cut.pending.contains(s) && !cut.arrived.contains(s))
            .count(),
    )?;
    let report = RestoreLossReport {
        committed,
        transferred,
        pending,
        restored: sub(pending, lost)?,
        lost,
        lost_acknowledged,
        lost_unacknowledged: sub(lost, lost_acknowledged)?,
        sink_only,
        unmatched_acknowledgements: unmatched,
    };
    Ok((report, lost_set))
}

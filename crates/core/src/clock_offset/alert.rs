//! 時計の差の判定の結果を組込み先へ知らせる口と、測定・判定・知らせを 1 回で行う型（`AVLB-31`・`CLM-20`・TASK-554 3/6）。
//!
//! 契約:
//! - 組込み先が自分の周期で [`ClockOffsetAlerter::check`] を呼ぶ。
//! - `Within` でない測定は毎回知らせ、重複を抑えない。不明は「差なし」に畳まず、警報と別の種別で知らせる。
//! - 知らせの順は前後しうる。受け手はインスタンス ID と連番で重複を除き、並べる。
//! - 知らせの失敗は戻り値で返し、保持も再送もしない。
//!
//! 作らないもの: 周期・タイマー、監視の道具への送出（組込み先）。
//! 状態: 名前・形・置き場は仮称で人の確認待ち。型と口は `pub(crate)`。

use super::threshold::{AlertReason, TSkew, ThresholdJudgment, judge};
use super::{ClockOffsetRecorder, DbTimeSource, SampleOutcome, UnknownReason};
use crate::ports::Clock;
use crate::status_observer::InstanceId;

/// 知らせる内容。差・閾値・時刻の数値と文字列を持たない（`SECR-23`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) enum ClockNotice {
    /// 差が閾値を超えた、または超えている可能性がある。
    Alert {
        instance_id: InstanceId,
        sequence: u64,
        reason: AlertReason,
    },
    /// 差が分からず、超過の有無を言えない。
    Unmeasured {
        instance_id: InstanceId,
        sequence: u64,
        reason: UnknownReason,
    },
    /// 連番が尽きて記録できない。
    SequenceExhausted { instance_id: InstanceId },
}

/// 知らせの失敗の種別。欄・文字列・原因を持たない（`SECR-23`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) enum ClockNoticeError {
    Error,
    Timeout,
}

/// 知らせを受ける口。実装は組込み先。既定の実装つきのメソッドを置かない（`HOST-23`）。
pub(crate) trait ClockNoticePort: Send + Sync {
    /// 知らせを 1 件渡す。
    ///
    /// 渡せなかったら必ず `Err` を返す。期限は実装が持ち、超えたら `Timeout`。
    fn notify(
        &self,
        notice: ClockNotice,
    ) -> impl Future<Output = Result<(), ClockNoticeError>> + Send;
}

/// [`ClockOffsetAlerter::check`] の結果。
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) enum CheckOutcome {
    /// 別の測定が実行中で、測定も知らせもしなかった。
    Skipped,
    /// 閾値以内で、知らせなかった。
    Within,
    /// 知らせを口へ渡した。`delivery` が `Err` なら渡せていない。
    Reported {
        notice: ClockNotice,
        delivery: Result<(), ClockNoticeError>,
    },
}

/// 記録器・閾値・知らせの口の組。
pub(crate) struct ClockOffsetAlerter<S, C, P> {
    pub(super) recorder: ClockOffsetRecorder<S, C>,
    t_skew: TSkew,
    port: P,
}

impl<S: DbTimeSource, C: Clock, P: ClockNoticePort> ClockOffsetAlerter<S, C, P> {
    pub(crate) const fn new(recorder: ClockOffsetRecorder<S, C>, t_skew: TSkew, port: P) -> Self {
        Self {
            recorder,
            t_skew,
            port,
        }
    }

    /// 1 回測り、その回の記録だけを判定して、`Within` でなければ知らせる。
    ///
    /// 口が応答しない間も、別の呼び出しは測定できる。future を知らせの途中で落としても記録は残る。
    pub(crate) async fn check(&self) -> CheckOutcome {
        let notice = match self.recorder.sample().await {
            SampleOutcome::Skipped => return CheckOutcome::Skipped,
            SampleOutcome::SequenceExhausted => ClockNotice::SequenceExhausted {
                instance_id: self.recorder.instance_id,
            },
            SampleOutcome::Recorded(record) => {
                let instance_id = record.instance_id();
                let sequence = record.sequence();
                match judge(self.t_skew, record.offset()) {
                    ThresholdJudgment::Within => return CheckOutcome::Within,
                    ThresholdJudgment::Alert(reason) => ClockNotice::Alert {
                        instance_id,
                        sequence,
                        reason,
                    },
                    ThresholdJudgment::Unknown(reason) => ClockNotice::Unmeasured {
                        instance_id,
                        sequence,
                        reason,
                    },
                }
            }
        };
        let delivery = self.port.notify(notice).await;
        CheckOutcome::Reported { notice, delivery }
    }
}

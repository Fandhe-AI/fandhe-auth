//! 記録された時計の差が警報の閾値を超えたかの判定（`AVLB-31`・`CLM-20`・TASK-554 2/6）。
//!
//! - 閾値は T_skew の半分で、超えたら警報の対象。引数・設定で受けない（緩める口を作らない）。
//! - 呼び手は `Within` 以外を「差なし」と扱わない。判定は差で認証・期限を補正しない。
//! - 名前・置き場は仮称で人の確認待ち。知らせる口は持たない。

use super::{ClockOffset, UnknownReason};

/// T_skew の初期値（ミリ秒。`CLM-20`）。
pub(crate) const T_SKEW_MS: i64 = 5_000;

/// 警報の閾値。T_skew の半分（`AVLB-31`）。
const ALERT_THRESHOLD_MS: i64 = T_SKEW_MS / 2;

const _: () = assert!(T_SKEW_MS > 0 && T_SKEW_MS % 2 == 0);

/// 閾値の判定の結果。差・閾値・時刻の数値を持たない（`SECR-23`）。
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) enum ThresholdJudgment {
    /// 差の幅の全体が閾値以内。
    Within,
    Alert(AlertReason),
    /// 差が分からない。超過の有無は言えない。
    Unknown(UnknownReason),
}

/// 警報の対象にした理由。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) enum AlertReason {
    /// 差の幅の全体が閾値の外。
    Exceeded,
    /// 超えている可能性がある（幅が閾値をまたぐ、または差が `i64` に収まらない）。
    MayExceed,
}

/// 差を閾値と比べる。ちょうど閾値は「超えた」に当たらない。
///
/// 境界との比較だけで書き、引き算や `abs` を使わない（`i64` の端でもあふれない）。
pub(crate) const fn judge(offset: ClockOffset) -> ThresholdJudgment {
    match offset {
        ClockOffset::Known { min_ms, max_ms } => {
            if min_ms > ALERT_THRESHOLD_MS || max_ms < -ALERT_THRESHOLD_MS {
                ThresholdJudgment::Alert(AlertReason::Exceeded)
            } else if min_ms >= -ALERT_THRESHOLD_MS && max_ms <= ALERT_THRESHOLD_MS {
                ThresholdJudgment::Within
            } else {
                ThresholdJudgment::Alert(AlertReason::MayExceed)
            }
        }
        // 収まらない端は必ず閾値の外にある。
        ClockOffset::Unknown(UnknownReason::OutOfRange) => {
            ThresholdJudgment::Alert(AlertReason::MayExceed)
        }
        ClockOffset::Unknown(
            reason @ (UnknownReason::DbError
            | UnknownReason::DbTimeout
            | UnknownReason::ClockWentBack),
        ) => ThresholdJudgment::Unknown(reason),
    }
}

#[cfg(test)]
mod tests;

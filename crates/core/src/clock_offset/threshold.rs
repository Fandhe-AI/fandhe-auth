//! 記録された時計の差が警報の閾値を超えたかの判定（`AVLB-31`・`CLM-20`・TASK-554 2/6）。
//!
//! - 閾値は T_skew の半分で、超えたら警報の対象。T_skew は [`TSkew`] で受け、締める側だけを許す。
//! - 呼び手は `Within` 以外を「差なし」と扱わない。判定は差で認証・期限を補正しない。
//! - 名前・置き場は仮称で人の確認待ち。知らせる口は `alert`。

use std::time::Duration;

use super::{ClockOffset, UnknownReason};
use crate::auth_config::AuthConfig;

/// T_skew の初期値（ミリ秒。`CLM-20`）。緩める上端は無いので、受け付ける値の上限でもある。
///
/// 初期値で、要件の値として確かめたものではない。本番の開始から 3 か月の後に見直す（`D-2026-10-17-19`）。
const INITIAL_T_SKEW_MS: i64 = 5_000;

const _: () = assert!(INITIAL_T_SKEW_MS > 0);

/// 検査済みの T_skew（ミリ秒）。初期値より緩い値と 0 以下の値は持てない（`CLM-20`・`DPOL-32`）。
///
/// 設定からは `from_config` で作る。ほかの値との関係式は `auth_config` の検査が持つ。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct TSkew(i64);

impl TSkew {
    /// 初期値。
    pub(crate) const INITIAL: Self = Self(INITIAL_T_SKEW_MS);

    /// `1..=`初期値だけを受け付ける。範囲の外は丸めずに拒否する。
    pub(crate) const fn new(ms: i64) -> Option<Self> {
        if ms > 0 && ms <= INITIAL_T_SKEW_MS {
            Some(Self(ms))
        } else {
            None
        }
    }

    /// 設定の `clock_skew` を検査して作る。初期値を超える値は、切り捨てる前に拒否する。
    ///
    /// # Errors
    ///
    /// 初期値を超える値と、ミリ秒で 0 になる値。
    pub(crate) fn from_config(config: &AuthConfig) -> Result<Self, TSkewError> {
        let skew = config.clock_skew();
        if skew > Duration::from_millis(Self::INITIAL.as_millis()) {
            return Err(TSkewError::TooLong);
        }
        let ms = i64::try_from(skew.as_millis()).map_err(|_| TSkewError::TooLong)?;
        Self::new(ms).ok_or(TSkewError::TooShort)
    }

    /// 値（ミリ秒。型の不変条件により正）。
    pub(crate) const fn as_millis(self) -> u64 {
        self.0.unsigned_abs()
    }

    /// 警報の閾値。T_skew の半分（`AVLB-31`）。
    ///
    /// 差は整数のミリ秒なので、奇数の T_skew の切り捨ては判定の結果を変えない（締める向きにも緩む向きにも）。
    const fn alert_threshold_ms(self) -> i64 {
        self.0 / 2
    }
}

/// T_skew の設定の拒否の理由。値は持たない（`SECR-23`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TSkewError {
    TooLong,
    TooShort,
}

/// 値を出さない（`SECR-23`）。
impl core::fmt::Debug for TSkew {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("TSkew")
    }
}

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
pub(crate) const fn judge(t_skew: TSkew, offset: ClockOffset) -> ThresholdJudgment {
    let threshold_ms = t_skew.alert_threshold_ms();
    match offset {
        ClockOffset::Known { min_ms, max_ms } => {
            if min_ms > threshold_ms || max_ms < -threshold_ms {
                ThresholdJudgment::Alert(AlertReason::Exceeded)
            } else if min_ms >= -threshold_ms && max_ms <= threshold_ms {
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

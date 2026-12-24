//! 確認の周期と写しの有効期間の検査（`RVPG-62` (5)・`HOST-17`。TASK-786 7/10）。
//!
//! 役割: [`AuthConfig`] の周期と有効期間を [`StatusTiming::from_config`] で検査し、通った値だけを観測器へ渡す。
//! 観測器は検査済みの [`StatusTiming`] だけを受け、検査の飛ばしと既定値を型で塞ぐ。
//!
//! 拒否するのは未設定、ミリ秒で 0 になる周期、周期より短い有効期間だけ。数値の下限・上限は置かない（`HOST-17`）。
//! 比べる有効期間は `observe` と同じく 1 ms 未満の端数を切り捨てた値（厳しい側）。
//! 試験の数値は要件の値ではない。この module があることは `RVPG-62` を満たしたことを意味しない（CG-2・`ACPT-7`）。
//!
//! 名前・形は仮称で crate の外に出さない。

use core::fmt;
use std::time::Duration;

use crate::auth_config::AuthConfig;

/// 検査を通した周期と有効期間（有効期間の端数を切り捨てた値 ≥ 周期）。欄は非公開で、`from_config` でしか作れない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StatusTiming {
    probe_interval: Duration,
    max_age: Duration,
}

/// 検査の失敗。項目名だけを持ち、設定の値を持たない（`HOST-17`・`SECR-23`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) enum StatusTimingError {
    ProbeIntervalUnset,
    MaxAgeUnset,
    ProbeIntervalTooShort,
    MaxAgeShorterThanProbeInterval,
}

impl StatusTiming {
    /// 未設定は拒否する。既定値は置かない。両方が未設定なら周期の誤りを返す。
    ///
    /// # Errors
    ///
    /// 周期か有効期間が未設定、周期がミリ秒で 0、または有効期間（1 ms 未満を切り捨て）が周期より短いとき。
    pub(crate) fn from_config(config: &AuthConfig) -> Result<Self, StatusTimingError> {
        let probe_interval = config
            .status_probe_interval()
            .ok_or(StatusTimingError::ProbeIntervalUnset)?;
        let max_age = config
            .status_snapshot_max_age()
            .ok_or(StatusTimingError::MaxAgeUnset)?;
        if probe_interval.as_millis() == 0 {
            return Err(StatusTimingError::ProbeIntervalTooShort);
        }
        let sub_ms = Duration::from_nanos(u64::from(max_age.subsec_nanos() % 1_000_000));
        if max_age - sub_ms < probe_interval {
            return Err(StatusTimingError::MaxAgeShorterThanProbeInterval);
        }
        Ok(Self {
            probe_interval,
            max_age,
        })
    }

    pub(crate) const fn probe_interval(&self) -> Duration {
        self.probe_interval
    }

    pub(crate) const fn max_age(&self) -> Duration {
        self.max_age
    }
}

impl fmt::Display for StatusTimingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ProbeIntervalUnset => "invalid status_probe_interval: unset",
            Self::MaxAgeUnset => "invalid status_snapshot_max_age: unset",
            Self::ProbeIntervalTooShort => "invalid status_probe_interval: too short",
            Self::MaxAgeShorterThanProbeInterval => {
                "invalid status_snapshot_max_age: shorter than status_probe_interval"
            }
        })
    }
}

impl std::error::Error for StatusTimingError {}

/// 試験用。検査を通した値だけを作り、検査を飛ばす口にしない。
#[cfg(test)]
pub(super) fn test_timing(probe_interval: Duration, max_age: Duration) -> StatusTiming {
    let config = AuthConfig::new()
        .with_status_probe_interval(probe_interval)
        .with_status_snapshot_max_age(max_age);
    StatusTiming::from_config(&config).expect("test timing satisfies the relation")
}

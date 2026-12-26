//! 再認証の窓 W の検査（`SESS-39`）。設定の検査と関門が同じ規則を使う。
//!
//! 名前・置き場は仮称で人の確認待ち（`LIB-15`）。

use std::time::Duration;

use crate::auth_config::{AuthConfig, DEFAULT_REAUTH_WINDOW};

/// 検査を通した窓（ミリ秒）。欄は非公開で、`new` と `from_config` でしか作れない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReauthWindow {
    millis: i64,
}

/// 窓の拒否の理由。設定値は持たない（`SECR-23`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReauthWindowError {
    /// 上限（初期値と同じ 5 分）を超える。
    TooLong,
    /// ミリ秒に切り捨てると 0 になる。
    TooShort,
}

impl ReauthWindow {
    /// 設定の窓を [`Self::new`] で検査する。
    ///
    /// # Errors
    ///
    /// [`Self::new`] と同じ。
    pub(crate) fn from_config(config: &AuthConfig) -> Result<Self, ReauthWindowError> {
        Self::new(config.reauth_window())
    }

    /// 窓を検査して作る。範囲の外は丸めず、既定値で埋めずに拒否する（締める側だけを受ける）。
    ///
    /// - 上限は `Duration` のまま比べる。ミリ秒未満は切り捨てる（窓が短くなる側）。
    ///
    /// # Errors
    ///
    /// 5 分超は `TooLong`、1 ミリ秒未満は `TooShort`。
    pub(crate) fn new(value: Duration) -> Result<Self, ReauthWindowError> {
        if value > DEFAULT_REAUTH_WINDOW {
            return Err(ReauthWindowError::TooLong);
        }
        let millis = i64::try_from(value.as_millis()).map_err(|_| ReauthWindowError::TooLong)?;
        if millis == 0 {
            return Err(ReauthWindowError::TooShort);
        }
        Ok(Self { millis })
    }

    /// 長さ（ミリ秒）。常に正。
    pub(crate) fn as_millis(self) -> i64 {
        self.millis
    }
}

//! 認証セッションの絶対期限の長さ S_max の検査と、期限の時刻の計算（`SESS-18`・`HOST-17`）。
//!
//! 後続の段は、検査を通した型だけを使う。名前・置き場は仮称で人の確認待ち（`LIB-15`）。

use core::fmt;
use std::time::Duration;

use crate::auth_config::{AuthConfig, DEFAULT_SESSION_ABSOLUTE_LIFETIME};

/// 検査を通した絶対期限の長さ（ミリ秒）。欄は非公開で、`from_config` でしか作れない。
/// 使うのは作成のときだけ。照会と再認証には渡さず、既存の行の期限を計算し直さない（`SESS-24`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SessionAbsoluteLifetime {
    millis: i64,
}

/// 絶対期限の長さの設定の拒否の理由。設定値は持たない（`SECR-23`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionAbsoluteLifetimeError {
    /// 24 時間を超える。
    TooLong,
    /// ミリ秒に切り捨てると 0 になる。
    TooShort,
}

impl SessionAbsoluteLifetime {
    /// 設定から検査して作る。範囲の外は丸めず、既定値で埋めずに拒否する（`SESS-18`・`D-2026-12-08-3`）。
    ///
    /// - 上限は `Duration` のまま比べる。ミリ秒未満は切り捨てる（期限が短くなる側）。
    ///
    /// # Errors
    ///
    /// 24 時間超は `TooLong`、1 ミリ秒未満は `TooShort`。
    pub(crate) fn from_config(config: &AuthConfig) -> Result<Self, SessionAbsoluteLifetimeError> {
        let value: Duration = config.session_absolute_lifetime();
        if value > DEFAULT_SESSION_ABSOLUTE_LIFETIME {
            return Err(SessionAbsoluteLifetimeError::TooLong);
        }
        let millis =
            i64::try_from(value.as_millis()).map_err(|_| SessionAbsoluteLifetimeError::TooLong)?;
        if millis == 0 {
            return Err(SessionAbsoluteLifetimeError::TooShort);
        }
        Ok(Self { millis })
    }

    /// 長さ（ミリ秒）。常に正。
    pub(crate) fn as_millis(self) -> i64 {
        self.millis
    }

    /// 期限の時刻（UTC ミリ秒）を「作成時刻 + 長さ」で計算する（`SESS-18`）。
    ///
    /// - 前提: 起点はセッションの作成時刻。再認証や最後の操作の時刻を渡さない。
    /// - 戻り値: 表せない（桁あふれ）ときは `None`。飽和も折り返しもしない。
    pub(crate) fn expires_at_ms(self, created_at_ms: i64) -> Option<i64> {
        created_at_ms.checked_add(self.millis)
    }
}

impl fmt::Display for SessionAbsoluteLifetimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self {
            Self::TooLong => "too long",
            Self::TooShort => "too short",
        };
        write!(f, "invalid session_absolute_lifetime: {kind}")
    }
}

impl std::error::Error for SessionAbsoluteLifetimeError {}

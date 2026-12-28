//! 最後の操作の時刻の更新（`touch_session`）の引数と結果（`SESS-19`・`SESS-20`・`AUDB-21`。TASK-224 3/8）。
//!
//! 名前・型の形は仮称で人の確認待ち（`ACPT-7`）。

use crate::auth_config::{AuthConfig, DEFAULT_SESSION_TOUCH_INTERVAL};

/// 間引きの間隔 T_touch（ミリ秒。仮称。`SESS-20`）。
///
/// 欄は private で、作る口は [`Self::from_config`] だけ。0 と 1 分を超える値は作れない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionTouchInterval {
    millis: i64,
}

impl SessionTouchInterval {
    /// 設定の T_touch から作る。0 と 1 分を超える値は `None`（丸めず、既定値で埋めない）。
    ///
    /// 1 ミリ秒未満の端数は切り上げる（書き込みが減り、無操作の期限は延びない向き）。
    #[must_use]
    pub fn from_config(config: &AuthConfig) -> Option<Self> {
        let value = config.session_touch_interval();
        if value > DEFAULT_SESSION_TOUCH_INTERVAL {
            return None;
        }
        let millis = i64::try_from(value.as_nanos().div_ceil(1_000_000)).ok()?;
        (millis > 0).then_some(Self { millis })
    }

    /// 長さ（ミリ秒）。常に正。
    #[must_use]
    pub fn as_millis(self) -> i64 {
        self.millis
    }
}

/// `touch_session` の成功の結果（仮称。`SESS-20`）。どちらもセッションは有効。
///
/// ```
/// use fandhe_auth_core::db_contract::SessionTouchOutcome;
/// fn wrote(o: SessionTouchOutcome) -> bool {
///     match o {
///         SessionTouchOutcome::Recorded => true,
///         _ => false,
///     }
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SessionTouchOutcome {
    /// `last_active_at` を渡された時刻で書いた。
    Recorded,
    /// 前回の記録から間隔が経っていないので、何も書いていない。
    Thinned,
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::SessionTouchInterval;
    use crate::auth_config::AuthConfig;

    fn millis_of(value: Duration) -> Option<i64> {
        let config = AuthConfig::new().with_session_touch_interval(value);
        SessionTouchInterval::from_config(&config).map(SessionTouchInterval::as_millis)
    }

    #[test]
    fn accepts_only_positive_up_to_one_minute() {
        assert_eq!(millis_of(Duration::ZERO), None);
        assert_eq!(millis_of(Duration::from_nanos(1)), Some(1));
        assert_eq!(millis_of(Duration::from_micros(1_500)), Some(2));
        assert_eq!(millis_of(Duration::from_secs(60)), Some(60_000));
        assert_eq!(millis_of(Duration::from_nanos(60_000_000_001)), None);
        assert_eq!(millis_of(Duration::MAX), None);
    }

    #[test]
    fn default_config_is_one_minute() {
        let interval = SessionTouchInterval::from_config(&AuthConfig::new()).expect("default");
        assert_eq!(interval.as_millis(), 60_000);
    }
}

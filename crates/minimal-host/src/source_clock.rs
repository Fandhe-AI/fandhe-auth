//! 渡した読み取り口から時刻を読む時計（TASK-716・#7887）。試験専用で、名前は仮称（`ACPT-7`）。
//!
//! 役割: core への辺を持たない試験の crate（`it-harness`）が、自分の時刻の源を core の `Clock` として
//! [`crate::HostPorts`] に渡せるようにする。core の型は外に出さない。
//! ずらした源を渡すと `HOST-1` の非減少を意図して破りうる。OS の時計・環境変数・feature・設定は使わない。

use std::fmt;

use fandhe_auth_core::ports::Clock;

type Read = Box<dyn Fn() -> Option<i64> + Send + Sync>;

/// 読み取り口が返す UTC ミリ秒をそのまま返す時計。
pub struct SourceClock(Read);

impl SourceClock {
    /// `read` は現在の UTC ミリ秒を返し、表せないときは `None` を返す。
    #[must_use]
    pub fn new(read: impl Fn() -> Option<i64> + Send + Sync + 'static) -> Self {
        Self(Box::new(read))
    }
}

impl fmt::Debug for SourceClock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SourceClock(..)")
    }
}

impl Clock for SourceClock {
    /// # Panics
    /// 読み取り口が `None` のとき。丸めた値や番兵の値では判定させない（期限切れの拒否と区別できないため）。
    fn now(&self) -> i64 {
        (self.0)().unwrap_or_else(|| panic!("source clock cannot represent the current time"))
    }
}

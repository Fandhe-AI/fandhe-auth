//! 時計のずれを最小の組込み先の時刻の源に結ぶ（TASK-716・#7887）。試験専用で、名前は仮称（`ACPT-7`）。
//!
//! 役割: [`SkewedClock`] を [`HostClock::port`] で `HostPorts` に渡し、判定は [`HostClock::judge`] を通して呼ぶ。
//! 時刻を `i64` の UTC ミリ秒で表せない読み取りは、丸めず「比較不能」にする（合格にも拒否にも数えない）。
//! OS の時計・環境変数・feature・設定でずらす経路は作らない（`DPOL-28`・`DPOL-30`〜`32`）。

use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use fandhe_auth_minimal_host::SourceClock;

use crate::fault::{ClockSkewError, SkewedClock};

/// Host に渡す時刻の源と、読み取り失敗の回数。
pub struct HostClock {
    clock: SkewedClock,
    failures: Arc<AtomicU64>,
}

impl fmt::Debug for HostClock {
    /// ずれ・時刻を出さない（`SECR-11`）。
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostClock").finish_non_exhaustive()
    }
}

impl HostClock {
    /// 注入器の読み取り口から作る。
    #[must_use]
    pub fn new(clock: SkewedClock) -> Self {
        Self {
            clock,
            failures: Arc::new(AtomicU64::new(0)),
        }
    }

    /// `HostPorts::new` に渡す時計。`judge` を通さずに表せない時刻を読むと panic で試験が落ちる。
    #[must_use]
    pub fn port(&self) -> SourceClock {
        let clock = self.clock.clone();
        let failures = Arc::clone(&self.failures);
        SourceClock::new(move || match clock.unix_millis() {
            Ok(ms) => Some(ms),
            Err(_) => {
                failures.fetch_add(1, Ordering::SeqCst);
                None
            }
        })
    }

    /// `f` を呼び、その間に時刻を読めなかったら結果を捨てる。別スレッドの失敗が重なった場合も同じ扱いにする。
    ///
    /// 比較不能の後は、途中まで進んだ状態がありうるので、その Host を使い続けない。
    ///
    /// # Errors
    /// 読み取りの失敗があれば `OutOfRange`（比較不能）。
    ///
    /// # Panics
    /// 読み取りの失敗が無いのに `f` が panic したときは、そのまま伝える。
    #[must_use = "比較不能の結果を捨てない"]
    pub fn judge<R>(&self, f: impl FnOnce() -> R) -> Result<R, ClockSkewError> {
        let before = self.failures.load(Ordering::SeqCst);
        let result = catch_unwind(AssertUnwindSafe(f));
        if self.failures.load(Ordering::SeqCst) != before {
            return Err(ClockSkewError::OutOfRange);
        }
        result.map_or_else(|payload| resume_unwind(payload), Ok)
    }
}

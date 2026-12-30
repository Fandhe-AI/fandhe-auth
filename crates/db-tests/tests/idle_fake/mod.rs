//! 偽の実装が共有する、操作中のセッションの無操作の期限（`SESS-19`）の判定と壊し方。値は時刻だけで、秘密値は持たない。

/// 条件の壊し方。[`Idle::Checked`] だけが正しい。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Idle {
    Checked,
    /// 条件を見ない。
    Ignored,
    /// 期限ちょうどを通す。
    Inclusive,
    /// 行の長さでなく 30 分で判定する。
    Fixed,
    /// 和を表せないときに上限へ丸めて通す。
    Saturating,
    /// 拒否しつつ最後の操作の時刻を進める。
    AdvancesOnReject,
}

/// 壊し方の全部。
pub const IDLE_FAULTS: [Idle; 5] = [
    Idle::Ignored,
    Idle::Inclusive,
    Idle::Fixed,
    Idle::Saturating,
    Idle::AdvancesOnReject,
];

/// 行の無操作の期限の長さと、最後の操作の時刻。
#[derive(Clone, Copy)]
pub struct IdleClock {
    pub idle_ms: i64,
    pub last_active_at_ms: i64,
}

impl IdleClock {
    pub fn new(idle_ms: i64, last_active_at_ms: i64) -> Self {
        Self {
            idle_ms,
            last_active_at_ms,
        }
    }

    /// 期限内か。ちょうどは期限切れで、和を表せなければ成立させない。
    fn within(&self, fault: Idle, now_ms: i64) -> bool {
        let idle_ms = match fault {
            Idle::Fixed => 30 * 60_000,
            _ => self.idle_ms,
        };
        let deadline = match fault {
            Idle::Saturating => Some(self.last_active_at_ms.saturating_add(idle_ms)),
            _ => self.last_active_at_ms.checked_add(idle_ms),
        };
        match fault {
            Idle::Ignored => true,
            Idle::Inclusive => deadline.is_some_and(|d| now_ms <= d),
            _ => deadline.is_some_and(|d| now_ms < d),
        }
    }

    /// 書き込みの条件としての判定。
    pub fn admits(&mut self, fault: Idle, now_ms: i64) -> bool {
        let holds = self.within(fault, now_ms);
        if !holds && fault == Idle::AdvancesOnReject {
            self.last_active_at_ms = self.last_active_at_ms.max(now_ms);
        }
        holds
    }

    /// 延長。期限内で間引きの間隔が経っていれば進める。準備でだけ使うので、壊し方を当てない。
    pub fn touch(&mut self, now_ms: i64, interval_ms: i64) -> bool {
        let due = self
            .last_active_at_ms
            .checked_add(interval_ms)
            .is_some_and(|t| t <= now_ms);
        let advance = due && self.within(Idle::Checked, now_ms);
        if advance {
            self.last_active_at_ms = now_ms;
        }
        advance
    }
}

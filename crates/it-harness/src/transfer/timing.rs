//! 転送の遅れの時刻の点と分布（TASK-29 2/8。AAUD-11）。試験専用で、本番のビルドには入らない。
//!
//! 役割: commit を含む呼び出しの前後（`a0`・`a1`）・保存先への最初の到達（`arr`）・`respond` の前後（`s`・`r`）の時刻から、
//! 遅れの下限（`arr-a1`）・上限（`arr-a0`）、応答までの時間、時間切れなどの件数を作る。実際の commit は `a0` と `a1` の間にある。
//!
//! 安全: 位置・中身・ラベルを持たず、件数と時間（ns）だけを出す（SECR-23・AAUD-30）。件数・時間は試験の条件で要件の値ではなく、
//! 合格は AAUD-11 の確定に数えない（ACPT-7）。名前・キー名は仮称で、人が確認する。

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use super::TransferSeq;
use super::await_response::AwaitErrorKind;
use super::lag::percentile;

/// 時刻の点の記録 1 件分。
#[derive(Clone, Copy, Debug)]
pub(super) struct Stamp {
    pub(super) seq: TransferSeq,
    pub(super) a0: Duration,
    pub(super) a1: Duration,
    pub(super) s: Duration,
    pub(super) r: Option<Duration>,
}

/// 成功を返さなかった理由別の件数。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FailureCounts {
    /// 待ちの上限を超えた。
    pub timed_out: u64,
    /// 恒久的な誤りで止めた。
    pub transfer_error: u64,
    /// 待たない方式を待つ関数へ渡した。
    pub mode_mismatch: u64,
}

impl FailureCounts {
    pub(super) fn note(&mut self, kind: AwaitErrorKind) {
        let c = match kind {
            AwaitErrorKind::Transfer(_) => &mut self.transfer_error,
            AwaitErrorKind::TimedOut(_) => &mut self.timed_out,
            AwaitErrorKind::ModeMismatch => &mut self.mode_mismatch,
        };
        *c = c.saturating_add(1);
    }

    /// 理由別の和。
    pub fn total(&self) -> u64 {
        self.timed_out
            .saturating_add(self.transfer_error)
            .saturating_add(self.mode_mismatch)
    }
}

/// 時間の分布（最近順位法）。標本 0 件は各値 `None`。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Dist {
    /// 標本の件数。
    pub n: u64,
    /// 最小。
    pub min: Option<Duration>,
    /// 百分位 50。
    pub p50: Option<Duration>,
    /// 百分位 95。
    pub p95: Option<Duration>,
    /// 百分位 99。
    pub p99: Option<Duration>,
    /// 最大。
    pub max: Option<Duration>,
}

impl Dist {
    pub(super) fn from_samples(mut v: Vec<Duration>) -> Self {
        v.sort_unstable();
        Self {
            n: v.len() as u64,
            min: v.first().copied(),
            p50: percentile(&v, 50),
            p95: percentile(&v, 95),
            p99: percentile(&v, 99),
            max: v.last().copied(),
        }
    }

    /// `n=… min_ns=… p50_ns=…` の形。値が無ければ `none`。
    pub fn fields(&self) -> String {
        let ns = |d: Option<Duration>| {
            d.and_then(|d| u64::try_from(d.as_nanos()).ok())
                .map_or_else(|| "none".to_owned(), |v| v.to_string())
        };
        format!(
            "n={} min_ns={} p50_ns={} p95_ns={} p99_ns={} max_ns={}",
            self.n,
            ns(self.min),
            ns(self.p50),
            ns(self.p95),
            ns(self.p99),
            ns(self.max)
        )
    }
}

/// 1 回の試行の時間の集計。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TimingReport {
    /// 切断点での遅れの下限（`arr-a1`）。
    pub lag_lower_at_cut: Dist,
    /// 切断点での遅れの上限（`arr-a0`）。
    pub lag_upper_at_cut: Dist,
    /// 追いついた後の遅れの下限。ハーネスの時間（復元のモデルの作成と走査）が混ざる。
    pub lag_lower_after_catch_up: Dist,
    /// 追いついた後の遅れの上限。同上。
    pub lag_upper_after_catch_up: Dist,
    /// 応答までの時間の下限（`r-a1`。成功だけ）。
    pub response_lower: Dist,
    /// 応答までの時間の上限（`r-a0`。成功だけ）。
    pub response_upper: Dist,
    /// `respond` の中だけの時間（`r-s`。成功だけ）。
    pub respond_call: Dist,
    /// 成功を返さなかった理由別の件数。
    pub failures: FailureCounts,
    /// 時計の逆行で標本から外した延べの件数（同じ発行でも、切断点・追いついた後・応答の集計ごとに数える）。
    pub clock_reversed: u64,
}

impl TimingReport {
    pub(super) fn build(
        stamps: &[Stamp],
        at_cut: &BTreeMap<TransferSeq, Duration>,
        after: &BTreeMap<TransferSeq, Duration>,
        failures: FailureCounts,
    ) -> Self {
        let mut rev = 0u64;
        let mut lag = |arr: &BTreeMap<TransferSeq, Duration>| {
            let (mut lo, mut up) = (Vec::new(), Vec::new());
            for st in stamps {
                let Some(t) = arr.get(&st.seq) else { continue };
                match (t.checked_sub(st.a1), t.checked_sub(st.a0)) {
                    (Some(l), Some(u)) => {
                        lo.push(l);
                        up.push(u);
                    }
                    _ => rev = rev.saturating_add(1),
                }
            }
            (Dist::from_samples(lo), Dist::from_samples(up))
        };
        let (lag_lower_at_cut, lag_upper_at_cut) = lag(at_cut);
        let (lag_lower_after_catch_up, lag_upper_after_catch_up) = lag(after);
        let (mut rl, mut ru, mut rc) = (Vec::new(), Vec::new(), Vec::new());
        for st in stamps {
            let Some(r) = st.r else { continue };
            match (
                r.checked_sub(st.a1),
                r.checked_sub(st.a0),
                r.checked_sub(st.s),
            ) {
                (Some(l), Some(u), Some(c)) => {
                    rl.push(l);
                    ru.push(u);
                    rc.push(c);
                }
                _ => rev = rev.saturating_add(1),
            }
        }
        Self {
            lag_lower_at_cut,
            lag_upper_at_cut,
            lag_lower_after_catch_up,
            lag_upper_after_catch_up,
            response_lower: Dist::from_samples(rl),
            response_upper: Dist::from_samples(ru),
            respond_call: Dist::from_samples(rc),
            failures,
            clock_reversed: rev,
        }
    }

    /// 固定の名前と分布。順は固定。
    pub fn dists(&self) -> [(&'static str, &Dist); 7] {
        [
            ("lag_lower_at_cut", &self.lag_lower_at_cut),
            ("lag_upper_at_cut", &self.lag_upper_at_cut),
            ("lag_lower_after_catch_up", &self.lag_lower_after_catch_up),
            ("lag_upper_after_catch_up", &self.lag_upper_after_catch_up),
            ("response_lower", &self.response_lower),
            ("response_upper", &self.response_upper),
            ("respond_call", &self.respond_call),
        ]
    }

    /// 固定の名前と件数。順は固定。
    pub fn counts(&self) -> [(&'static str, u64); 4] {
        [
            ("timed_out", self.failures.timed_out),
            ("transfer_error", self.failures.transfer_error),
            ("mode_mismatch", self.failures.mode_mismatch),
            ("timing_clock_reversed", self.clock_reversed),
        ]
    }
}

/// 時間の集計の誤り（固定の文言）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimingError;

impl fmt::Display for TimingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("transfer timing: invalid input")
    }
}

impl std::error::Error for TimingError {}

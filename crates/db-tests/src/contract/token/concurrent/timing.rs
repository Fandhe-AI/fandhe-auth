//! 同時の提示の実行時間の計測点（AUDB-19・AUDB-33・ADB-11。TASK-595 7/8）。`TASK-31`（R の決定）の入力になる。
//!
//! 区間は同時の回転の開始から全戻り値がそろうまで（準備と読み返しを含めない）。単位は整数ナノ秒、百分位は最近順位法（補間なし）。
//! 測定値（`measured`）を出すだけで、R・閾値・合否は持たない（実行どうしの比の判定は `ratio`。値を決めるのは人。ACPT-7）。
//! 出力は件数・並列数・時間だけで jti・値を持たない（SECR-23〜27）。名前は仮称で人の確認待ち。

use super::ConcurrentRotationReport;

/// 標本（ナノ秒）の分布。昇順に持つ。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimingDistribution {
    sorted: Vec<u64>,
}

impl TimingDistribution {
    /// 空は `None`。
    pub fn from_nanos(samples: &[u64]) -> Option<Self> {
        if samples.is_empty() {
            return None;
        }
        let mut sorted = samples.to_vec();
        sorted.sort_unstable();
        Some(Self { sorted })
    }

    /// 標本数。
    pub fn count(&self) -> usize {
        self.sorted.len()
    }

    /// 最小。
    pub fn min(&self) -> u64 {
        self.sorted[0]
    }

    /// 最大。
    pub fn max(&self) -> u64 {
        self.sorted[self.sorted.len() - 1]
    }

    /// 最近順位法の百分位（k = ceil(p × n / 100)。1 以上 n 以下に丸める）。
    pub fn nearest_rank(&self, p: u64) -> u64 {
        let n = self.sorted.len();
        let k = usize::try_from(u128::from(p) * n as u128).map_or(n, |v| v.div_ceil(100));
        self.sorted[k.clamp(1, n) - 1]
    }

    /// 中央値。
    pub fn p50(&self) -> u64 {
        self.nearest_rank(50)
    }

    /// 95 百分位。
    pub fn p95(&self) -> u64 {
        self.nearest_rank(95)
    }

    /// 99 百分位。
    pub fn p99(&self) -> u64 {
        self.nearest_rank(99)
    }

    /// 最大 / 最小を 1000 倍した整数（R の入力の材料で R ではない）。最小が 0 のときは比を作らず `None`。
    pub fn max_over_min_milli(&self) -> Option<u64> {
        let min = self.min();
        if min == 0 {
            return None;
        }
        let v = u128::from(self.max()) * 1000 / u128::from(min);
        Some(u64::try_from(v).unwrap_or(u64::MAX))
    }
}

/// 全試行が判定を通ったときだけ作れる、試行ごとの実行時間つきの報告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimedConcurrentReport {
    report: ConcurrentRotationReport,
    nanos: Vec<u64>,
}

impl TimedConcurrentReport {
    /// 試行ごとの時間の数が試行回数と一致する前提（呼び出しは `present_and_judge_all_timed` だけ）。
    pub(super) fn new(report: ConcurrentRotationReport, nanos: Vec<u64>) -> Self {
        debug_assert_eq!(nanos.len(), report.config.trials as usize);
        Self { report, nanos }
    }

    /// 判定の結果。
    pub const fn report(&self) -> &ConcurrentRotationReport {
        &self.report
    }

    /// 試行ごとのナノ秒（添字が試行番号）。
    pub fn trial_nanos(&self) -> &[u64] {
        &self.nanos
    }

    /// 分布。試行回数は 1 以上なので必ずある。
    pub fn distribution(&self) -> TimingDistribution {
        TimingDistribution::from_nanos(&self.nanos).expect("trials are at least one")
    }

    /// 固定の語彙の 1 行。`contract_scale=false` の結果は R の入力に使わない。
    pub fn summary_line(&self) -> String {
        let d = self.distribution();
        let cfg = self.report.config();
        let ratio = d
            .max_over_min_milli()
            .map_or_else(|| "none".to_string(), |v| v.to_string());
        let head = format!(
            "refresh-concurrent-timing parallel={} trials={} contract_scale={} interval=present_window",
            cfg.parallelism().label(),
            cfg.trials(),
            cfg.is_contract_scale(),
        );
        format!(
            "{head} min_ns={} p50_ns={} p95_ns={} p99_ns={} max_ns={} max_over_min_milli={ratio} class=measured",
            d.min(),
            d.p50(),
            d.p95(),
            d.p99(),
            d.max(),
        )
    }

    /// 試行ごとの 1 行。範囲外は `None`。
    pub fn trial_line(&self, trial: u32) -> Option<String> {
        let ns = self.nanos.get(trial as usize)?;
        Some(format!(
            "refresh-concurrent-timing-trial parallel={} trial={trial} ns={ns}",
            self.report.config().parallelism().label()
        ))
    }
}

//! 64 並列の試験の実行時間の比の上限 R の判定（AUDB-33・AUDB-19。TASK-596 1/2）。DB に依らない。
//!
//! 比は実行どうしの `present_window` の和の最大 ÷ 最小（`D-2026-12-22-7` の (3)(f)）。
//! 1 回の実行の中の試行どうしの比（`max_over_min_milli`）ではないので、そちらに R を当てない。
//! R は呼び出し側が渡し、既定値は持たない。分母・分子の持ち方は未決（同 (5)(i)）で、整数は暫定。
//! 合格は `AUDB-33` の確定にも組込み先の合格にも数えない（ACPT-7）。名前は仮称で人の確認待ち。

use super::{DEFAULT_TRIALS, Parallelism, TimedConcurrentReport};

/// 比の上限 R。決まった値は 3（`D-2026-12-22-7` の (3)(f)）で、緩めるには利用者の決定が要る。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunTimeRatioLimit(u32);

impl RunTimeRatioLimit {
    /// 0 は `None`。
    pub const fn new(r: u32) -> Option<Self> {
        if r == 0 { None } else { Some(Self(r)) }
    }

    /// R の値。
    pub const fn get(&self) -> u32 {
        self.0
    }
}

/// 1 回の実行の標本。合計時間と、その実行のデッドロックの増分を持つ。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunTimeSample {
    total_ns: u128,
    trials: u32,
    deadlocks: Option<u64>,
}

impl RunTimeSample {
    /// 報告から作る。`deadlocks` は増分で、安定して読めなければ `None`（0 件と読まない）。
    ///
    /// エラー: 64 並列でない・試行数が `DEFAULT_TRIALS` でない・判定が不合格・時間の数が試行回数と違う。
    /// 和の比は試行数で変わるので、R の定義の 100 試行だけを受ける（100 超も拒む）。
    pub fn from_report(
        report: &TimedConcurrentReport,
        deadlocks: Option<u64>,
    ) -> Result<Self, String> {
        let rotation = report.report();
        if rotation.config().parallelism() != Parallelism::SixtyFour {
            return Err("run time sample: parallel is not 64".to_owned());
        }
        if rotation.trials() != DEFAULT_TRIALS {
            return Err("run time sample: trial count is not 100".to_owned());
        }
        rotation.verdict()?;
        let nanos = report.trial_nanos();
        if nanos.len() != rotation.trials() as usize {
            return Err("run time sample: timing count mismatch".to_owned());
        }
        Ok(Self {
            total_ns: nanos.iter().map(|&v| u128::from(v)).sum(),
            trials: rotation.trials(),
            deadlocks,
        })
    }

    /// 固定の語彙の 1 行。`run` は回の番号。
    pub fn line(&self, run: usize) -> String {
        let d = self
            .deadlocks
            .map_or_else(|| "none".to_owned(), |v| v.to_string());
        format!(
            "refresh-concurrent-ratio-run run={run} parallel=64 trials={} sum_ns={} deadlocks={d} class=measured",
            self.trials, self.total_ns
        )
    }
}

/// 合格の結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunTimeRatioVerdict {
    limit: RunTimeRatioLimit,
    runs: usize,
    min_ns: u128,
    max_ns: u128,
}

impl RunTimeRatioVerdict {
    /// 使った R。
    pub const fn limit(&self) -> RunTimeRatioLimit {
        self.limit
    }
    /// 比べた実行の数。
    pub const fn runs(&self) -> usize {
        self.runs
    }
    /// 合計時間の最小（ns）。
    pub const fn min_ns(&self) -> u128 {
        self.min_ns
    }
    /// 合計時間の最大（ns）。
    pub const fn max_ns(&self) -> u128 {
        self.max_ns
    }

    /// 固定の語彙の 1 行。
    pub fn line(&self) -> String {
        format!(
            "refresh-concurrent-ratio parallel=64 runs={} limit={} min_sum_ns={} max_sum_ns={} deadlocks=0 result=pass",
            self.runs,
            self.limit.get(),
            self.min_ns,
            self.max_ns
        )
    }
}

/// 全ての回でデッドロックが 0 件、かつ `最大 <= R × 最小`（ちょうど R 倍は合格）のときだけ `Ok`。
///
/// エラー: 回数が 2 未満か `expected_runs` と違う（回の選り落としを防ぐ）・試行数が不一致・
/// デッドロックが 1 件以上か不明・最小が 0・桁あふれ・比の超過。
pub fn judge_run_time_ratio(
    limit: RunTimeRatioLimit,
    expected_runs: usize,
    samples: &[RunTimeSample],
) -> Result<RunTimeRatioVerdict, String> {
    let fail = |what: String| Err(format!("run time ratio: {what}"));
    if expected_runs < 2 {
        return fail(format!("expected runs {expected_runs} is below 2"));
    }
    if samples.len() != expected_runs {
        return fail(format!("runs {}/{expected_runs}", samples.len()));
    }
    // `from_report` が 100 試行に限るので公開 API からは届かない。限定が緩んだときの防御。
    if samples.iter().any(|s| s.trials != samples[0].trials) {
        return fail("trial counts differ between runs".to_owned());
    }
    for (i, s) in samples.iter().enumerate() {
        match s.deadlocks {
            Some(0) => {}
            Some(n) => return fail(format!("run {}: deadlocks {n}", i + 1)),
            None => return fail(format!("run {}: deadlock count unknown", i + 1)),
        }
    }
    let (min_ns, max_ns) = samples.iter().fold((u128::MAX, 0), |(min, max), s| {
        (min.min(s.total_ns), max.max(s.total_ns))
    });
    if min_ns == 0 {
        return fail("minimum total time is zero".to_owned());
    }
    let Some(bound) = min_ns.checked_mul(u128::from(limit.get())) else {
        return fail("bound overflows".to_owned());
    };
    if max_ns > bound {
        return fail(format!(
            "max_sum_ns={max_ns} exceeds limit={} times min_sum_ns={min_ns}",
            limit.get()
        ));
    }
    Ok(RunTimeRatioVerdict {
        limit,
        runs: samples.len(),
        min_ns,
        max_ns,
    })
}

#[cfg(test)]
mod tests {
    use super::super::{ConcurrentPresentConfig, ConcurrentRotationReport};
    use super::*;

    fn limit(r: u32) -> RunTimeRatioLimit {
        RunTimeRatioLimit::new(r).expect("non-zero")
    }

    fn sample(total_ns: u128) -> RunTimeSample {
        RunTimeSample {
            total_ns,
            trials: 100,
            deadlocks: Some(0),
        }
    }

    fn judge(r: u32, totals: &[u128]) -> Result<RunTimeRatioVerdict, String> {
        let samples: Vec<_> = totals.iter().map(|&t| sample(t)).collect();
        judge_run_time_ratio(limit(r), totals.len(), &samples)
    }

    fn report(p: Parallelism, nanos: Vec<u64>) -> TimedConcurrentReport {
        let trials = u32::try_from(nanos.len()).expect("small");
        let config = ConcurrentPresentConfig::new(p)
            .with_trials(trials)
            .expect("non-zero");
        TimedConcurrentReport::new(
            ConcurrentRotationReport {
                config,
                trials,
                relogin_trials: trials,
            },
            nanos,
        )
    }

    #[test]
    fn zero_limit_is_rejected() {
        assert!(RunTimeRatioLimit::new(0).is_none());
        assert_eq!(limit(3).get(), 3);
    }

    #[test]
    fn boundary_is_exactly_r_times() {
        assert!(judge(3, &[100, 300]).is_ok());
        assert!(judge(3, &[300, 100]).is_ok());
        assert!(judge(3, &[100, 100, 100]).is_ok());
        assert!(judge(3, &[100, 301]).is_err());
    }

    /// `TASK-31` の 10 回の合計の最小と最大（`docs/records/task-31-revocation-ratio.md`）。
    #[test]
    fn recorded_sums_pass_at_three_and_fail_at_one() {
        let totals = [4_224_035_286, 6_777_804_997];
        let v = judge(3, &totals).expect("within 3");
        assert_eq!(
            (v.min_ns(), v.max_ns(), v.runs()),
            (totals[0], totals[1], 2)
        );
        assert_eq!(v.limit(), limit(3));
        assert!(judge(1, &totals).is_err());
    }

    #[test]
    fn missing_or_extra_runs_and_degenerate_totals_fail() {
        assert!(judge(3, &[]).is_err());
        assert!(judge(3, &[100]).is_err());
        let two = [sample(100), sample(100)];
        assert!(judge_run_time_ratio(limit(3), 3, &two).is_err());
        assert!(judge_run_time_ratio(limit(3), 1, &two).is_err());
        assert!(judge(3, &[0, 0]).is_err());
        assert!(judge(3, &[u128::MAX, u128::MAX]).is_err());
        let mut mixed = two;
        mixed[1].trials = 101;
        assert!(judge_run_time_ratio(limit(3), 2, &mixed).is_err());
    }

    #[test]
    fn deadlocks_and_ratio_are_one_verdict() {
        for bad in [Some(1), None] {
            let mut s = [sample(100), sample(100)];
            s[1].deadlocks = bad;
            assert!(judge_run_time_ratio(limit(3), 2, &s).is_err(), "{bad:?}");
        }
        assert!(judge(3, &[100, 400]).is_err());
    }

    #[test]
    fn sample_needs_64_parallel_and_exactly_100_trials() {
        let ok = report(Parallelism::SixtyFour, vec![5; 100]);
        let s = RunTimeSample::from_report(&ok, Some(0)).expect("sample");
        assert_eq!(s, sample(500));
        let two = report(Parallelism::Two, vec![5; 100]);
        assert!(RunTimeSample::from_report(&two, Some(0)).is_err());
        let short = report(Parallelism::SixtyFour, vec![5; 99]);
        assert!(RunTimeSample::from_report(&short, Some(0)).is_err());
        let long = report(Parallelism::SixtyFour, vec![5; 101]);
        assert_eq!(
            RunTimeSample::from_report(&long, Some(0)),
            Err("run time sample: trial count is not 100".to_owned())
        );
    }

    /// 1 回の中の試行の比が R を超えても、実行どうしの和の比で判定する。
    #[test]
    fn ratio_is_between_runs_not_between_trials() {
        let mut nanos = vec![10; 100];
        nanos[0] = 100;
        let r = report(Parallelism::SixtyFour, nanos);
        assert_eq!(r.distribution().max_over_min_milli(), Some(10_000));
        let s = RunTimeSample::from_report(&r, Some(0)).expect("sample");
        assert!(judge_run_time_ratio(limit(3), 2, &[s, s]).is_ok());
    }

    #[test]
    fn lines_and_errors_are_single_fixed_lines() {
        let mut unknown = sample(7);
        unknown.deadlocks = None;
        assert_eq!(
            unknown.line(2),
            "refresh-concurrent-ratio-run run=2 parallel=64 trials=100 sum_ns=7 deadlocks=none class=measured"
        );
        assert_eq!(
            judge(3, &[100, 200]).expect("pass").line(),
            "refresh-concurrent-ratio parallel=64 runs=2 limit=3 min_sum_ns=100 max_sum_ns=200 deadlocks=0 result=pass"
        );
        assert_eq!(
            judge(3, &[100, 400]).expect_err("over"),
            "run time ratio: max_sum_ns=400 exceeds limit=3 times min_sum_ns=100"
        );
    }
}

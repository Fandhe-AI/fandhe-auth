//! 同じ refresh を同時に出す契約テストの枠（AUDB-19・ADB-11。TASK-595 1/8）。
//!
//! この段が持つのは「同じ旧い値を N 本同時に出し、戻り値を区分ごとに数える」ことだけ。
//! 成功 1 件と再ログインの判定（5/8）は `present_and_judge_*`、実行時間の計測点（7/8）は `*_timed` と `timing` が持つ。
//! 実行どうしの時間の比の上限 R の判定は `ratio`（AUDB-33）。
//! 本物の並行は実装側の接続プールが担う（PG ではプールが並列数以上要る）。ここは `join_all` で同時に poll する。
//! 規模は試験の値で要件の値ではない（AUDB-23）。結果は件数だけで jti・値を持たない（SECR-23〜27）。
//! 契約テストと設定型の公開追加は互換追加の例外に含まれず、破壊的変更の印（`!`）を付ける（LIB-12）。
//! 枠が動いたことは `AUDB-19` の充足の根拠にならない（AUDB-6・ACPT-7）。名前は仮称で人の確認待ち。
//! 4/8 の `check_revocation_records` は、試行の後の記録と系列の失効の整合だけを読み返しの件数で見る（AUDB-18・AUDB-19）。
//! 変異 M11-1 の検知は adapter-pg の `refresh_concurrent_m11_1_pg`、デッドロック 0 件は `refresh_deadlock_free_pg`（6/8）。合格は `AUDB-19` の確定にも組込み先の合格にも数えない（ACPT-7）。

use super::{Refresh, RefreshReuseReadBack, RefreshSeed, T, client, recorded};
use crate::contract::join_all;
use fandhe_auth_core::db_contract::{RefreshJti, RefreshRotationOutcome, StoreError, TokenStore};
use std::future::Future;
use std::pin::Pin;
use std::time::Instant;

mod ratio;
mod timing;

pub use ratio::{RunTimeRatioLimit, RunTimeRatioVerdict, RunTimeSample, judge_run_time_ratio};
pub use timing::{TimedConcurrentReport, TimingDistribution};

/// 試行回数の既定（各並列数 100 試行。AUDB-19）。
pub const DEFAULT_TRIALS: u32 = 100;

/// 同時に出す本数（AUDB-19）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Parallelism {
    /// 2 並列。
    Two,
    /// 64 並列。
    SixtyFour,
}

impl Parallelism {
    /// 全ての並列数。
    pub const ALL: [Self; 2] = [Self::Two, Self::SixtyFour];

    /// 同時に出す本数。
    pub const fn count(self) -> usize {
        match self {
            Self::Two => 2,
            Self::SixtyFour => 64,
        }
    }

    /// 不合格の理由に出す名前。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Two => "2",
            Self::SixtyFour => "64",
        }
    }

    /// jti の先頭の印。並列数ごとに別の空間にして、同じ store で両方を流しても衝突させない。
    const fn tag(self) -> u8 {
        match self {
            Self::Two => 0xCC,
            Self::SixtyFour => 0xCD,
        }
    }
}

/// 実行の設定。呼び出し元が値で渡し、環境変数・ファイルは読まない（DPOL-32）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConcurrentPresentConfig {
    parallelism: Parallelism,
    trials: u32,
}

impl ConcurrentPresentConfig {
    /// 試行回数は `DEFAULT_TRIALS`。
    pub const fn new(parallelism: Parallelism) -> Self {
        Self {
            parallelism,
            trials: DEFAULT_TRIALS,
        }
    }

    /// 試行回数を替える。0 は `None`（0 件の実行を合格と読まない。AUDB-6）。
    pub fn with_trials(self, trials: u32) -> Option<Self> {
        (trials > 0).then_some(Self { trials, ..self })
    }

    /// 並列数。
    pub const fn parallelism(&self) -> Parallelism {
        self.parallelism
    }

    /// 試行回数。
    pub const fn trials(&self) -> u32 {
        self.trials
    }

    /// 既定以上の試行回数か。未満の結果は `AUDB-19` の判定に使わない。
    pub const fn is_contract_scale(&self) -> bool {
        self.trials >= DEFAULT_TRIALS
    }
}

/// 1 試行の戻り値の区分ごとの件数。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PresentTally {
    presented: usize,
    rotated: usize,
    reuse_detected: usize,
    rejected: usize,
    failed: usize,
}

impl PresentTally {
    /// 出した本数。
    pub const fn presented(&self) -> usize {
        self.presented
    }
    /// 回転が成功した件数。
    pub const fn rotated(&self) -> usize {
        self.rotated
    }
    /// 再利用として扱われた件数。
    pub const fn reuse_detected(&self) -> usize {
        self.reuse_detected
    }
    /// 一様の拒否の件数。
    pub const fn rejected(&self) -> usize {
        self.rejected
    }
    /// それ以外の失敗（再試行可・成否不明を含む。成功と読まない。AUDB-5・AUDB-28）。
    pub const fn failed(&self) -> usize {
        self.failed
    }
    /// 4 区分の和。`presented` と一致するはず。
    pub const fn total(&self) -> usize {
        self.rotated + self.reuse_detected + self.rejected + self.failed
    }
}

/// 全試行の結果。試行ごとに持ち、合算しない。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConcurrentPresentRun {
    config: ConcurrentPresentConfig,
    trials: Vec<PresentTally>,
}

impl ConcurrentPresentRun {
    /// 実行の設定。
    pub const fn config(&self) -> &ConcurrentPresentConfig {
        &self.config
    }

    /// 試行ごとの件数。
    pub fn trials(&self) -> &[PresentTally] {
        &self.trials
    }

    /// 設定の試行回数がそろい、各試行で全本数が 4 区分のどれかに数えられたか（区分の網羅性の確認）。
    /// 出した本数は戻り値の数で数えるため、参加が欠けないことの証明ではない。成功 1 件などの判定は `judge_exactly_one_rotation`（AUDB-6）。
    pub fn every_trial_presented(&self) -> bool {
        let count = self.config.parallelism.count();
        self.trials.len() == self.config.trials as usize
            && self
                .trials
                .iter()
                .all(|t| t.presented == count && t.total() == count)
    }
}

/// 1 試行で使う値。`role` 0 が最初の値、1 以降が各本数の新しい値。`present_once` と `trial_jtis` が同じ値を作る。
fn trial_refresh(p: Parallelism, role: u8, trial: u32) -> Refresh {
    Refresh::numbered(p.tag(), role, trial)
}

type Outcome<'a> =
    Pin<Box<dyn Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send + 'a>>;

/// 試行 1 回分。同じ旧い値を `count` 本同時に出し、戻り値を数える。
///
/// 準備の失敗・設定の外の番号は `Err`（文言は並列数・試行の番号・段の名前だけ。SECR-23〜27）。
pub async fn present_once<S: TokenStore + RefreshSeed>(
    store: &S,
    config: &ConcurrentPresentConfig,
    trial: u32,
) -> Result<PresentTally, String> {
    present_once_inner(store, config, trial)
        .await
        .map(|(t, _)| t)
}

/// `present_once` に、同時の提示の区間（全回転の開始から全戻り値がそろうまで）の経過ナノ秒を添える（7/8）。
/// 準備（旧い値の保存・組み立て）と読み返しは区間に入れない。測定値で、合否の閾値は持たない（AUDB-33・ACPT-7）。
pub async fn present_once_timed<S: TokenStore + RefreshSeed>(
    store: &S,
    config: &ConcurrentPresentConfig,
    trial: u32,
) -> Result<(PresentTally, u64), String> {
    present_once_inner(store, config, trial).await
}

async fn present_once_inner<S: TokenStore + RefreshSeed>(
    store: &S,
    config: &ConcurrentPresentConfig,
    trial: u32,
) -> Result<(PresentTally, u64), String> {
    let p = config.parallelism;
    let label = p.label();
    if trial >= config.trials {
        return Err(format!("parallel {label} trial {trial}: out of range"));
    }
    let first = trial_refresh(p, 0, trial);
    let issued = first
        .issue(T + 10_000)
        .map_err(|_| format!("parallel {label} trial {trial}: build failed"))?;
    if store.seed_refresh(&issued, &client()?).await.is_err() {
        return Err(format!("parallel {label} trial {trial}: seed failed"));
    }
    let mut futs: Vec<Outcome<'_>> = Vec::with_capacity(p.count());
    for i in 0..p.count() {
        let role = u8::try_from(i + 1).map_err(|_| format!("parallel {label}: role overflow"))?;
        let next = trial_refresh(p, role, trial);
        let rec = recorded(&first, &next, T + 10_000, T)
            .map_err(|_| format!("parallel {label} trial {trial}: build failed"))?;
        futs.push(Box::pin(store.rotate_refresh(rec)));
    }
    let mut tally = PresentTally::default();
    let started = Instant::now();
    let results = join_all(futs).await;
    let nanos = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
    for r in results {
        // 戻り値ごとに 1 件と数える。必ずいずれかの区分に入る。
        tally.presented += 1;
        match r {
            Ok(RefreshRotationOutcome::Rotated) => tally.rotated += 1,
            Ok(RefreshRotationOutcome::ReuseDetected) => tally.reuse_detected += 1,
            Err(StoreError::Rejected(_)) => tally.rejected += 1,
            // 未知の結果は成功に数えない。
            Ok(_) | Err(_) => tally.failed += 1,
        }
    }
    Ok((tally, nanos))
}

/// 設定の試行回数だけ順に流す。準備の失敗は最初の 1 件で止め、合格に数えない。
pub async fn present_all<S: TokenStore + RefreshSeed>(
    store: &S,
    config: ConcurrentPresentConfig,
) -> Result<ConcurrentPresentRun, String> {
    let mut trials = Vec::with_capacity(config.trials as usize);
    for trial in 0..config.trials {
        trials.push(present_once(store, &config, trial).await?);
    }
    Ok(ConcurrentPresentRun { config, trials })
}

/// 試行 1 回で使う jti（最初の値と、各本数の新しい値）。値・平文は持たない。範囲外の試行は `Err`。
pub fn trial_jtis(config: &ConcurrentPresentConfig, trial: u32) -> Result<Vec<RefreshJti>, String> {
    let p = config.parallelism;
    let label = p.label();
    if trial >= config.trials {
        return Err(format!("parallel {label} trial {trial}: out of range"));
    }
    let mut out = Vec::with_capacity(p.count() + 1);
    for role in 0..=p.count() {
        let role = u8::try_from(role).map_err(|_| format!("parallel {label}: role overflow"))?;
        let jti = RefreshJti::new(trial_refresh(p, role, trial).jti)
            .ok_or_else(|| format!("parallel {label} trial {trial}: build failed"))?;
        out.push(jti);
    }
    Ok(out)
}

/// 試行の後の、失効した jti の記録と系列の失効の整合（AUDB-18・AUDB-19。TASK-595 4/8）。読み返しの件数だけで見る。
///
/// - 記録は 0 件か、保存済みの jti の全件（勝者が commit した新しい jti を含む）のどちらかで、途中の件数を許さない。
/// - 有効な refresh が 0 件で保存済みがある（系列が失効）ことと、記録が全件あることは同値。
/// - 再利用が 1 件でも返ったなら、記録は全件。
///
/// 重複の検査は SQL が要るので参照実装の側の試験に置く。不合格の文言は並列数・試行・段の名前だけ（SECR-23〜27）。
pub async fn check_revocation_records<S: RefreshReuseReadBack>(
    store: &S,
    config: &ConcurrentPresentConfig,
    trial: u32,
    tally: &PresentTally,
) -> Result<(), String> {
    let label = config.parallelism.label();
    let ctx = |what: &str| format!("parallel {label} trial {trial}: {what}");
    let jtis = trial_jtis(config, trial)?;
    let eff = store
        .count_refresh_effects(&jtis, T + 1)
        .await
        .map_err(|_| ctx("read-back failed"))?;
    if eff.stored == 0 {
        return Err(ctx("nothing stored"));
    }
    let all_recorded = eff.revoked_records == eff.stored;
    if eff.revoked_records != 0 && !all_recorded {
        return Err(ctx("revocation records are partial"));
    }
    if (eff.active == 0) != all_recorded {
        return Err(ctx("lineage revocation and records disagree"));
    }
    if tally.reuse_detected() > 0 && !all_recorded {
        return Err(ctx("reuse detected without records"));
    }
    Ok(())
}

/// 1 試行の判定: 回転の成功がちょうど 1 件で、残りが全て再利用（AUDB-19）。
///
/// 拒否・失敗は成功にも再利用にも数えない（成否不明は成功の数を言えなくする。AUDB-28・AUDB-6）。文言は件数と試行だけ（SECR-23〜27）。
pub fn judge_exactly_one_rotation(
    config: &ConcurrentPresentConfig,
    trial: u32,
    tally: &PresentTally,
) -> Result<(), String> {
    let count = config.parallelism.count();
    let ctx = |what: &str| {
        format!(
            "parallel {} trial {trial}: {what}",
            config.parallelism.label()
        )
    };
    if tally.presented() != count || tally.total() != count {
        return Err(ctx("presented count mismatch"));
    }
    if tally.rejected() != 0 || tally.failed() != 0 {
        return Err(ctx("rejected or failed outcome"));
    }
    if tally.rotated() != 1 {
        return Err(ctx("rotated count is not exactly one"));
    }
    if tally.reuse_detected() != count - 1 {
        return Err(ctx("losers are not all reuse detected"));
    }
    Ok(())
}

/// 同時の提示の後に系列へ有効な refresh が残らず（本人は再ログイン。AUDB-19）、保存が最初の値と勝者の値の 2 件だけであること。
pub async fn check_relogin_required<S: RefreshReuseReadBack>(
    store: &S,
    config: &ConcurrentPresentConfig,
    trial: u32,
) -> Result<(), String> {
    let ctx = |what: &str| {
        format!(
            "parallel {} trial {trial}: {what}",
            config.parallelism.label()
        )
    };
    let jtis = trial_jtis(config, trial)?;
    let eff = store
        .count_refresh_effects(&jtis, T + 1)
        .await
        .map_err(|_| ctx("read-back failed"))?;
    if eff.stored != 2 {
        return Err(ctx("stored count is not the first and the winner only"));
    }
    if eff.active != 0 {
        return Err(ctx("an active refresh remains"));
    }
    Ok(())
}

/// 1 試行を流して全ての判定を通す。
pub async fn present_and_judge_once<S: TokenStore + RefreshSeed + RefreshReuseReadBack>(
    store: &S,
    config: &ConcurrentPresentConfig,
    trial: u32,
) -> Result<PresentTally, String> {
    present_and_judge_once_timed(store, config, trial)
        .await
        .map(|(t, _)| t)
}

/// `present_and_judge_once` に同時の提示の区間のナノ秒を添える（7/8）。判定に落ちた試行は `Err` で、時間を返さない。
pub async fn present_and_judge_once_timed<S: TokenStore + RefreshSeed + RefreshReuseReadBack>(
    store: &S,
    config: &ConcurrentPresentConfig,
    trial: u32,
) -> Result<(PresentTally, u64), String> {
    let (tally, nanos) = present_once_inner(store, config, trial).await?;
    judge_exactly_one_rotation(config, trial, &tally)?;
    check_revocation_records(store, config, trial, &tally).await?;
    check_relogin_required(store, config, trial).await?;
    Ok((tally, nanos))
}

/// 全試行の判定の結果。件数だけ持つ。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConcurrentRotationReport {
    config: ConcurrentPresentConfig,
    trials: u32,
    relogin_trials: u32,
}

impl ConcurrentRotationReport {
    /// 実行の設定。
    pub const fn config(&self) -> &ConcurrentPresentConfig {
        &self.config
    }
    /// 流した試行数。
    pub const fn trials(&self) -> u32 {
        self.trials
    }
    /// 再ログインになった試行数。
    pub const fn relogin_trials(&self) -> u32 {
        self.relogin_trials
    }
    /// 既定以上の試行回数で、全試行が再ログインになったか（AUDB-19。試行数に満たない結果は判定に使わない。AUDB-6）。
    pub fn verdict(&self) -> Result<(), String> {
        let label = self.config.parallelism.label();
        if !self.config.is_contract_scale() {
            return Err(format!("parallel {label}: below contract scale"));
        }
        if self.trials != self.config.trials || self.relogin_trials != self.trials {
            return Err(format!(
                "parallel {label}: relogin trials {}/{}",
                self.relogin_trials, self.config.trials
            ));
        }
        Ok(())
    }
}

/// 設定の試行回数だけ順に流す。最初の不合格で止める。
pub async fn present_and_judge_all<S: TokenStore + RefreshSeed + RefreshReuseReadBack>(
    store: &S,
    config: ConcurrentPresentConfig,
) -> Result<ConcurrentRotationReport, String> {
    let mut passed = 0u32;
    for trial in 0..config.trials {
        present_and_judge_once(store, &config, trial).await?;
        passed += 1;
    }
    Ok(ConcurrentRotationReport {
        config,
        trials: config.trials,
        relogin_trials: passed,
    })
}

/// `present_and_judge_all` に試行ごとの実行時間を添える（7/8）。最初の不合格で止め、分布を返さない。
/// 結果は `TASK-31`（R の決定）の入力で、値を決めるのは人（AUDB-33）。
pub async fn present_and_judge_all_timed<S: TokenStore + RefreshSeed + RefreshReuseReadBack>(
    store: &S,
    config: ConcurrentPresentConfig,
) -> Result<TimedConcurrentReport, String> {
    let mut nanos = Vec::with_capacity(config.trials as usize);
    for trial in 0..config.trials {
        let (_, ns) = present_and_judge_once_timed(store, &config, trial).await?;
        nanos.push(ns);
    }
    let report = ConcurrentRotationReport {
        config,
        trials: config.trials,
        relogin_trials: u32::try_from(nanos.len()).unwrap_or(u32::MAX),
    };
    Ok(TimedConcurrentReport::new(report, nanos))
}

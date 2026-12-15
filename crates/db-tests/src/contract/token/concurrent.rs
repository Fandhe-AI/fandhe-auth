//! 同じ refresh を同時に出す契約テストの枠（AUDB-19・ADB-11。TASK-595 1/8）。
//!
//! この段が持つのは「同じ旧い値を N 本同時に出し、戻り値を区分ごとに数える」ことだけ。
//! 成功 1 件・系列の失効の判定は 5/8、計測は 7/8（`present_once` を囲む）が持つ。
//! 本物の並行は実装側の接続プールが担う（PG ではプールが並列数以上要る）。ここは `join_all` で同時に poll する。
//! 規模は試験の値で要件の値ではない（AUDB-23）。結果は件数だけで jti・値を持たない（SECR-23〜27）。
//! 契約テストと設定型の公開追加は互換追加の例外に含まれず、破壊的変更の印（`!`）を付ける（LIB-12）。
//! 枠が動いたことは `AUDB-19` の充足の根拠にならない（AUDB-6・ACPT-7）。名前は仮称で人の確認待ち。

use super::{Refresh, RefreshSeed, T, recorded};
use crate::contract::join_all;
use fandhe_auth_core::db_contract::{RefreshRotationOutcome, StoreError, TokenStore};
use std::future::Future;
use std::pin::Pin;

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
    /// 出した本数は戻り値の数で数えるため、参加が欠けないことの証明ではない。成功 1 件などの判定は 5/8 で足す（AUDB-6）。
    pub fn every_trial_presented(&self) -> bool {
        let count = self.config.parallelism.count();
        self.trials.len() == self.config.trials as usize
            && self
                .trials
                .iter()
                .all(|t| t.presented == count && t.total() == count)
    }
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
    let p = config.parallelism;
    let label = p.label();
    if trial >= config.trials {
        return Err(format!("parallel {label} trial {trial}: out of range"));
    }
    let first = Refresh::numbered(p.tag(), 0, trial);
    let issued = first
        .issue(T + 10_000)
        .map_err(|_| format!("parallel {label} trial {trial}: build failed"))?;
    if store.seed_refresh(&issued).await.is_err() {
        return Err(format!("parallel {label} trial {trial}: seed failed"));
    }
    let mut futs: Vec<Outcome<'_>> = Vec::with_capacity(p.count());
    for i in 0..p.count() {
        let role = u8::try_from(i + 1).map_err(|_| format!("parallel {label}: role overflow"))?;
        let next = Refresh::numbered(p.tag(), role, trial);
        let rec = recorded(&first, &next, T + 10_000, T)
            .map_err(|_| format!("parallel {label} trial {trial}: build failed"))?;
        futs.push(Box::pin(store.rotate_refresh(rec)));
    }
    let mut tally = PresentTally::default();
    for r in join_all(futs).await {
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
    Ok(tally)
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

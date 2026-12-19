//! 比較の枠。構成の切り替え・試行の実行・再ログインの数え方を持つ。

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use crate::paths::new_path;
use crate::provider::{FakeProvider, SessionRecord};

/// 試行 1 回あたりの poll の上限。超えたら完了しない future として止める。
const POLL_LIMIT: usize = 1_000;
/// 契約規模の試行数（OCL-56）。
pub const DEFAULT_TRIALS: usize = 100;

/// 構成の切り替えは型付きの引数だけで行う（DPOL-30〜DPOL-32）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Composition {
    Unbundled,
    Bundled,
}

/// 並列数。OCL-56 の 2・8 に合わせる（AUDB-19 の 64 は枠の外）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Width {
    Two,
    Eight,
}

impl Width {
    pub fn get(self) -> usize {
        match self {
            Width::Two => 2,
            Width::Eight => 8,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ConfigError {
    NoTrials,
}

#[derive(Clone, Copy, Debug)]
pub struct CompareConfig {
    pub composition: Composition,
    pub width: Width,
    trials: usize,
}

impl CompareConfig {
    /// 試行 0 は作れない（AUDB-6）。
    pub fn new(composition: Composition, width: Width, trials: usize) -> Result<Self, ConfigError> {
        if trials == 0 {
            return Err(ConfigError::NoTrials);
        }
        Ok(CompareConfig {
            composition,
            width,
            trials,
        })
    }

    pub fn trials(&self) -> usize {
        self.trials
    }

    pub fn is_contract_scale(&self) -> bool {
        self.trials >= DEFAULT_TRIALS
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Renewed,
    Rejected,
    Failed,
}

pub struct Ctx<'a> {
    pub session: &'a SessionRecord,
    pub provider: &'a FakeProvider,
}

pub type Renewal<'a> = Pin<Box<dyn Future<Output = Outcome> + 'a>>;

/// 「セッションの更新を 1 回求める」口。枠は経路の中身を知らない。
pub trait RefreshPath {
    fn renew<'a>(&'a self, ctx: &'a Ctx<'a>) -> Renewal<'a>;
}

/// 1 試行の数え。試行をまたいで合算しない。
#[derive(Debug, PartialEq, Eq)]
pub struct TrialTally {
    pub requested: usize,
    pub renewed: usize,
    pub rejected: usize,
    pub failed: usize,
    pub provider_arrivals: usize,
    pub max_in_flight: usize,
    /// 試行後に保存中の refresh が Provider で無効なら true。再ログインは試行単位で数える。
    pub relogin_required: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum TrialError {
    /// 一時的な失敗が混ざり、再ログインかどうかを決められない。
    Indeterminate { trial: usize },
    /// 件数の区分の和が要求数と合わない。
    Miscount { trial: usize },
    /// 重なるはずの提示が重ならず、逐次に流れた。
    NoOverlap { trial: usize },
}

impl fmt::Display for TrialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TrialError::Indeterminate { trial } => {
                write!(f, "trial {trial}: indeterminate (transient failure)")
            }
            TrialError::Miscount { trial } => write!(f, "trial {trial}: tally does not add up"),
            TrialError::NoOverlap { trial } => write!(f, "trial {trial}: requests did not overlap"),
        }
    }
}

pub struct CompareReport {
    pub composition: Composition,
    pub width: Width,
    pub tallies: Vec<TrialTally>,
}

impl CompareReport {
    pub fn trials(&self) -> usize {
        self.tallies.len()
    }

    pub fn relogin_trials(&self) -> usize {
        self.tallies.iter().filter(|t| t.relogin_required).count()
    }
}

/// 構成に応じた経路で全試行を流す。束ねない構成は重なりを必須にする。
pub fn run_all(cfg: &CompareConfig) -> Result<CompareReport, TrialError> {
    let c = cfg.composition;
    run_all_with(cfg, c == Composition::Unbundled, || new_path(c))
}

/// 経路を差し替えて流す。`make_path` は試行ごとに呼ぶ。
pub fn run_all_with(
    cfg: &CompareConfig,
    expect_overlap: bool,
    make_path: impl Fn() -> Box<dyn RefreshPath>,
) -> Result<CompareReport, TrialError> {
    let mut tallies = Vec::with_capacity(cfg.trials());
    for trial in 0..cfg.trials() {
        tallies.push(run_trial(
            trial,
            cfg.width.get(),
            expect_overlap,
            make_path().as_ref(),
        )?);
    }
    Ok(CompareReport {
        composition: cfg.composition,
        width: cfg.width,
        tallies,
    })
}

pub fn run_trial(
    trial: usize,
    width: usize,
    expect_overlap: bool,
    path: &dyn RefreshPath,
) -> Result<TrialTally, TrialError> {
    let provider = FakeProvider::new();
    run_trial_on(trial, width, expect_overlap, path, &provider)
}

pub fn run_trial_on(
    trial: usize,
    width: usize,
    expect_overlap: bool,
    path: &dyn RefreshPath,
    provider: &FakeProvider,
) -> Result<TrialTally, TrialError> {
    let session = SessionRecord::new(provider.initial());
    let ctx = Ctx {
        session: &session,
        provider,
    };
    let outcomes = block_on(join_all((0..width).map(|_| path.renew(&ctx)).collect()));
    let count = |o: Outcome| outcomes.iter().filter(|x| **x == o).count();
    let (renewed, rejected, failed) = (
        count(Outcome::Renewed),
        count(Outcome::Rejected),
        count(Outcome::Failed),
    );
    if renewed + rejected + failed != width {
        return Err(TrialError::Miscount { trial });
    }
    if failed > 0 {
        return Err(TrialError::Indeterminate { trial });
    }
    let max_in_flight = provider.max_in_flight();
    if expect_overlap && max_in_flight != width {
        return Err(TrialError::NoOverlap { trial });
    }
    Ok(TrialTally {
        requested: width,
        renewed,
        rejected,
        failed,
        provider_arrivals: provider.arrivals(),
        max_in_flight,
        relogin_required: !provider.is_valid(session.read()),
    })
}

/// 1 回だけ Pending を返して譲る。
pub async fn yield_once() {
    let mut yielded = false;
    std::future::poll_fn(move |cx: &mut Context<'_>| {
        if yielded {
            Poll::Ready(())
        } else {
            yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    })
    .await
}

/// 全 future を同じ poll の周回で進める。完了しなければ上限で panic にする。
pub async fn join_all<'a, T>(mut futs: Vec<Pin<Box<dyn Future<Output = T> + 'a>>>) -> Vec<T> {
    let mut out: Vec<Option<T>> = futs.iter().map(|_| None).collect();
    std::future::poll_fn(move |cx: &mut Context<'_>| {
        let mut pending = false;
        for (f, slot) in futs.iter_mut().zip(out.iter_mut()) {
            if slot.is_none() {
                match f.as_mut().poll(cx) {
                    Poll::Ready(v) => *slot = Some(v),
                    Poll::Pending => pending = true,
                }
            }
        }
        if pending {
            Poll::Pending
        } else {
            Poll::Ready(
                out.iter_mut()
                    .map(|s| s.take().expect("all ready"))
                    .collect(),
            )
        }
    })
    .await
}

pub fn block_on<T>(fut: impl Future<Output = T>) -> T {
    let mut fut = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..POLL_LIMIT {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
    }
    panic!("future did not complete within the poll limit");
}

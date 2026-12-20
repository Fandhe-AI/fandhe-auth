//! 転送の遅れの計測点（TASK-482 6/8。AAUD-11）。試験専用で、本番のビルドには入らない。
//!
//! 役割: 保存先の口を包む装飾 [`MeteredSink`] で、commit の時刻と保存先への最初の到達の時刻を押し、
//! `t_transferred - t_commit` の分布と、遅れの上限の超過の件数を [`LagReport`] にする。
//! 超過は数えるだけで、発行を止めない（方式の決定前に振る舞いを足さない。`TASK-29`）。名前・キー名・形は仮称で、人が確認する。
//!
//! 安全: 追記専用の口だけを持ち、更新・削除・切り詰めを足さない（AAUD-11）。出力・`Debug`・誤りは固定の文言と件数・時間だけで、
//! 位置の値・中身・RPO の例外のラベルを載せない（SECR-23・AAUD-30）。環境変数・設定・feature を持たない（DPOL-30〜32）。
//! 件数・時間は試験の条件で要件の値ではなく、合格は AAUD-11 の確定に数えない（ACPT-7・CG-2）。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::{Duration, Instant};

use super::mode::{MaxLag, TransferMode};
use super::{AppendOnlySink, AppendOnlySinkError, AppendOutcome, TransferRecord, TransferSeq};

/// 出力の形式の識別子（仮置き）。
pub const TRANSFER_LAG_FORMAT: &str = "fandhe-auth-it-transfer-lag/1";

/// 遅れの時計。経過は単調で、原点は時計ごとに違う。
pub trait LagClock: Send {
    /// 原点からの経過。
    fn now(&self) -> Duration;
}

/// 実物の時計。作った時点を原点にする。
#[derive(Debug)]
pub struct SystemLagClock {
    origin: Instant,
}

impl SystemLagClock {
    /// 今を原点にする。
    pub fn start() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl LagClock for SystemLagClock {
    fn now(&self) -> Duration {
        self.origin.elapsed()
    }
}

/// 計測の誤り。固定の文言だけで、値を載せない。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LagMeterError {
    /// 同じ位置の commit を 2 回登録した。
    DuplicateCommit,
    /// 登録した位置が既に保存先に届いている（遅れを測れない）。
    AlreadyTransferred,
    /// 保存先の誤り。
    Sink(AppendOnlySinkError),
    /// 件数・時間が表せる範囲を超えた。
    Overflow,
}

impl fmt::Display for LagMeterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::DuplicateCommit => "lag meter: commit already registered",
            Self::AlreadyTransferred => "lag meter: commit already transferred",
            Self::Sink(_) => "lag meter: sink error",
            Self::Overflow => "lag meter: value out of range",
        })
    }
}

impl std::error::Error for LagMeterError {}

/// 方式から遅れの上限を取り出す。(i) は上限が無い（遅れの分布は測る）。`_` の腕を書かない。
pub fn limit_for(mode: &TransferMode) -> Option<MaxLag> {
    match mode {
        TransferMode::AwaitBeforeResponse(_) => None,
        TransferMode::BoundedLag(policy) => Some(policy.max_lag()),
    }
}

/// 保存先の口を包み、commit から保存先への最初の到達までの遅れを測る装飾。
///
/// 前提: commit が返った後、その記録を転送し得る `transfer_pass`・`respond` を呼ぶ前に [`note_commit`](Self::note_commit)
/// を呼ぶ。登録の順は位置の順でなくてよい。`append` が `Ok` のときだけ到達を押し、`Err` のときは何も押さずそのまま返す。
pub struct MeteredSink<S: AppendOnlySink, C: LagClock> {
    inner: S,
    clock: C,
    limit: Option<MaxLag>,
    pending: BTreeMap<TransferSeq, Duration>,
    arrived: BTreeMap<TransferSeq, Duration>,
    samples: Vec<Duration>,
    committed: u64,
    unmatched_arrivals: u64,
    clock_reversed: u64,
    counter_overflow: bool,
}

impl<S: AppendOnlySink, C: LagClock> MeteredSink<S, C> {
    /// 保存先・時計・方式（上限の取り出し元）から作る。
    pub fn new(inner: S, clock: C, mode: &TransferMode) -> Self {
        Self {
            inner,
            clock,
            limit: limit_for(mode),
            pending: BTreeMap::new(),
            arrived: BTreeMap::new(),
            samples: Vec::new(),
            committed: 0,
            unmatched_arrivals: 0,
            clock_reversed: 0,
            counter_overflow: false,
        }
    }

    /// 包んだ保存先（読むだけ）。
    pub fn inner(&self) -> &S {
        &self.inner
    }

    /// commit が返った時点を押し、未到達に入れる。誤りのときは状態を変えない。
    /// 時刻は入口で読み、保存先の照会の時間を遅れから外さない。
    pub fn note_commit(&mut self, seq: TransferSeq) -> Result<(), LagMeterError> {
        let at = self.clock.now();
        if self.pending.contains_key(&seq) {
            return Err(LagMeterError::DuplicateCommit);
        }
        let last = self.inner.last_seq().map_err(LagMeterError::Sink)?;
        if last.is_some_and(|l| l >= seq) {
            return Err(LagMeterError::AlreadyTransferred);
        }
        let committed = self
            .committed
            .checked_add(1)
            .ok_or(LagMeterError::Overflow)?;
        self.pending.insert(seq, at);
        self.committed = committed;
        Ok(())
    }

    /// 時計の今（crate 内。時刻の点を同じ時計で押すため）。
    pub(super) fn now(&self) -> Duration {
        self.clock.now()
    }

    /// 位置ごとの最初の到達時刻の写し（crate 内。位置を公開 API に出さない）。
    pub(super) fn arrivals(&self) -> BTreeMap<TransferSeq, Duration> {
        self.arrived.clone()
    }

    /// 切断点の写し用（未到達の位置・到達済みの位置・登録の件数）。件数のあふれを抱えていれば `None`。
    /// 位置を公開 API に出さないため crate 内に限る。
    pub(super) fn positions(&self) -> Option<(BTreeSet<TransferSeq>, BTreeSet<TransferSeq>, u64)> {
        if self.counter_overflow {
            return None;
        }
        Some((
            self.pending.keys().copied().collect(),
            self.arrived.keys().copied().collect(),
            self.committed,
        ))
    }

    /// 今の時計で集計する。
    pub fn report(&self) -> Result<LagReport, LagMeterError> {
        if self.counter_overflow {
            return Err(LagMeterError::Overflow);
        }
        let now = self.clock.now();
        let mut sorted = self.samples.clone();
        sorted.sort_unstable();
        let transferred = (self.samples.len() as u64)
            .checked_add(self.clock_reversed)
            .ok_or(LagMeterError::Overflow)?;
        let (over_limit, pending_over_limit) = match self.limit {
            None => (None, None),
            Some(max) => {
                let over = sorted.iter().filter(|d| **d > max.get()).count() as u64;
                let pend = self
                    .pending
                    .values()
                    .filter(|t| now.checked_sub(**t).is_some_and(|d| d > max.get()))
                    .count() as u64;
                (Some(over), Some(pend))
            }
        };
        Ok(LagReport {
            committed: self.committed,
            transferred,
            pending: self.pending.len() as u64,
            unmatched_arrivals: self.unmatched_arrivals,
            clock_reversed: self.clock_reversed,
            min: sorted.first().copied(),
            p50: percentile(&sorted, 50),
            p95: percentile(&sorted, 95),
            p99: percentile(&sorted, 99),
            max: sorted.last().copied(),
            over_limit,
            pending_over_limit,
        })
    }

    fn bump(counter: &mut u64, overflow: &mut bool) {
        match counter.checked_add(1) {
            Some(v) => *counter = v,
            None => *overflow = true,
        }
    }
}

impl<S: AppendOnlySink, C: LagClock> AppendOnlySink for MeteredSink<S, C> {
    fn append(&mut self, batch: &[TransferRecord]) -> Result<AppendOutcome, AppendOnlySinkError> {
        let out = self.inner.append(batch)?;
        let at = self.clock.now();
        for r in batch {
            match self.pending.remove(&r.seq()) {
                // 最初の到達だけを数える。時計の逆転は標本に入れず件数に残す（飽和で 0 にしない）。
                Some(t) => {
                    self.arrived.insert(r.seq(), at);
                    match at.checked_sub(t) {
                        Some(d) => self.samples.push(d),
                        None => Self::bump(&mut self.clock_reversed, &mut self.counter_overflow),
                    }
                }
                // 登録済みの記録の 2 回目以降の到達は未登録の到達に数えない。
                None if self.arrived.contains_key(&r.seq()) => {}
                None => Self::bump(&mut self.unmatched_arrivals, &mut self.counter_overflow),
            }
        }
        Ok(out)
    }

    fn last_seq(&self) -> Result<Option<TransferSeq>, AppendOnlySinkError> {
        self.inner.last_seq()
    }

    fn count(&self) -> Result<u64, AppendOnlySinkError> {
        self.inner.count()
    }
}

impl<S: AppendOnlySink, C: LagClock> fmt::Debug for MeteredSink<S, C> {
    /// 件数だけを出す（位置・中身を出さない）。
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MeteredSink")
            .field("committed", &self.committed)
            .field("pending", &self.pending.len())
            .field("samples", &self.samples.len())
            .finish()
    }
}

/// 最近順位法（順位 = ceil(p·n/100)、補間なし、整数演算）。`sorted` は昇順。
pub(super) fn percentile(sorted: &[Duration], p: u128) -> Option<Duration> {
    let n = sorted.len() as u128;
    if n == 0 {
        return None;
    }
    let rank = (p * n).div_ceil(100).max(1);
    sorted.get(usize::try_from(rank - 1).ok()?).copied()
}

/// 遅れの集計。件数と時間だけを持つ。分布の標本は `transferred - clock_reversed` 件。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LagReport {
    /// 登録した commit の件数（= `transferred + pending`）。
    pub committed: u64,
    /// 保存先へ最初に届いた件数。
    pub transferred: u64,
    /// 集計の時点で未到達の件数。
    pub pending: u64,
    /// 登録していない位置の到達の件数。
    pub unmatched_arrivals: u64,
    /// 時計の逆転で標本に入れなかった件数。
    pub clock_reversed: u64,
    /// 最小の遅れ。標本 0 件なら `None`。
    pub min: Option<Duration>,
    /// 百分位 50。
    pub p50: Option<Duration>,
    /// 百分位 95。
    pub p95: Option<Duration>,
    /// 百分位 99。
    pub p99: Option<Duration>,
    /// 最大の遅れ。
    pub max: Option<Duration>,
    /// 到達済みで遅れが上限を超えた件数（方式 (ii) のときだけ。等しいときは上限内）。
    pub over_limit: Option<u64>,
    /// 未到達のまま経過が上限を超えた件数（方式 (ii) のときだけ）。
    pub pending_over_limit: Option<u64>,
}

fn ns(d: Option<Duration>) -> Result<String, LagMeterError> {
    match d {
        None => Ok("none".into()),
        Some(d) => u64::try_from(d.as_nanos())
            .map(|v| v.to_string())
            .map_err(|_| LagMeterError::Overflow),
    }
}

fn count(v: Option<u64>) -> String {
    v.map_or_else(|| "none".into(), |v| v.to_string())
}

impl LagReport {
    /// 固定のキーと値の組。値が無いときも同じキーを同じ順で `none` として出す。時間は ns。
    pub fn entries(&self) -> Result<Vec<(&'static str, String)>, LagMeterError> {
        Ok(vec![
            ("transfer_lag_committed", self.committed.to_string()),
            ("transfer_lag_transferred", self.transferred.to_string()),
            ("transfer_lag_pending", self.pending.to_string()),
            (
                "transfer_lag_unmatched_arrivals",
                self.unmatched_arrivals.to_string(),
            ),
            (
                "transfer_lag_clock_reversed",
                self.clock_reversed.to_string(),
            ),
            ("transfer_lag_min_ns", ns(self.min)?),
            ("transfer_lag_p50_ns", ns(self.p50)?),
            ("transfer_lag_p95_ns", ns(self.p95)?),
            ("transfer_lag_p99_ns", ns(self.p99)?),
            ("transfer_lag_max_ns", ns(self.max)?),
            ("transfer_lag_over_limit", count(self.over_limit)),
            (
                "transfer_lag_pending_over_limit",
                count(self.pending_over_limit),
            ),
        ])
    }
}

impl fmt::Display for LagReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{TRANSFER_LAG_FORMAT}: committed={} transferred={} pending={} unmatched_arrivals={} clock_reversed={}",
            self.committed,
            self.transferred,
            self.pending,
            self.unmatched_arrivals,
            self.clock_reversed
        )
    }
}

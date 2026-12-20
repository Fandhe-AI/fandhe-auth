//! 2 方式の試行の入口と、遅れ・失う件数を併記した記録（TASK-482 8/8。AAUD-11）。試験専用で、本番のビルドには入らない。
//!
//! 役割: 発行・応答・転送・復元の前の計測を 1 つの流れで流し、[`TransferTrialReport`] にする。方式は試験のコードが型付きの引数で渡す。
//! 復元は「復元後の転送元」を別の転送元で表すモデルで、実際の復元ではない（`TASK-483`）。方式・上限の選びと比べた判定はしない（`TASK-29`・ACPT-7）。
//!
//! 安全: 出力・`Debug`・誤りは固定の文言と件数・時間（ns）だけで、位置・中身・RPO の例外のラベルを載せない（SECR-23・AAUD-30）。
//! 環境変数・設定・feature で切り替える経路を作らない（DPOL-30〜32）。名前・キー名・形は仮称で、人が確認する。

use std::collections::BTreeMap;
use std::fmt;
use std::fmt::Write as _;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::num::{NonZeroU32, NonZeroUsize};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::await_response::WaitClock;
use super::lag::{LagClock, LagMeterError, LagReport, MeteredSink};
use super::memory::MemoryAppendOnlySink;
use super::mode::TransferMode;
use super::pump::transfer_pass;
use super::respond::respond;
use super::restore_loss::{
    AckLog, RestoreCut, RestoreLossError, RestoreLossReport, measure_restore_loss,
};
use super::timing::{FailureCounts, Stamp, TimingReport};
use super::window::{RestorePoints, RestoreWindowTrial, Sweep, sweep};
use super::{AppendOnlySink, TransferSeq, TransferSource};

/// 出力の形式の識別子（仮置き）。
pub const TRANSFER_TRIAL_FORMAT: &str = "fandhe-auth-it-transfer-trial/1";

/// 試行の誤り。固定の文言だけで、値・パス・`io::Error` の文言を載せない。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrialError {
    /// 条件が不正（0 の件数、復元点が発行の回数より大）。
    InvalidPlan,
    /// 発行（業務の DB への commit）が失敗した。呼び出し側が返す。
    Issue,
    /// 復元後の転送元を作れなかった。呼び出し側が返す。
    Restore,
    /// 遅れの計測の誤り。
    Lag(LagMeterError),
    /// 復元の前の計測の誤り。
    Loss(RestoreLossError),
    /// 転送が止まった。
    Transfer,
    /// 記録ファイルを書けなかった。
    WriteFailed,
}

impl fmt::Display for TrialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidPlan => "transfer trial: invalid plan",
            Self::Issue => "transfer trial: issuance failed",
            Self::Restore => "transfer trial: restored source unavailable",
            Self::Lag(_) => "transfer trial: lag measurement failed",
            Self::Loss(_) => "transfer trial: restore loss measurement failed",
            Self::Transfer => "transfer trial: transfer stopped",
            Self::WriteFailed => "transfer trial: record write failed",
        })
    }
}

impl std::error::Error for TrialError {}

/// 転送元の種類（記録の識別子）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceKind {
    /// メモリの参照実装。
    Memory,
    /// PostgreSQL の転送元。
    Postgres,
}

/// 時計の種類（記録の識別子）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockKind {
    /// 試験が進める偽の時計（台本どおりの値で、実測ではない）。
    Fake,
    /// 実物の時計。
    System,
}

/// 試行の条件。既定値は持たない。件数は試験の条件で要件の値ではない。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrialPlan {
    issuances: NonZeroU32,
    transfer_every: NonZeroU32,
    restore_point: u32,
    batch_limit: NonZeroUsize,
    source: SourceKind,
    clock: ClockKind,
}

impl TrialPlan {
    /// 発行の回数・(ii) で転送を流す間隔（件）・復元点（何件目までの commit が復元後に残るか）・転送のバッチの件数・種類から作る。
    /// 復元点が発行の回数より大きければ誤り。
    pub fn new(
        issuances: u32,
        transfer_every: u32,
        restore_point: u32,
        batch_limit: usize,
        source: SourceKind,
        clock: ClockKind,
    ) -> Result<Self, TrialError> {
        let issuances = NonZeroU32::new(issuances).ok_or(TrialError::InvalidPlan)?;
        let transfer_every = NonZeroU32::new(transfer_every).ok_or(TrialError::InvalidPlan)?;
        let batch_limit = NonZeroUsize::new(batch_limit).ok_or(TrialError::InvalidPlan)?;
        if restore_point > issuances.get() {
            return Err(TrialError::InvalidPlan);
        }
        Ok(Self {
            issuances,
            transfer_every,
            restore_point,
            batch_limit,
            source,
            clock,
        })
    }

    /// 発行の回数。
    pub fn issuances(&self) -> u32 {
        self.issuances.get()
    }

    /// 復元点。
    pub fn restore_point(&self) -> u32 {
        self.restore_point
    }
}

/// 応答の件数。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AckCounts {
    /// 成功を返した件数。
    pub acknowledged: u64,
    /// (i) で待ちが失敗し、成功を返さなかった件数。
    pub not_acknowledged: u64,
}

/// 2 方式の試行の記録。位置・中身を持たない。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransferTrialReport {
    plan: TrialPlan,
    mode_entries: Vec<(&'static str, String)>,
    acks: AckCounts,
    at_cut: LagReport,
    after_catch_up: LagReport,
    restore_loss: RestoreLossReport,
}

/// 時間の集計を添えた試行の記録。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimedTransferTrial {
    /// 既存の形式の記録。
    pub report: TransferTrialReport,
    /// 時刻の点から作った分布と件数。
    pub timing: TimingReport,
    /// 待機方式の転送条件（1 バッチの最大件数・1 回の試行の最大バッチ数）。遅れの方式では `None`。
    pub await_batching: Option<(NonZeroUsize, NonZeroUsize)>,
}

impl TransferTrialReport {
    /// 試行の条件（復元点列の検査用）。
    pub(super) fn plan(&self) -> &TrialPlan {
        &self.plan
    }

    /// 切断点での遅れの集計。
    pub fn at_cut(&self) -> &LagReport {
        &self.at_cut
    }

    /// 追いついた後の遅れの集計。
    pub fn after_catch_up(&self) -> &LagReport {
        &self.after_catch_up
    }

    /// 復元の前に失う件数の集計。
    pub fn restore_loss(&self) -> &RestoreLossReport {
        &self.restore_loss
    }

    /// 応答の件数。
    pub fn acks(&self) -> AckCounts {
        self.acks
    }

    /// 固定のキーと値の組。キーと順は固定。遅れと失う件数は既存の `entries` の組だけを使う。
    pub fn entries(&self) -> Result<Vec<(String, String)>, TrialError> {
        let mut out: Vec<(String, String)> = Vec::new();
        let mut put = |k: &str, v: String| out.push((k.to_owned(), v));
        put("transfer_trial_source", self.plan.source.label().into());
        put("transfer_trial_clock", self.plan.clock.label().into());
        put(
            "transfer_trial_issuances",
            self.plan.issuances.get().to_string(),
        );
        put(
            "transfer_trial_transfer_every",
            self.plan.transfer_every.get().to_string(),
        );
        put(
            "transfer_trial_restore_point",
            self.plan.restore_point.to_string(),
        );
        put(
            "transfer_trial_batch_limit",
            self.plan.batch_limit.get().to_string(),
        );
        for (k, v) in &self.mode_entries {
            put(k, v.clone());
        }
        put(
            "transfer_trial_acknowledged",
            self.acks.acknowledged.to_string(),
        );
        put(
            "transfer_trial_not_acknowledged",
            self.acks.not_acknowledged.to_string(),
        );
        for (k, v) in self.at_cut.entries().map_err(TrialError::Lag)? {
            put(&format!("at_cut_{k}"), v);
        }
        for (k, v) in self.after_catch_up.entries().map_err(TrialError::Lag)? {
            put(&format!("after_catch_up_{k}"), v);
        }
        for (k, v) in self.restore_loss.entries() {
            put(k, v);
        }
        Ok(out)
    }

    /// 1 行 1 項目の `key: value`（UTF-8・LF）。先頭は形式の行、末尾は固定の注。
    pub fn render(&self) -> Result<String, TrialError> {
        let mut s = String::new();
        let _ = writeln!(s, "format: {TRANSFER_TRIAL_FORMAT}");
        for (k, v) in self.entries()? {
            let _ = writeln!(s, "{k}: {v}");
        }
        let _ = writeln!(
            s,
            "note: reference-implementation values for the given conditions; not a requirement value and not a mode decision (ACPT-7); the mode is decided in TASK-29; lag starts after the post-commit position lookup, so it excludes that time and can read small (AAUD-11)"
        );
        Ok(s)
    }

    /// 新規のファイルへ書き出す。既存のファイルは上書きしない。名前は時刻・pid・通し番号から作る（乱数を使わない）。
    pub fn write_new(&self, dir: &Path) -> Result<PathBuf, TrialError> {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let body = self.render()?;
        std::fs::create_dir_all(dir).map_err(|_| TrialError::WriteFailed)?;
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = dir.join(format!(
            "it-transfer-trial-{secs}-{}-{n}.txt",
            std::process::id()
        ));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|_| TrialError::WriteFailed)?;
        file.write_all(body.as_bytes())
            .and_then(|()| file.flush())
            .map_err(|_| TrialError::WriteFailed)?;
        Ok(path)
    }
}

impl SourceKind {
    fn label(self) -> &'static str {
        match self {
            Self::Memory => "memory",
            Self::Postgres => "postgres",
        }
    }
}

impl ClockKind {
    fn label(self) -> &'static str {
        match self {
            Self::Fake => "fake",
            Self::System => "system",
        }
    }
}

fn ns(d: std::time::Duration) -> String {
    u64::try_from(d.as_nanos()).map_or_else(|_| "none".into(), |v| v.to_string())
}

/// 方式の識別子と時間の条件。`_` の腕を書かない。
fn mode_entries(mode: &TransferMode) -> Vec<(&'static str, String)> {
    match mode {
        TransferMode::AwaitBeforeResponse(p) => vec![
            ("transfer_trial_mode", "await_before_response".into()),
            ("transfer_trial_wait_limit_ns", ns(p.wait_limit().get())),
            ("transfer_trial_poll_interval_ns", ns(p.poll_interval())),
            ("transfer_trial_max_lag_ns", "none".into()),
        ],
        TransferMode::BoundedLag(p) => vec![
            ("transfer_trial_mode", "bounded_lag".into()),
            ("transfer_trial_wait_limit_ns", "none".into()),
            ("transfer_trial_poll_interval_ns", "none".into()),
            ("transfer_trial_max_lag_ns", ns(p.max_lag().get())),
        ],
    }
}

/// 転送を 1 回流す。(i) は応答の中で流すので (ii) のときだけ呼ぶ。
fn pass<S: AppendOnlySink, C: LagClock>(
    src: &mut dyn TransferSource,
    sink: &mut MeteredSink<S, C>,
    batch_limit: NonZeroUsize,
    max_batches: NonZeroUsize,
) -> Result<(), TrialError> {
    transfer_pass(src, sink, batch_limit, max_batches)
        .map(|_| ())
        .map_err(|_| TrialError::Transfer)
}

/// 応答ごとに経過の原点を取り直す時計。内側の時計の累積を、その応答の待ちだけにする。
struct PerResponseClock<'a> {
    inner: &'a mut dyn WaitClock,
    origin: std::time::Duration,
}

impl<'a> PerResponseClock<'a> {
    fn start(inner: &'a mut dyn WaitClock) -> Self {
        let origin = inner.elapsed();
        Self { inner, origin }
    }
}

impl WaitClock for PerResponseClock<'_> {
    fn elapsed(&mut self) -> std::time::Duration {
        self.inner.elapsed().saturating_sub(self.origin)
    }

    fn pause(&mut self, interval: std::time::Duration) {
        self.inner.pause(interval);
    }
}

/// 2 方式の試行を流す。
///
/// 流れ: 各発行で `issue`（commit して位置を返す）→ `note_commit` → `respond` → 成功を返したときだけ記録。
/// (ii) は `transfer_every` 件ごとに転送を流す。全発行の後に切断点を取り、`restore_after(復元点)` が返す復元後の転送元で
/// 失う件数を数え、最後に追いつくまで転送を流す。`issue` が時計を進めるのは呼び出し側の責任。
/// 遅れの起点は `issue` が返った時点（`note_commit` の入口）で、`issue` の中の commit 後の位置取得の時間は遅れに含まない（AAUD-11。遅れは位置取得の分だけ小さく出うる）。
pub fn run_transfer_trial<S, C>(
    mode: &TransferMode,
    plan: &TrialPlan,
    issue: &mut dyn FnMut(u32) -> Result<TransferSeq, TrialError>,
    src: &mut dyn TransferSource,
    sink: &mut MeteredSink<S, C>,
    wait: &mut dyn WaitClock,
    restore_after: &mut dyn FnMut(u32) -> Result<Box<dyn TransferSource>, TrialError>,
) -> Result<TransferTrialReport, TrialError>
where
    S: AppendOnlySink,
    C: LagClock,
{
    let io = TrialIo {
        issue,
        src,
        sink,
        wait,
        restore_after,
    };
    run_inner(mode, plan, io, false, None).map(|(t, _)| t.report)
}

/// [`run_transfer_trial`] と同じ流れで、時刻の点（`sink` の時計で押す）から遅れの下限・上限と応答までの時間も集計する。
///
/// 実際の commit は `issue` の呼び出しの中にあり、遅れの上限は呼び出しの直前（`a0`）、下限は返った直後（`a1`）から数える。
/// 成功を返さなかった発行は理由別の件数で数え、応答の分布に入れない。
/// 保存先はメモリの参照実装だけを受け付ける（記録の保存先の欄が常に参照実装を指すため）。
pub fn run_timed_transfer_trial<C>(
    mode: &TransferMode,
    plan: &TrialPlan,
    issue: &mut dyn FnMut(u32) -> Result<TransferSeq, TrialError>,
    src: &mut dyn TransferSource,
    sink: &mut MeteredSink<MemoryAppendOnlySink, C>,
    wait: &mut dyn WaitClock,
    restore_after: &mut dyn FnMut(u32) -> Result<Box<dyn TransferSource>, TrialError>,
) -> Result<TimedTransferTrial, TrialError>
where
    C: LagClock,
{
    let io = TrialIo {
        issue,
        src,
        sink,
        wait,
        restore_after,
    };
    run_inner(mode, plan, io, true, None).map(|(t, _)| t)
}

/// [`run_timed_transfer_trial`] と同じ流れで、切断点（全発行の後）の写しに対し復元点の列の各点で失う件数と経過も数える。
///
/// 復元点ごとに試行を流し直さず、同じ 1 回の切断点を使う。`restore_after` は復元点ごとに昇順で 1 回ずつ呼ぶ。試行の `restore_point` が列に無いときは、昇順の位置に併せて呼び、報告にはその点を載せない。
/// 時刻の点が要るので常に時刻つきで流す。誤りは fail-closed で途中の結果を返さない（TASK-29 3/8）。
pub fn run_restore_window_trial<C>(
    mode: &TransferMode,
    points: &RestorePoints,
    issue: &mut dyn FnMut(u32) -> Result<TransferSeq, TrialError>,
    src: &mut dyn TransferSource,
    sink: &mut MeteredSink<MemoryAppendOnlySink, C>,
    wait: &mut dyn WaitClock,
    restore_after: &mut dyn FnMut(u32) -> Result<Box<dyn TransferSource>, TrialError>,
) -> Result<RestoreWindowTrial, TrialError>
where
    C: LagClock,
{
    let plan = points.plan();
    let io = TrialIo {
        issue,
        src,
        sink,
        wait,
        restore_after,
    };
    let (trial, sw) = run_inner(mode, plan, io, true, Some(points))?;
    let sw = sw.ok_or(TrialError::InvalidPlan)?;
    Ok(RestoreWindowTrial {
        trial,
        pending_age_lower: sw.pending_age_lower,
        pending_age_upper: sw.pending_age_upper,
        points: sw.points,
        clock_reversed: sw.clock_reversed,
    })
}

/// `run_inner` が借りる発行・転送元・受け側・待ち・復元の束。
struct TrialIo<'a, S: AppendOnlySink, C: LagClock> {
    issue: &'a mut dyn FnMut(u32) -> Result<TransferSeq, TrialError>,
    src: &'a mut dyn TransferSource,
    sink: &'a mut MeteredSink<S, C>,
    wait: &'a mut dyn WaitClock,
    restore_after: &'a mut dyn FnMut(u32) -> Result<Box<dyn TransferSource>, TrialError>,
}

fn run_inner<S, C>(
    mode: &TransferMode,
    plan: &TrialPlan,
    io: TrialIo<'_, S, C>,
    timed: bool,
    sweep_points: Option<&RestorePoints>,
) -> Result<(TimedTransferTrial, Option<Sweep>), TrialError>
where
    S: AppendOnlySink,
    C: LagClock,
{
    let TrialIo {
        issue,
        src,
        sink,
        wait,
        restore_after,
    } = io;
    let max_batches = usize::try_from(plan.issuances.get())
        .ok()
        .and_then(|n| n.checked_add(1))
        .and_then(NonZeroUsize::new)
        .ok_or(TrialError::InvalidPlan)?;
    let mut acks = AckLog::new();
    let mut counts = AckCounts::default();
    let mut stamps: Vec<Stamp> = Vec::new();
    let mut failures = FailureCounts::default();
    for i in 1..=plan.issuances.get() {
        let a0 = if timed { sink.now() } else { Duration::ZERO };
        let seq = issue(i)?;
        let a1 = if timed { sink.now() } else { Duration::ZERO };
        sink.note_commit(seq).map_err(TrialError::Lag)?;
        // AAUD-11: 待機の上限は応答 1 回ごとに数える。共有の時計の累積（発行・前の応答の待ち）を上限と比べない。
        let mut per_response = PerResponseClock::start(wait);
        let s = if timed { sink.now() } else { Duration::ZERO };
        let mut r: Option<Duration> = None;
        match respond(mode, (), seq, src, sink, &mut per_response) {
            Ok(_) => {
                if timed {
                    r = Some(sink.now());
                }
                acks.note_acknowledged(seq).map_err(TrialError::Loss)?;
                counts.acknowledged += 1;
            }
            Err(e) => {
                failures.note(e.kind);
                counts.not_acknowledged += 1;
            }
        }
        if timed {
            stamps.push(Stamp { seq, a0, a1, s, r });
        }
        match mode {
            TransferMode::AwaitBeforeResponse(_) => {}
            TransferMode::BoundedLag(_) => {
                if i % plan.transfer_every == 0 {
                    pass(src, sink, plan.batch_limit, max_batches)?;
                }
            }
        }
    }
    let at_cut = sink.report().map_err(TrialError::Lag)?;
    let arrivals_cut: BTreeMap<TransferSeq, Duration> = if timed {
        sink.arrivals()
    } else {
        BTreeMap::new()
    };
    let cut = RestoreCut::capture(sink).map_err(TrialError::Loss)?;
    let cut_now = sink.now();
    // 復元点は昇順で 1 回ずつ呼ぶ。掃引では plan.restore_point を列に併せ、その点の結果を再利用する。
    let (swept, restore_loss) = match sweep_points {
        Some(points) => {
            let mut all = points.points().to_vec();
            if let Err(pos) = all.binary_search(&plan.restore_point) {
                all.insert(pos, plan.restore_point);
            }
            let mut sw = sweep(
                &cut,
                &acks,
                &stamps,
                cut_now,
                (&all, points.points()),
                restore_after,
                (plan.batch_limit, max_batches),
            )?;
            let loss = sw
                .points
                .iter()
                .find(|p| p.restore_point == plan.restore_point)
                .map(|p| p.loss)
                .ok_or(TrialError::InvalidPlan)?;
            sw.points
                .retain(|p| points.points().contains(&p.restore_point));
            (Some(sw), loss)
        }
        None => {
            let mut restored = restore_after(plan.restore_point)?;
            let loss = measure_restore_loss(
                &cut,
                &acks,
                restored.as_mut(),
                plan.batch_limit,
                max_batches,
            )
            .map_err(TrialError::Loss)?;
            (None, loss)
        }
    };
    pass(src, sink, plan.batch_limit, max_batches)?;
    let after_catch_up = sink.report().map_err(TrialError::Lag)?;
    let timing = if timed {
        TimingReport::build(&stamps, &arrivals_cut, &sink.arrivals(), failures)
    } else {
        TimingReport::build(&[], &arrivals_cut, &arrivals_cut, failures)
    };
    let trial = TimedTransferTrial {
        report: TransferTrialReport {
            plan: *plan,
            mode_entries: mode_entries(mode),
            acks: counts,
            at_cut,
            after_catch_up,
            restore_loss,
        },
        timing,
        await_batching: match mode {
            TransferMode::AwaitBeforeResponse(p) => {
                Some((p.batch_limit(), p.max_batches_per_attempt()))
            }
            TransferMode::BoundedLag(_) => None,
        },
    };
    Ok((trial, swept))
}

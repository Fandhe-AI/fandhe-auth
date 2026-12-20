//! 復元の窓を測る材料（TASK-29 3/8。AAUD-11）。試験専用で、本番のビルドには入らない。
//!
//! 役割: 同じ 1 回の試行の同じ切断点に対し、復元点の昇順の列を動かして M4（残る件数・失う件数）を数え、
//! 未到達の記録の遅れの幅（経過の下限・上限）を添えて、複数回の記録にする。形式は `fandhe-auth-it-transfer-restore-window/1`（仮称）。
//! 切断点は全発行の後の 1 つに固定する。保存先はメモリの参照実装、復元はモデルで実際の復元ではない（`TASK-483`）。
//!
//! 経過の定義: 下限は切断点の時刻 - `a1`、上限は同 - `a0`（`a0`〜`a1` は発行の呼び出し全体の幅）。時計が逆行した標本は外して数える。
//! 判定の欄は常に空で、人が書く。方式・上限の値は決めない（`TASK-29`・ACPT-7）。
//!
//! 安全: 位置・中身・ラベル・パスを出さない（SECR-23・AAUD-30）。環境変数・設定・feature を持たない（DPOL-30〜32）。
//! 合格は AAUD-11 の確定に数えない（ACPT-7）。名前・キー名は仮称で、人が確認する。

use std::collections::BTreeMap;
use std::fmt;
use std::fmt::Write as _;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::measure::{condition_of, valid_machine, valid_run_names};
use super::restore_loss::{AckLog, RestoreCut, RestoreLossReport, measure_restore_loss_detailed};
use super::timing::{Dist, Stamp};
use super::trial::{TimedTransferTrial, TrialError, TrialPlan};
use super::{TransferSeq, TransferSource};

/// 出力の形式の識別子（仮置き）。
pub const TRANSFER_RESTORE_WINDOW_FORMAT: &str = "fandhe-auth-it-transfer-restore-window/1";

/// 復元の窓の誤り。固定の文言だけで、値・パスを載せない。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowError {
    /// 復元点の列が不正（空・狭義の昇順でない・発行の回数より大）。
    InvalidPoints,
    /// 回が 0 件、件数の不一致、または回ごとに条件・方式・復元点の列が違う。
    InvalidRuns,
    /// 機材の値の形が不正。
    InvalidMachine,
    /// 実行の記録のファイル名の形が不正。
    InvalidRunRecord,
    /// 記録を作れなかった。
    Render,
    /// 記録ファイルを書けなかった。
    WriteFailed,
}

impl fmt::Display for WindowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidPoints => "restore window: invalid restore points",
            Self::InvalidRuns => "restore window: invalid runs",
            Self::InvalidMachine => "restore window: invalid machine value",
            Self::InvalidRunRecord => "restore window: invalid run record name",
            Self::Render => "restore window: render failed",
            Self::WriteFailed => "restore window: record write failed",
        })
    }
}

impl std::error::Error for WindowError {}

/// 復元点の列と、それを検査した試行の条件。狭義の昇順で、空でなく、発行の回数以下。0 と発行の回数を含めるかは呼び出し側が決める。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestorePoints(Vec<u32>, TrialPlan);

impl RestorePoints {
    /// 列と試行の条件から作る。
    pub fn new(points: Vec<u32>, plan: &TrialPlan) -> Result<Self, WindowError> {
        let ok = !points.is_empty()
            && points.windows(2).all(|w| w[0] < w[1])
            && points.last().is_some_and(|&l| l <= plan.issuances());
        if ok {
            Ok(Self(points, *plan))
        } else {
            Err(WindowError::InvalidPoints)
        }
    }

    /// 検査に使った試行の条件。
    pub fn plan(&self) -> &TrialPlan {
        &self.1
    }

    /// 復元点の列。
    pub fn points(&self) -> &[u32] {
        &self.0
    }
}

/// 1 つの復元点の結果。位置を持たない。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowPoint {
    /// 復元点。
    pub restore_point: u32,
    /// 件数の集計（M4）。
    pub loss: RestoreLossReport,
    /// 失う記録の、切断点での経過の下限。
    pub lost_age_lower: Dist,
    /// 失う記録の、切断点での経過の上限。
    pub lost_age_upper: Dist,
}

/// 復元点を動かした 1 回分の試行。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreWindowTrial {
    /// 既存の 1 回分（`plan` の復元点の報告を含む）。
    pub trial: TimedTransferTrial,
    /// 切断点で未到達の記録の経過の下限。
    pub pending_age_lower: Dist,
    /// 切断点で未到達の記録の経過の上限。
    pub pending_age_upper: Dist,
    /// 復元点ごとの結果。
    pub points: Vec<WindowPoint>,
    /// 経過の計算で時計が逆行し、標本から外した延べの件数。
    pub clock_reversed: u64,
}

/// `run_inner` が返す掃引の結果。
pub(super) struct Sweep {
    pub(super) pending_age_lower: Dist,
    pub(super) pending_age_upper: Dist,
    pub(super) points: Vec<WindowPoint>,
    pub(super) clock_reversed: u64,
}

fn ages<'a>(
    seqs: impl Iterator<Item = &'a TransferSeq>,
    by_seq: &BTreeMap<TransferSeq, &Stamp>,
    cut_now: Duration,
    rev: &mut u64,
) -> (Dist, Dist) {
    let (mut lo, mut up) = (Vec::new(), Vec::new());
    for seq in seqs {
        let Some(st) = by_seq.get(seq) else { continue };
        // a1 < a0（発行中の逆行）は下限が上限を上回るので、逆行として数えて両分布から外す。
        match (cut_now.checked_sub(st.a1), cut_now.checked_sub(st.a0)) {
            (Some(l), Some(u)) if st.a1 >= st.a0 => {
                lo.push(l);
                up.push(u);
            }
            _ => *rev = rev.saturating_add(1),
        }
    }
    (Dist::from_samples(lo), Dist::from_samples(up))
}

/// 切断点の写しに対し、`points`（狭義の昇順）の復元点ごとに失う件数と経過を数える。経過の計算と逆行の加算は `report` に含む点だけ。誤りは fail-closed で途中の結果を返さない。
pub(super) fn sweep(
    cut: &RestoreCut,
    acks: &AckLog,
    stamps: &[Stamp],
    cut_now: Duration,
    (points, report): (&[u32], &[u32]),
    restore_after: &mut dyn FnMut(u32) -> Result<Box<dyn TransferSource>, TrialError>,
    (batch_limit, max_batches): (NonZeroUsize, NonZeroUsize),
) -> Result<Sweep, TrialError> {
    let by_seq: BTreeMap<TransferSeq, &Stamp> = stamps.iter().map(|s| (s.seq, s)).collect();
    let mut rev = 0u64;
    let (pending_age_lower, pending_age_upper) =
        ages(cut.pending().iter(), &by_seq, cut_now, &mut rev);
    let mut out = Vec::with_capacity(points.len());
    for &r in points {
        let mut restored = restore_after(r)?;
        let (loss, lost) =
            measure_restore_loss_detailed(cut, acks, restored.as_mut(), batch_limit, max_batches)
                .map_err(TrialError::Loss)?;
        let (lost_age_lower, lost_age_upper) = if report.contains(&r) {
            ages(lost.iter(), &by_seq, cut_now, &mut rev)
        } else {
            (
                Dist::from_samples(Vec::new()),
                Dist::from_samples(Vec::new()),
            )
        };
        out.push(WindowPoint {
            restore_point: r,
            loss,
            lost_age_lower,
            lost_age_upper,
        });
    }
    Ok(Sweep {
        pending_age_lower,
        pending_age_upper,
        points: out,
        clock_reversed: rev,
    })
}

/// 復元の窓の複数回の記録。構築時に検査する。
#[derive(Clone, Debug)]
pub struct RestoreWindowMeasurement {
    runs: Vec<RestoreWindowTrial>,
    run_records: Vec<Option<String>>,
    machine: Vec<(&'static str, String)>,
}

fn point_list(t: &RestoreWindowTrial) -> Vec<u32> {
    t.points.iter().map(|p| p.restore_point).collect()
}

impl RestoreWindowMeasurement {
    /// 回ごとの試行と実行の記録の名前（無ければ `None`）から作る。
    /// 0 回・件数の不一致・回ごとに条件・方式・復元点の列が違う・機材の値か名前の形が不正は誤り。
    pub fn new(
        runs: Vec<RestoreWindowTrial>,
        run_records: Vec<Option<String>>,
        machine: Vec<(&'static str, String)>,
    ) -> Result<Self, WindowError> {
        if runs.is_empty() || runs.len() != run_records.len() {
            return Err(WindowError::InvalidRuns);
        }
        if !valid_run_names(&run_records) {
            return Err(WindowError::InvalidRunRecord);
        }
        if !valid_machine(&machine) {
            return Err(WindowError::InvalidMachine);
        }
        let first = condition_of(&runs[0].trial).map_err(|_| WindowError::Render)?;
        let first_points = point_list(&runs[0]);
        let issuances = runs[0].trial.report.plan().issuances();
        if first_points.is_empty()
            || !first_points.windows(2).all(|w| w[0] < w[1])
            || first_points.last().is_some_and(|&l| l > issuances)
        {
            return Err(WindowError::InvalidPoints);
        }
        for r in &runs[1..] {
            let c = condition_of(&r.trial).map_err(|_| WindowError::Render)?;
            if c != first || point_list(r) != first_points {
                return Err(WindowError::InvalidRuns);
            }
        }
        Ok(Self {
            runs,
            run_records,
            machine,
        })
    }

    /// 回の件数。
    pub fn repetitions(&self) -> usize {
        self.runs.len()
    }

    /// 1 行 1 項目（UTF-8・LF）。キーと順は固定。
    pub fn render(&self) -> Result<String, WindowError> {
        let mut s = String::new();
        let _ = writeln!(s, "format: {TRANSFER_RESTORE_WINDOW_FORMAT}");
        let tc = "class=test_condition refs=harness_config";
        let cond = condition_of(&self.runs[0].trial).map_err(|_| WindowError::Render)?;
        for (k, v) in &cond {
            let _ = writeln!(s, "condition: {k} {v} {tc}");
        }
        let list = point_list(&self.runs[0])
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(",");
        for (k, v) in [
            ("restore_points", list),
            ("repetitions", self.runs.len().to_string()),
            ("concurrency", "1".into()),
            ("sink", "memory_reference".into()),
            ("restore", "model".into()),
            ("cut", "after_all_issuances".into()),
        ] {
            let _ = writeln!(s, "condition: {k} {v} {tc}");
        }
        for (k, v) in &self.machine {
            let _ = writeln!(s, "condition_machine: {k} {v} {tc}");
        }
        for (i, n) in self.run_records.iter().enumerate() {
            let _ = writeln!(
                s,
                "run_record: {} {}",
                i + 1,
                n.as_deref().unwrap_or("none")
            );
        }
        let m = "class=measured refs=measured";
        for (i, r) in self.runs.iter().enumerate() {
            let n = i + 1;
            let l = &r.trial.report.restore_loss();
            for (k, v) in [
                ("committed", l.committed),
                ("transferred", l.transferred),
                ("pending", l.pending),
            ] {
                let _ = writeln!(s, "cut: {n} {k} {v} {m}");
            }
            let _ = writeln!(
                s,
                "cut_metric: {n} pending_age_lower {} {m}",
                r.pending_age_lower.fields()
            );
            let _ = writeln!(
                s,
                "cut_metric: {n} pending_age_upper {} {m}",
                r.pending_age_upper.fields()
            );
            for p in &r.points {
                let mut kv = String::new();
                for (k, v) in p.loss.entries() {
                    let _ = write!(kv, " {k}={v}");
                }
                let rp = p.restore_point;
                let _ = writeln!(s, "window: {n} restore_point={rp}{kv} {m}");
                let _ = writeln!(
                    s,
                    "window_metric: {n} restore_point={rp} lost_age_lower {} {m}",
                    p.lost_age_lower.fields()
                );
                let _ = writeln!(
                    s,
                    "window_metric: {n} restore_point={rp} lost_age_upper {} {m}",
                    p.lost_age_upper.fields()
                );
            }
            let _ = writeln!(
                s,
                "count: {n} window_clock_reversed {} {m}",
                r.clock_reversed
            );
        }
        for (idx, rp) in point_list(&self.runs[0]).into_iter().enumerate() {
            let w = self
                .worst_run(idx)
                .map_or_else(|| "none".to_owned(), |i| (i + 1).to_string());
            let _ = writeln!(s, "worst_run: restore_point={rp} by=lost run={w} {m}");
        }
        let _ = writeln!(
            s,
            "note: memory reference sink, not a real append-only store; restore is a model, not a real restore; the cut is one point after all issuances; values are for the given conditions, not a requirement value and not a mode decision (ACPT-7); a0 to a1 spans the whole issuance call"
        );
        let _ = writeln!(s, "judgment:");
        Ok(s)
    }

    /// `lost` が最大の回（同値なら番号の小さい回。全回とも 0 なら最小の番号の回）。
    fn worst_run(&self, idx: usize) -> Option<usize> {
        let mut best: Option<(usize, u64)> = None;
        for (i, r) in self.runs.iter().enumerate() {
            let lost = r.points.get(idx)?.loss.lost;
            if best.is_none_or(|(_, b)| lost > b) {
                best = Some((i, lost));
            }
        }
        best.map(|(i, _)| i)
    }

    /// 新規のファイルへ書き出す。既存のファイルは上書きしない。
    pub fn write_new(&self, dir: &Path) -> Result<PathBuf, WindowError> {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let body = self.render()?;
        std::fs::create_dir_all(dir).map_err(|_| WindowError::WriteFailed)?;
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = dir.join(format!(
            "it-transfer-restore-window-{secs}-{}-{n}.txt",
            std::process::id()
        ));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|_| WindowError::WriteFailed)?;
        file.write_all(body.as_bytes())
            .and_then(|()| file.flush())
            .map_err(|_| WindowError::WriteFailed)?;
        Ok(path)
    }
}

//! 転送の遅れを複数回測った記録（TASK-29 2/8。AAUD-11）。試験専用で、本番のビルドには入らない。
//!
//! 役割: 同じ条件・同じ方式の [`TimedTransferTrial`] を回ごとに並べ、条件の行・機材の行・分布の行・最悪の回の行を持つ記録にする。
//! 形式は `fandhe-auth-it-transfer-measure/1`（仮称）。`class=`・`refs=` の語は `docs/harness/load.md` から借りるが、
//! `fandhe-auth-load-record/1` に準拠するとは言わない。判定の欄は常に空で、人が書く。
//!
//! 安全: 出力・誤りは固定の文言と件数・時間だけ。位置・中身・ラベル・パス・ホスト名を載せない（SECR-23・AAUD-30）。
//! 件数・時間は試験の条件で要件の値ではなく、合格は AAUD-11 の確定に数えない（ACPT-7）。名前・キー名は仮称で、人が確認する。

use std::fmt;
use std::fmt::Write as _;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use super::trial::TimedTransferTrial;

/// 出力の形式の識別子（仮置き）。
pub const TRANSFER_MEASURE_FORMAT: &str = "fandhe-auth-it-transfer-measure/1";

/// 条件の行になる既存のキー。ほかは測定の行。
const CONDITION_KEYS: [&str; 10] = [
    "transfer_trial_source",
    "transfer_trial_clock",
    "transfer_trial_issuances",
    "transfer_trial_transfer_every",
    "transfer_trial_restore_point",
    "transfer_trial_batch_limit",
    "transfer_trial_mode",
    "transfer_trial_wait_limit_ns",
    "transfer_trial_poll_interval_ns",
    "transfer_trial_max_lag_ns",
];

/// 機材の行に使えるキー（許可リスト。重複は拒否）。
const MACHINE_KEYS: [&str; 6] = [
    "cpu_count",
    "memory_mib",
    "arch",
    "os_family",
    "virtualization",
    "build_profile",
];

/// 測定の誤り。固定の文言だけ。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MeasureError {
    /// 回が 0 件、または回ごとに条件・方式が違う。
    InvalidRuns,
    /// 機材の値の形が不正（空・制御文字・非 ASCII・空白など）。
    InvalidMachine,
    /// 実行の記録のファイル名が `it-run-<数字>-<数字>-<数字>.txt` の形でない。
    InvalidRunRecord,
    /// 記録を作れなかった。
    Render,
    /// 記録ファイルを書けなかった。
    WriteFailed,
}

impl fmt::Display for MeasureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidRuns => "transfer measure: invalid runs",
            Self::InvalidMachine => "transfer measure: invalid machine value",
            Self::InvalidRunRecord => "transfer measure: invalid run record name",
            Self::Render => "transfer measure: render failed",
            Self::WriteFailed => "transfer measure: record write failed",
        })
    }
}

impl std::error::Error for MeasureError {}

/// 機材の属性（取れないものは `unknown`）。`std` だけで取れる 3 つを埋める。
pub fn machine_conditions() -> Vec<(&'static str, String)> {
    let cpu = std::thread::available_parallelism()
        .map_or_else(|_| "unknown".to_owned(), |n| n.get().to_string());
    vec![
        ("cpu_count", cpu),
        ("memory_mib", "unknown".into()),
        ("arch", std::env::consts::ARCH.into()),
        ("os_family", std::env::consts::FAMILY.into()),
        ("virtualization", "unknown".into()),
        ("build_profile", "unknown".into()),
    ]
}

/// 実行の記録のファイル名か。`it-run-<数字>-<数字>-<数字>.txt` だけを通す（行の差し込みを防ぐ）。
fn valid_run_name(n: &str) -> bool {
    let Some(rest) = n
        .strip_prefix("it-run-")
        .and_then(|r| r.strip_suffix(".txt"))
    else {
        return false;
    };
    let parts: Vec<&str> = rest.split('-').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

/// 機材の値か。非空で ASCII の英数字と `-_.` だけを通す（行の差し込みを防ぐ）。
fn valid_machine_value(v: &str) -> bool {
    !v.is_empty()
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// 実行の記録の名前が全て正しい形か（`None` は可）。
pub(super) fn valid_run_names(run_records: &[Option<String>]) -> bool {
    run_records.iter().flatten().all(|n| valid_run_name(n))
}

/// 機材の行が許可リストのキー・正しい値の形で、キーの重複が無いか。
pub(super) fn valid_machine(machine: &[(&'static str, String)]) -> bool {
    machine.iter().enumerate().all(|(i, (k, v))| {
        MACHINE_KEYS.contains(k)
            && valid_machine_value(k)
            && valid_machine_value(v)
            && !machine[..i].iter().any(|(p, _)| p == k)
    })
}

/// 複数回の測定。構築時に検査する。
#[derive(Clone, Debug)]
pub struct TransferMeasurement {
    runs: Vec<TimedTransferTrial>,
    run_records: Vec<Option<String>>,
    machine: Vec<(&'static str, String)>,
}

impl TransferMeasurement {
    /// 回ごとの試行と実行の記録のファイル名（無ければ `None`）から作る。
    /// 0 回・回ごとに条件か方式が違う・機材の値の形が不正・ファイル名の形が不正・件数の不一致は誤り。
    pub fn new(
        runs: Vec<TimedTransferTrial>,
        run_records: Vec<Option<String>>,
        machine: Vec<(&'static str, String)>,
    ) -> Result<Self, MeasureError> {
        if runs.is_empty() || runs.len() != run_records.len() {
            return Err(MeasureError::InvalidRuns);
        }
        if !valid_run_names(&run_records) {
            return Err(MeasureError::InvalidRunRecord);
        }
        if !valid_machine(&machine) {
            return Err(MeasureError::InvalidMachine);
        }
        let first = condition_of(&runs[0])?;
        for r in &runs[1..] {
            if condition_of(r)? != first {
                return Err(MeasureError::InvalidRuns);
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
    pub fn render(&self) -> Result<String, MeasureError> {
        let mut s = String::new();
        let _ = writeln!(s, "format: {TRANSFER_MEASURE_FORMAT}");
        let cond = condition_of(&self.runs[0])?;
        let tc = "class=test_condition refs=harness_config";
        for (k, v) in &cond {
            let _ = writeln!(s, "condition: {k} {v} {tc}");
        }
        for (k, v) in [
            ("repetitions", self.runs.len().to_string()),
            ("concurrency", "1".into()),
            ("sink", "memory_reference".into()),
            ("restore", "model".into()),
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
            for (k, v) in r.report.entries().map_err(|_| MeasureError::Render)? {
                if !CONDITION_KEYS.contains(&k.as_str()) {
                    let _ = writeln!(s, "trial: {n} {k} {v} {m}");
                }
            }
            for (k, v) in r.timing.counts() {
                let _ = writeln!(s, "count: {n} {k} {v} {m}");
            }
            for (k, d) in r.timing.dists() {
                let _ = writeln!(s, "metric: {n} {k} {} {m}", d.fields());
            }
        }
        for name in self.runs[0].timing.dists().map(|(k, _)| k) {
            let worst = self.worst_run(name);
            let w = worst.map_or_else(|| "none".to_owned(), |i| (i + 1).to_string());
            let _ = writeln!(s, "worst_run: {name} by=p99_ns run={w} {m}");
        }
        let _ = writeln!(
            s,
            "note: memory reference sink, not a real append-only store; restore is a model, not a real restore; values are for the given conditions, not a requirement value and not a mode decision (ACPT-7); lag after catch-up includes harness time (restore model build and scan); a0 to a1 spans the whole issuance call"
        );
        let _ = writeln!(s, "judgment:");
        Ok(s)
    }

    /// p99 が最大の回（同値なら番号の小さい回）。標本が無ければ `None`。
    fn worst_run(&self, name: &str) -> Option<usize> {
        let mut best: Option<(usize, std::time::Duration)> = None;
        for (i, r) in self.runs.iter().enumerate() {
            let Some((_, d)) = r.timing.dists().into_iter().find(|(k, _)| *k == name) else {
                continue;
            };
            if let Some(p) = d.p99
                && best.is_none_or(|(_, b)| p > b)
            {
                best = Some((i, p));
            }
        }
        best.map(|(i, _)| i)
    }

    /// 新規のファイルへ書き出す。既存のファイルは上書きしない。
    pub fn write_new(&self, dir: &Path) -> Result<PathBuf, MeasureError> {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let body = self.render()?;
        std::fs::create_dir_all(dir).map_err(|_| MeasureError::WriteFailed)?;
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = dir.join(format!(
            "it-transfer-measure-{secs}-{}-{n}.txt",
            std::process::id()
        ));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|_| MeasureError::WriteFailed)?;
        file.write_all(body.as_bytes())
            .and_then(|()| file.flush())
            .map_err(|_| MeasureError::WriteFailed)?;
        Ok(path)
    }
}

pub(super) fn condition_of(t: &TimedTransferTrial) -> Result<Vec<(String, String)>, MeasureError> {
    let all = t.report.entries().map_err(|_| MeasureError::Render)?;
    let mut out: Vec<(String, String)> = all
        .into_iter()
        .filter(|(k, _)| CONDITION_KEYS.contains(&k.as_str()))
        .collect();
    let (bl, mb) = t.await_batching.map_or_else(
        || ("none".to_owned(), "none".to_owned()),
        |(b, m)| (b.get().to_string(), m.get().to_string()),
    );
    out.push(("transfer_trial_await_batch_limit".to_owned(), bl));
    out.push((
        "transfer_trial_await_max_batches_per_attempt".to_owned(),
        mb,
    ));
    Ok(out)
}

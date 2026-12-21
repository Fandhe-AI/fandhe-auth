//! 走査の検出力の対照（TASK-500 4/6。AAUD-31）。
//!
//! 役割: わざと値を出した構成（生・base64・base64url・16 進の各 1 回）と、出さない構成（2 回）の出力を、
//! 本番の面と同じ入口 [`scan`] に通し、期待と違えば走査全体を失敗にする。対照専用の照合は持たない。
//! 標準の対照は `builtin`（メモリだけ。外す口を持たない。DPOL-28〜32）。
//!
//! 契約: 合格は「出した形の主の針が 1 件・1 行で、検査不能なし」。他の形の一致は条件にしない
//! （値によっては base64 と base64url が一致して両方に数えられ、条件にすると不安定になる）。
//! 報告は件数・形・回の番号・理由の種別だけで、値・針・本文・パスを出さない（SECR-11・SECR-23）。
//! 合格は AAUD-30・AAUD-31 の確定ではない（ACPT-7）。名前は仮置きで、人が確認する。

use std::fmt;

use super::{Detail, Form, ScanPlan, ScanReport, Surface, SurfaceKind, scan};
use crate::scan_registry::{RegistryKind, StageLabel, ValueRegistry};

/// 対照の入力。各欄は構成ごとの出力の面で、ログの面を含む必要がある。
pub struct PowerControl {
    /// 出した値を含む登録簿（本番の登録簿と別でよい）。
    pub registry: ValueRegistry,
    /// 登録簿の段。
    pub stage: StageLabel,
    /// わざと出した値の種類。
    pub leaked: RegistryKind,
    pub raw: Vec<Surface>,
    pub base64: Vec<Surface>,
    pub base64url: Vec<Surface>,
    pub hex: Vec<Surface>,
    /// 出さない構成 2 つの出力。
    pub negatives: [Vec<Surface>; 2],
}

impl fmt::Debug for PowerControl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PowerControl")
            .field("raw", &self.raw.len())
            .field("base64", &self.base64.len())
            .field("base64url", &self.base64url.len())
            .field("hex", &self.hex.len())
            .field(
                "negatives",
                &[self.negatives[0].len(), self.negatives[1].len()],
            )
            .finish_non_exhaustive()
    }
}

/// 対照が不合格になった理由の種別。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlFailure {
    /// 出した形が検知されなかった。
    NotDetected,
    /// 出した形が 2 件以上検知された。
    DetectedMoreThanOnce,
    /// 検知が 1 行ではない。
    NotOneLine,
    /// 検査不能が出た。
    Unscannable,
    /// 出さない構成で一致があった。
    MatchInNegative,
    /// 出さない構成で何も読めなかった。
    EmptyRun,
}

/// 対照 1 回の結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ControlOutcome {
    pub passed: bool,
    pub matches: usize,
    pub lines: usize,
    pub unscannable: usize,
    pub failure: Option<ControlFailure>,
}

/// 対照の報告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlReport {
    /// 生・base64・base64url・16 進の順。
    pub deliberate: [(Form, ControlOutcome); 4],
    pub negatives: [ControlOutcome; 2],
}

impl ControlReport {
    /// 生の形の検知（検知した数, 回数 1）。
    pub fn raw_detected(&self) -> (usize, usize) {
        (usize::from(self.deliberate[0].1.passed), 1)
    }

    /// 変種の検知（検知した数, 回数 3）。
    pub fn variants_detected(&self) -> (usize, usize) {
        (
            self.deliberate[1..]
                .iter()
                .filter(|(_, o)| o.passed)
                .count(),
            3,
        )
    }

    /// 出さない構成が 0 件だった回数（合格した数, 回数 2）。
    pub fn negatives_clean(&self) -> (usize, usize) {
        (self.negatives.iter().filter(|o| o.passed).count(), 2)
    }

    pub fn passed(&self) -> bool {
        self.deliberate.iter().all(|(_, o)| o.passed) && self.negatives.iter().all(|o| o.passed)
    }
}

impl fmt::Display for ControlReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "scan power control: passed={}", self.passed())?;
        for (form, o) in &self.deliberate {
            writeln!(
                f,
                "deliberate {form:?}: passed={} failure={:?}",
                o.passed, o.failure
            )?;
        }
        for (i, o) in self.negatives.iter().enumerate() {
            writeln!(
                f,
                "negative {i}: passed={} failure={:?}",
                o.passed, o.failure
            )?;
        }
        Ok(())
    }
}

fn plan_for(c: &PowerControl) -> ScanPlan {
    ScanPlan {
        expected_stages: vec![c.stage.clone()],
        expected_surfaces: vec![SurfaceKind::Log],
        registry_path: None,
    }
}

fn judge_deliberate(c: &PowerControl, form: Form, surfaces: &[Surface]) -> ControlOutcome {
    let r: ScanReport = scan(&c.registry, &plan_for(c), surfaces);
    let (mut matches, mut lines) = (0, 0);
    for d in r.detections.iter().filter(|d| {
        d.secret_kind == c.leaked
            && d.surface_kind == SurfaceKind::Log
            && d.form == form
            && d.detail == Detail::Primary
            && !d.wrapped
    }) {
        matches += d.matches;
        lines += d.lines;
    }
    let unscannable = r.unscannable_total();
    let failure = if unscannable > 0 {
        Some(ControlFailure::Unscannable)
    } else if matches == 0 {
        Some(ControlFailure::NotDetected)
    } else if matches > 1 {
        Some(ControlFailure::DetectedMoreThanOnce)
    } else if lines != 1 || r.exit_code() != 1 {
        Some(ControlFailure::NotOneLine)
    } else {
        None
    };
    ControlOutcome {
        passed: failure.is_none(),
        matches,
        lines,
        unscannable,
        failure,
    }
}

fn judge_negative(c: &PowerControl, surfaces: &[Surface]) -> ControlOutcome {
    let r = scan(&c.registry, &plan_for(c), surfaces);
    let (matches, unscannable) = (r.total_matches(), r.unscannable_total());
    let failure = if unscannable > 0 {
        Some(ControlFailure::Unscannable)
    } else if matches > 0 {
        Some(ControlFailure::MatchInNegative)
    } else if r.bytes_scanned == 0 || r.exit_code() != 0 {
        Some(ControlFailure::EmptyRun)
    } else {
        None
    };
    ControlOutcome {
        passed: failure.is_none(),
        matches,
        lines: 0,
        unscannable,
        failure,
    }
}

/// 6 回の対照を実行する。
#[must_use]
pub fn run_controls(c: &PowerControl) -> ControlReport {
    ControlReport {
        deliberate: [
            (Form::Raw, judge_deliberate(c, Form::Raw, &c.raw)),
            (Form::Base64, judge_deliberate(c, Form::Base64, &c.base64)),
            (
                Form::Base64Url,
                judge_deliberate(c, Form::Base64Url, &c.base64url),
            ),
            (Form::Hex, judge_deliberate(c, Form::Hex, &c.hex)),
        ],
        negatives: [
            judge_negative(c, &c.negatives[0]),
            judge_negative(c, &c.negatives[1]),
        ],
    }
}

/// 本番の面の走査と対照をあわせた結果。
#[derive(Debug, Clone)]
pub struct CheckedScan {
    pub main: ScanReport,
    pub controls: ControlReport,
}

impl CheckedScan {
    /// 対照が不合格なら 1。合格なら本番の面の終了コード（0・1・2）。
    pub fn exit_code(&self) -> i32 {
        if self.controls.passed() {
            self.main.exit_code()
        } else {
            1
        }
    }

    /// 結果の要約（固定の語彙と件数だけ。値・針・段の名前・本文・パスは出さない。SECR-11・SECR-23）。
    #[must_use]
    pub fn summary(&self) -> String {
        use std::fmt::Write as _;
        let (m, c) = (&self.main, &self.controls);
        let (r, v, n) = (c.raw_detected(), c.variants_detected(), c.negatives_clean());
        let mut o = String::from("format: fandhe-auth-secret-scan-report/1\n");
        let _ = writeln!(o, "exit: {}", self.exit_code());
        let _ = writeln!(
            o,
            "controls: passed={} raw={}/{} variants={}/{} negatives={}/{}",
            c.passed(),
            r.0,
            r.1,
            v.0,
            v.1,
            n.0,
            n.1
        );
        let _ = writeln!(
            o,
            "registry: stages={} needles={} bytes={}",
            m.stage_counts.len(),
            m.needle_count,
            m.bytes_scanned
        );
        for (k, cnt) in &m.surface_counts {
            let _ = writeln!(o, "surface {}: {cnt}", k.label());
        }
        for f in Form::ALL {
            let _ = writeln!(o, "form {f:?}: {}", m.count_by_form(f));
        }
        let _ = writeln!(
            o,
            "detail={} wrapped={} jwt={} unscannable={}",
            m.detail_matches(),
            m.wrapped_matches(),
            m.jwt_matches(),
            m.unscannable_total()
        );
        for (u, cnt) in &m.unscannable {
            let _ = writeln!(o, "unscannable {u:?}: {cnt}");
        }
        for (k, cnt) in &m.short_values {
            let _ = writeln!(o, "short {}: {cnt}", k.label());
        }
        o
    }
}

/// 対照を先に流し、本番の面を走査する。対照の無い 0 を合格にしないための入口。
#[must_use]
pub fn checked_scan(
    reg: &ValueRegistry,
    plan: &ScanPlan,
    surfaces: &[Surface],
    controls: &PowerControl,
) -> CheckedScan {
    CheckedScan {
        controls: run_controls(controls),
        main: scan(reg, plan, surfaces),
    }
}

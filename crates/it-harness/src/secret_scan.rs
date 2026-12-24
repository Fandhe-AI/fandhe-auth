//! 秘密値の変種を面に掛ける走査（TASK-500 3/6。AAUD-30・AAUD-31）。
//!
//! 役割: 登録簿の各値から 4 形（生・base64・base64url・16 進）の針を作り、ログ・誤りの応答の見本・監査・
//! DB ダンプ・結果ファイル・stub の保存先に掛けて形ごとの一致件数を返す。登録簿に依らず JWT の形も数える。
//!
//! 契約: 調べられない状態（空の登録簿・読めない面・圧縮・短い値など）は「一致 0 件」にせず検査不能（2）に
//! する。一致と検査不能が重なれば 1。検査を外す引数・環境変数は持たない（DPOL-30〜32）。値・針・本文・
//! パスは `Debug`・`Display` に出さない（SECR-11・SECR-23）。合格は AAUD-30・AAUD-31 の確定ではない（ACPT-7）。
//! 検出力の対照（4/6。AAUD-31）は `control`、標準の対照（5/6）は `builtin`。名前・形式は仮置きで、人が確認する。面の読み込みは Unix 限定。

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;

use fandhe_auth_secret::SecretString;

use crate::scan_registry::{RegistryKind, StageLabel, ValueRegistry};

mod builtin;
mod collect;
mod collect_console;
mod collect_db;
mod collect_store;
mod control;
mod encode;
mod needle;
#[cfg(unix)]
mod surface;

pub use builtin::builtin_control;
pub use collect::{CaptureBuffer, Emission, ErrorSamples, LogCapture, LogPath, route_control};
pub use collect_console::{Received, ReceivedRecorder, collect_console_store};
pub use collect_db::collect_db_dump;
pub use collect_store::{RecordSamples, collect_console_session, collect_rp_session};
pub use control::{
    CheckedScan, ControlFailure, ControlOutcome, ControlReport, PowerControl, checked_scan,
    run_controls,
};
pub use needle::{Detail, Form};

/// 面の種類（AAUD-30 の対象）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SurfaceKind {
    Log,
    ErrorSample,
    Audit,
    DbDump,
    ResultFile,
    StubStore,
}

impl SurfaceKind {
    /// 固定の語。
    pub fn label(self) -> &'static str {
        match self {
            Self::Log => "log",
            Self::ErrorSample => "error-sample",
            Self::Audit => "audit",
            Self::DbDump => "db-dump",
            Self::ResultFile => "result-file",
            Self::StubStore => "stub-store",
        }
    }
}

pub(crate) enum SurfaceSource {
    /// 本文は 16 進の `SecretString` で持つ（SECR-30・SECR-33）。読むときだけ局所に戻す。
    Bytes(SecretString),
    /// 集めきれなかった本文（整形の失敗・連鎖の打ち切り）。中身は走査し、検査不能も立てる。
    Incomplete(SecretString),
    File(PathBuf),
    Dir(PathBuf),
}

/// 走査する面。`Debug` は種類だけ（本文・パスを出さない）。
pub struct Surface {
    pub(crate) kind: SurfaceKind,
    pub(crate) source: SurfaceSource,
    pub(crate) allow_empty: bool,
}

impl fmt::Debug for Surface {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Surface")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl Surface {
    /// メモリ上のバイト列。
    pub fn bytes(kind: SurfaceKind, bytes: Vec<u8>) -> Self {
        let hex = String::from_utf8(encode::hex(&bytes, false)).unwrap_or_default();
        Self::new(kind, SurfaceSource::Bytes(SecretString::new(hex)))
    }

    /// ファイル 1 つ。
    pub fn file(kind: SurfaceKind, path: impl Into<PathBuf>) -> Self {
        Self::new(kind, SurfaceSource::File(path.into()))
    }

    /// ディレクトリ（再帰。リンクはたどらない）。
    pub fn dir(kind: SurfaceKind, path: impl Into<PathBuf>) -> Self {
        Self::new(kind, SurfaceSource::Dir(path.into()))
    }

    /// 空が正しい面だと呼び出し元が明示する（既定は空を検査不能にする）。
    #[must_use]
    pub fn allow_empty(mut self) -> Self {
        self.allow_empty = true;
        self
    }

    fn new(kind: SurfaceKind, source: SurfaceSource) -> Self {
        Self {
            kind,
            source,
            allow_empty: false,
        }
    }
}

/// 走査の計画。期待する段・面の種類が足りなければ検査不能になる。
#[derive(Default)]
pub struct ScanPlan {
    /// 登録簿に 1 件以上あるべき段。
    pub expected_stages: Vec<StageLabel>,
    /// 面に 1 つ以上あるべき種類。
    pub expected_surfaces: Vec<SurfaceKind>,
    /// 読み戻した登録簿のファイル。面と同じか、その中なら検査不能。
    pub registry_path: Option<PathBuf>,
}

impl fmt::Debug for ScanPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScanPlan")
            .field("stages", &self.expected_stages.len())
            .field("surfaces", &self.expected_surfaces.len())
            .finish_non_exhaustive()
    }
}

/// 検査不能の理由。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Unscannable {
    RegistryEmpty,
    RegistryUnreadable,
    NoStageExpected,
    MissingStage,
    NoSurface,
    NoSurfaceKindExpected,
    MissingSurfaceKind,
    SurfaceUnreadable,
    SurfaceSymlink,
    SurfaceNotRegular,
    SurfaceEmpty,
    SurfaceCompressed,
    RegistryFileInSurface,
    /// この環境では面を読めない（Unix 以外）。
    UnsupportedPlatform,
}

/// 検出 1 件分（面・針ごとの集計）。値は持たない。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detection {
    pub surface_kind: SurfaceKind,
    pub surface_index: usize,
    pub secret_kind: RegistryKind,
    pub stage: String,
    pub form: Form,
    pub detail: Detail,
    /// 改行を除いた写しでだけ新しく見つかった分か。
    pub wrapped: bool,
    pub matches: usize,
    /// 一致が始まる行の数（`wrapped` では一致件数と同じ）。
    pub lines: usize,
}

/// JWT の形の検出（面ごと）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwtShape {
    pub surface_kind: SurfaceKind,
    pub surface_index: usize,
    pub wrapped: bool,
    pub matches: usize,
    pub lines: usize,
}

/// 走査の報告。値・針・本文・パスを持たない。
#[derive(Debug, Clone, Default)]
pub struct ScanReport {
    pub stage_counts: Vec<(String, usize)>,
    pub needle_count: usize,
    pub surface_counts: Vec<(SurfaceKind, usize)>,
    pub bytes_scanned: usize,
    pub detections: Vec<Detection>,
    pub jwt: Vec<JwtShape>,
    pub unscannable: BTreeMap<Unscannable, usize>,
    /// 短くて針にしなかった値の種類ごとの件数。
    pub short_values: Vec<(RegistryKind, usize)>,
    /// 復号した値が短く、作らなかった針の数。報告にだけ出し、検査不能の件数・終了コードには入れない
    /// （短い値は `short_values` と同じ扱いで、針を作れない値の件数を示す情報）。
    pub skipped_variants: usize,
}

impl ScanReport {
    /// 形ごとの主の針の一致件数（細目・`wrapped` は含めない）。
    pub fn count_by_form(&self, form: Form) -> usize {
        self.detections
            .iter()
            .filter(|d| d.form == form && d.detail == Detail::Primary && !d.wrapped)
            .map(|d| d.matches)
            .sum()
    }

    /// 細目の針の一致件数（主と重なって数える）。
    pub fn detail_matches(&self) -> usize {
        self.detections
            .iter()
            .filter(|d| d.detail != Detail::Primary && !d.wrapped)
            .map(|d| d.matches)
            .sum()
    }

    /// 改行を除いた写しでだけ見つかった件数。
    pub fn wrapped_matches(&self) -> usize {
        let a: usize = self
            .detections
            .iter()
            .filter(|d| d.wrapped)
            .map(|d| d.matches)
            .sum();
        let b: usize = self
            .jwt
            .iter()
            .filter(|j| j.wrapped)
            .map(|j| j.matches)
            .sum();
        a + b
    }

    /// JWT の形の件数（`wrapped` を除く）。
    pub fn jwt_matches(&self) -> usize {
        self.jwt
            .iter()
            .filter(|j| !j.wrapped)
            .map(|j| j.matches)
            .sum()
    }

    /// 全ての一致の件数（主・細目・`wrapped`・JWT）。
    pub fn total_matches(&self) -> usize {
        self.count_by_form(Form::Raw)
            + self.count_by_form(Form::Base64)
            + self.count_by_form(Form::Base64Url)
            + self.count_by_form(Form::Hex)
            + self.detail_matches()
            + self.wrapped_matches()
            + self.jwt_matches()
    }

    /// 検査不能の件数。
    pub fn unscannable_total(&self) -> usize {
        self.unscannable.values().sum::<usize>()
            + self.short_values.iter().map(|(_, n)| n).sum::<usize>()
    }

    /// 0 = 一致 0 件かつ検査不能なし、1 = 一致あり（検査不能と重なっても 1）、2 = 検査不能。
    pub fn exit_code(&self) -> i32 {
        if self.total_matches() > 0 {
            1
        } else if self.unscannable_total() > 0 {
            2
        } else {
            0
        }
    }

    fn mark(&mut self, u: Unscannable) {
        *self.unscannable.entry(u).or_default() += 1;
    }
}

impl fmt::Display for ScanReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "secret scan: exit={}", self.exit_code())?;
        for form in Form::ALL {
            writeln!(f, "form {form:?}: matches={}", self.count_by_form(form))?;
        }
        writeln!(
            f,
            "detail={} wrapped={} jwt={} unscannable={}",
            self.detail_matches(),
            self.wrapped_matches(),
            self.jwt_matches(),
            self.unscannable_total()
        )?;
        for (u, n) in &self.unscannable {
            writeln!(f, "unscannable {u:?}: {n}")?;
        }
        Ok(())
    }
}

/// 登録簿を使って面を走査する。途中に検査不能があっても残りの面は走査する。
#[must_use]
pub fn scan(reg: &ValueRegistry, plan: &ScanPlan, surfaces: &[Surface]) -> ScanReport {
    run(Some(reg), plan, surfaces)
}

/// 登録簿を読み戻せなかったときの報告。JWT の形だけ調べ、検査不能（2）にする。
#[must_use]
pub fn scan_registry_unreadable(plan: &ScanPlan, surfaces: &[Surface]) -> ScanReport {
    run(None, plan, surfaces)
}

fn run(reg: Option<&ValueRegistry>, plan: &ScanPlan, surfaces: &[Surface]) -> ScanReport {
    let mut r = ScanReport::default();
    let built = match reg {
        Some(reg) if !reg.is_empty() => {
            let b = needle::build(reg);
            for s in reg.entries().iter().map(|e| e.stage().as_str()) {
                match r.stage_counts.iter_mut().find(|(n, _)| n == s) {
                    Some((_, c)) => *c += 1,
                    None => r.stage_counts.push((s.to_owned(), 1)),
                }
            }
            r.needle_count = b.needles.len();
            r.short_values = b.short.clone();
            r.skipped_variants = b.skipped;
            Some(b)
        }
        Some(_) => {
            r.mark(Unscannable::RegistryEmpty);
            None
        }
        None => {
            r.mark(Unscannable::RegistryUnreadable);
            None
        }
    };
    if plan.expected_stages.is_empty() {
        r.mark(Unscannable::NoStageExpected);
    }
    for s in &plan.expected_stages {
        if !r.stage_counts.iter().any(|(n, _)| n == s.as_str()) {
            r.mark(Unscannable::MissingStage);
        }
    }
    if surfaces.is_empty() {
        r.mark(Unscannable::NoSurface);
    }
    if plan.expected_surfaces.is_empty() {
        r.mark(Unscannable::NoSurfaceKindExpected);
    }
    for k in &plan.expected_surfaces {
        if !surfaces.iter().any(|s| s.kind == *k) {
            r.mark(Unscannable::MissingSurfaceKind);
        }
    }
    let idx = built.as_ref().map(|b| {
        (
            needle::Index::new(&b.needles, false),
            needle::Index::new(&b.needles, true),
        )
    });
    #[cfg(unix)]
    scan_surfaces(&mut r, built.as_ref(), idx.as_ref(), plan, surfaces);
    #[cfg(not(unix))]
    {
        let _ = (&idx, plan);
        r.mark(Unscannable::UnsupportedPlatform);
    }
    r
}

#[cfg(unix)]
fn scan_surfaces(
    r: &mut ScanReport,
    built: Option<&needle::Built>,
    idx: Option<&(needle::Index, needle::Index)>,
    plan: &ScanPlan,
    surfaces: &[Surface],
) {
    use surface::Loaded;
    // 登録簿のパスを解決できないときは、面の走査を飛ばさず RegistryUnreadable を 1 度だけ記録する。
    let registry = plan.registry_path.as_deref().and_then(|p| {
        let c = p.canonicalize().ok();
        if c.is_none() {
            r.mark(Unscannable::RegistryUnreadable);
        }
        c
    });
    for (n, s) in surfaces.iter().enumerate() {
        match r.surface_counts.iter_mut().find(|(k, _)| *k == s.kind) {
            Some((_, c)) => *c += 1,
            None => r.surface_counts.push((s.kind, 1)),
        }
        if registry
            .as_deref()
            .is_some_and(|p| surface::registry_inside(p, s))
        {
            r.mark(Unscannable::RegistryFileInSurface);
            continue;
        }
        let mut orig = vec![0usize; built.map_or(0, |b| b.needles.len())];
        let mut stripped = orig.clone();
        let (mut orig_jwt, mut strip_jwt) = (needle::Hits::default(), needle::Hits::default());
        let mut orig_lines = orig.clone();
        let mut strip_ok = vec![false; orig.len()];
        surface::load(s, &mut |l| {
            let b = match l {
                Loaded::Content(b) => b,
                Loaded::Unscannable(u) => {
                    r.mark(u);
                    return;
                }
            };
            r.bytes_scanned += b.len();
            let copy: Vec<u8> = b
                .iter()
                .copied()
                .filter(|&c| c != b'\n' && c != b'\r')
                .collect();
            let (h, j) = (needle::jwt_hits(b), needle::jwt_hits(&copy));
            orig_jwt.matches += h.matches;
            orig_jwt.lines += h.lines;
            strip_jwt.matches += j.matches;
            if let Some((full, nonl)) = idx {
                for (i, h) in full.scan(b).into_iter().enumerate() {
                    orig[i] += h.matches;
                    orig_lines[i] += h.lines;
                }
                for (i, h) in nonl.scan(&copy).into_iter().enumerate() {
                    stripped[i] += h.matches;
                    strip_ok[i] = true;
                }
            }
        });
        if orig_jwt.matches > 0 {
            r.jwt.push(JwtShape {
                surface_kind: s.kind,
                surface_index: n,
                wrapped: false,
                matches: orig_jwt.matches,
                lines: orig_jwt.lines,
            });
        }
        let extra = strip_jwt.matches.saturating_sub(orig_jwt.matches);
        if extra > 0 {
            r.jwt.push(JwtShape {
                surface_kind: s.kind,
                surface_index: n,
                wrapped: true,
                matches: extra,
                lines: extra,
            });
        }
        let Some(b) = built else { continue };
        for (i, nd) in b.needles.iter().enumerate() {
            let mk = |wrapped: bool, matches: usize, lines: usize| Detection {
                surface_kind: s.kind,
                surface_index: n,
                secret_kind: nd.kind,
                stage: nd.stage.clone(),
                form: nd.form,
                detail: nd.detail,
                wrapped,
                matches,
                lines,
            };
            if orig[i] > 0 {
                r.detections.push(mk(false, orig[i], orig_lines[i]));
            }
            let extra = if strip_ok[i] {
                stripped[i].saturating_sub(orig[i])
            } else {
                0
            };
            if extra > 0 {
                r.detections.push(mk(true, extra, extra));
            }
        }
    }
}

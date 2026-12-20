//! JavaScript 無効の試験の記録（標準出力へ `key: value`。TASK-771 7/8。試験コードの中だけ）。
//!
//! 〔仮想〕の環境で、受付と画面は試験用であることを必ず記す。URL・ポート・各種 ID・challenge は出さない（SECR-11・SECR-23）。
//! 出力は英語（`D-2026-11-20-13`）。panic しても `completed: false` の記録を `Drop` で残す。
#![allow(dead_code)]

use std::fmt::Write as _;
use std::io::Write as _;

use fandhe_auth_e2e_harness::{AuthenticatorKind, Browser, BrowserVersion};

use super::nojs_host::{POLL_DEADLINE, SETTLE};

/// 画面ごとの観測。
pub struct ScreenRow {
    pub name: &'static str,
    pub guide: usize,
    pub state_changing: usize,
    pub credentials: usize,
    pub probe: usize,
}

pub struct NojsRecord {
    browser: Browser,
    version: BrowserVersion,
    lines: Vec<String>,
    p1: bool,
    p2: bool,
    comparison_valid: bool,
    completed: bool,
    emitted: bool,
}

fn row_text(prefix: &str, r: &ScreenRow) -> String {
    format!(
        "{prefix}{}: guide={} state_changing_requests={} credentials={} probe={}",
        r.name, r.guide, r.state_changing, r.credentials, r.probe
    )
}

impl NojsRecord {
    pub fn new(browser: Browser, version: BrowserVersion) -> Self {
        Self {
            browser,
            version,
            lines: Vec::new(),
            p1: false,
            p2: false,
            comparison_valid: false,
            completed: false,
            emitted: false,
        }
    }

    pub fn js_off_screen(&mut self, r: ScreenRow) {
        self.lines.push(row_text("js_off_screen", &r));
    }

    pub fn js_on_screen(&mut self, r: ScreenRow) {
        self.lines.push(row_text("js_on_screen", &r));
    }

    pub fn form_row(&mut self, name: &str, post: usize, get: usize, moved: bool, done: usize) {
        self.lines.push(format!(
            "form_{name}: post={post} get={get} moved={moved} done={done}"
        ));
    }

    pub fn origin_classes(&mut self, own: usize, null: usize, none: usize, other: usize) {
        self.lines.push(format!(
            "origin_class: own={own} null={null} none={none} other={other}"
        ));
    }

    pub fn set_p1(&mut self, v: bool) {
        self.p1 = v;
    }

    pub fn set_p2(&mut self, v: bool) {
        self.p2 = v;
    }

    pub fn set_comparison_valid(&mut self, v: bool) {
        self.comparison_valid = v;
    }

    pub fn p1(&self) -> bool {
        self.p1
    }

    pub fn p2(&self) -> bool {
        self.p2
    }

    pub fn render(&self) -> String {
        let ev = AuthenticatorKind::WebDriverVirtual.evidence();
        let major = match self.version {
            BrowserVersion::Known { major, .. } => major.to_string(),
            _ => "unknown".to_string(),
        };
        let mut o = String::new();
        let _ = writeln!(o, "format: fandhe-auth-e2e-nojs-record/1");
        let _ = writeln!(o, "browser: {:?}", self.browser);
        let _ = writeln!(o, "browser_version_major: {major}");
        let _ = writeln!(o, "evidence: {ev:?}");
        let _ = writeln!(o, "counts_as_real_device: {}", ev.counts_as_real_device());
        let _ = writeln!(o, "counts_as_safari: {}", ev.counts_as_safari());
        let _ = writeln!(o, "host: test_support");
        let _ = writeln!(o, "page: test_page");
        let _ = writeln!(
            o,
            "js_off_method: browser pref (provisional; awaiting human confirmation)"
        );
        let _ = writeln!(o, "settle_ms: {}", SETTLE.as_millis());
        let _ = writeln!(o, "poll_deadline_ms: {}", POLL_DEADLINE.as_millis());
        let _ = writeln!(o, "repeats: 1");
        for l in &self.lines {
            let _ = writeln!(o, "{l}");
        }
        let _ = writeln!(o, "p1: {}", self.p1);
        let _ = writeln!(o, "p2: {}", self.p2);
        let _ = writeln!(o, "comparison_valid: {}", self.comparison_valid);
        let _ = writeln!(o, "completed: {}", self.completed);
        let _ = writeln!(
            o,
            "note: not a pass of UISF-35 or UISF-8; test page and virtual authenticator; not a real-device result"
        );
        o
    }

    pub fn finish(mut self) {
        self.completed = true;
        self.emit();
    }

    fn emit(&mut self) {
        self.emitted = true;
        let _ = write!(std::io::stdout().lock(), "\n{}", self.render());
    }
}

impl Drop for NojsRecord {
    fn drop(&mut self) {
        if !self.emitted {
            self.emit();
        }
    }
}

//! 招待の開始の試験の記録（標準出力へ `key: value`。TASK-246 6/6。試験コードの中だけ）。
//!
//! 〔仮想〕の環境で、受付と保存先は試験用の模擬であることを必ず記す。URL・ポート・招待の値・各種 ID は出さない（SECR-11・SECR-23）。
//! 出力は英語（`D-2026-11-20-13`）。panic しても `completed: false` の記録を `Drop` で残す。
#![allow(dead_code)]

use std::fmt::Write as _;
use std::io::Write as _;

use fandhe_auth_e2e_harness::{AuthenticatorKind, Browser, BrowserVersion, InviteStartObservation};

/// 判定の出どころ。固定の応答は本体の試験ではない。
#[derive(Clone, Copy)]
pub enum DecisionSource {
    FixedAnswer,
}

impl DecisionSource {
    fn as_str(self) -> &'static str {
        match self {
            DecisionSource::FixedAnswer => "fixed_answer",
        }
    }
}

pub struct InviteRecord {
    browser: Browser,
    version: BrowserVersion,
    source: DecisionSource,
    trials: Vec<String>,
    completed: bool,
    emitted: bool,
}

impl InviteRecord {
    pub fn new(browser: Browser, version: BrowserVersion, source: DecisionSource) -> Self {
        Self {
            browser,
            version,
            source,
            trials: Vec::new(),
            completed: false,
            emitted: false,
        }
    }

    pub fn trial(&mut self, a: InviteStartObservation, b: InviteStartObservation) {
        self.trials.push(format!("first={a:?} second={b:?}"));
    }

    pub fn render(&self) -> String {
        let ev = AuthenticatorKind::WebDriverVirtual.evidence();
        let major = match self.version {
            BrowserVersion::Known { major, .. } => major.to_string(),
            _ => "unknown".to_string(),
        };
        let mut o = String::new();
        let _ = writeln!(o, "format: fandhe-auth-e2e-invite-record/1");
        let _ = writeln!(o, "browser: {:?}", self.browser);
        let _ = writeln!(o, "browser_version_major: {major}");
        let _ = writeln!(o, "evidence: {ev:?}");
        let _ = writeln!(o, "counts_as_real_device: {}", ev.counts_as_real_device());
        let _ = writeln!(o, "counts_as_safari: {}", ev.counts_as_safari());
        let _ = writeln!(o, "host: test_support");
        let _ = writeln!(o, "consumption: simulated");
        let _ = writeln!(o, "decision_source: {}", self.source.as_str());
        for (i, t) in self.trials.iter().enumerate() {
            let _ = writeln!(o, "trial_{}: {t}", i + 1);
        }
        let _ = writeln!(o, "completed: {}", self.completed);
        let _ = writeln!(
            o,
            "note: not a pass of LIFE-4 or LIFE-9; simulated host and fixed decision"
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

impl Drop for InviteRecord {
    fn drop(&mut self) {
        if !self.emitted {
            self.emit();
        }
    }
}

//! `SameSite` の 2 構成の比較の記録（標準出力へ `key: value`。TASK-538。試験コードの中だけ）。
//!
//! 件数と分類だけを出し、Cookie の名前・値・`state`・URL・ポートは出さない（SECR-11・SECR-23）。
//! 形式の名前とキーは仮。出力は英語（`D-2026-11-20-13`）。途中で止まっても `completed: false` の記録を `Drop` で残す。
#![allow(dead_code)]

use std::fmt::Write as _;
use std::io::Write as _;

use fandhe_auth_e2e_harness::{AuthenticatorKind, Browser, BrowserVersion};

use super::same_site_host::{
    Config, CookieKind, FetchDest, FetchMeta, FetchMode, FetchUser, OpSeen, SCENES, SameSiteHost,
    Scene, Site,
};

/// 1 回の観測。`arrived` が偽なら、対象の要求が決まった件数で届いていない（届かない・重複。Cookie なしとは分ける）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Outcome {
    pub arrived: bool,
    pub site: Option<Site>,
    pub cookie: Option<CookieKind>,
    pub state_ok: bool,
    pub allowed: Option<bool>,
    pub clear_sent: bool,
    /// 応答の後の `/probe` の観測。
    pub probe: Option<CookieKind>,
    /// 戻りの要求の `Sec-Fetch-*` の分類。開始の場面は `None`。
    pub meta: Option<FetchMeta>,
    /// 認証側の役が受けた要求と返した戻りの数。
    pub op: OpSeen,
}

impl Outcome {
    pub fn observe(host: &SameSiteHost, scene: Scene) -> Self {
        let mut o = Self {
            arrived: false,
            site: None,
            cookie: None,
            state_ok: true,
            allowed: None,
            clear_sent: false,
            probe: host.probes().first().copied(),
            meta: None,
            op: host.op(),
        };
        if scene.is_return() {
            if let [r] = host.returns().as_slice() {
                o.arrived = true;
                o.site = Some(r.site);
                o.cookie = Some(r.cookie);
                o.state_ok = r.state_ok;
                o.clear_sent = r.cleared;
                o.meta = Some(r.meta);
            }
        } else if let [_, s] = host.starts().as_slice() {
            o.arrived = true;
            o.site = Some(s.site);
            o.cookie = Some(s.cookie);
            o.allowed = s.allowed;
        }
        o
    }

    /// 測り方が壊れていないか。Cookie が付いたかと、消去を送った戻りで消えたかは問わない。
    pub fn is_valid(&self, scene: Scene) -> bool {
        let attached = self.cookie == Some(CookieKind::Match);
        // 戻りでは、付いた回にだけ消去を送る。
        let clear_ok = !scene.is_return() || self.clear_sent == attached;
        // 消えていてよいのは、消去を送った戻りだけ。ほかは保存されていたことを `/probe` で確かめる。
        let probe_ok = match self.probe {
            Some(CookieKind::Match) => true,
            Some(CookieKind::Absent) => scene.is_return() && self.clear_sent,
            _ => false,
        };
        self.arrived
            && self.site == Some(scene.expected_site())
            && self.cookie != Some(CookieKind::Mismatch)
            && self.state_ok
            && self.allowed == scene.expected_gate()
            && clear_ok
            && probe_ok
    }
}

pub struct SameSiteRecord {
    browser: Browser,
    version: BrowserVersion,
    config: Config,
    runs_per_scene: usize,
    outcomes: Vec<(Scene, Outcome)>,
    completed: bool,
    emitted: bool,
}

impl SameSiteRecord {
    pub fn new(browser: Browser, config: Config, runs_per_scene: usize) -> Self {
        Self {
            browser,
            version: BrowserVersion::Unknown,
            config,
            runs_per_scene,
            outcomes: Vec::new(),
            completed: false,
            emitted: false,
        }
    }

    pub fn browser_version(&mut self, version: BrowserVersion) {
        self.version = version;
    }

    pub fn add(&mut self, scene: Scene, outcome: Outcome) {
        self.outcomes.push((scene, outcome));
    }

    fn of(&self, scene: Scene) -> impl Iterator<Item = &Outcome> {
        self.outcomes
            .iter()
            .filter(move |(s, _)| *s == scene)
            .map(|(_, o)| o)
    }

    /// 場面の名前と、そろわなかった回数（不足と、測り方が壊れた回の合計）。
    pub fn invalid_runs(&self) -> Vec<(&'static str, usize)> {
        SCENES
            .into_iter()
            .filter_map(|scene| {
                let valid = self.of(scene).filter(|o| o.is_valid(scene)).count();
                let invalid = self.runs_per_scene.saturating_sub(valid);
                (invalid > 0).then_some((scene.name(), invalid))
            })
            .collect()
    }

    fn row(&self, scene: Scene) -> String {
        let count = |f: &dyn Fn(&Outcome) -> bool| self.of(scene).filter(|o| f(o)).count();
        let cookie = |k| count(&|o: &Outcome| o.cookie == Some(k));
        let mut row = format!(
            "scene_{}: runs={} arrived={} not_arrived={} cookie_present={} cookie_absent={} cookie_mismatch={}",
            scene.name(),
            count(&|_| true),
            count(&|o| o.arrived),
            count(&|o| !o.arrived),
            cookie(CookieKind::Match),
            cookie(CookieKind::Absent),
            cookie(CookieKind::Mismatch),
        );
        if scene.is_return() {
            let used = |o: &Outcome| o.cookie == Some(CookieKind::Match);
            let _ = write!(
                row,
                " clear_sent={} removed={} remaining={} removal_not_applicable={}",
                count(&|o| o.clear_sent),
                count(&|o| used(o) && o.probe == Some(CookieKind::Absent)),
                count(&|o| used(o) && o.probe == Some(CookieKind::Match)),
                count(&|o| o.arrived && !used(o)),
            );
        } else {
            let _ = write!(
                row,
                " gate_allowed={} gate_rejected={} stored_after={}",
                count(&|o| o.allowed == Some(true)),
                count(&|o| o.allowed == Some(false)),
                count(&|o| o.probe == Some(CookieKind::Match)),
            );
        }
        row
    }

    /// 戻りの場面の `Sec-Fetch-*` の分類ごとの件数と、認証側の役を通った回数。
    fn fetch_rows(&self, scene: Scene) -> String {
        let count = |f: &dyn Fn(&Outcome) -> bool| self.of(scene).filter(|o| f(o)).count();
        let mut s = format!("fetch_site_{}:", scene.name());
        for (key, v) in [
            ("cross_site", Site::Cross),
            ("same_site", Site::SameSiteOnly),
            ("same_origin", Site::SameOrigin),
            ("none", Site::None),
            ("absent", Site::Absent),
            ("unknown", Site::Other),
        ] {
            let _ = write!(s, " {key}={}", count(&|o| o.site == Some(v)));
        }
        let _ = write!(s, "\nfetch_mode_{}:", scene.name());
        for (key, v) in [
            ("navigate", FetchMode::Navigate),
            ("cors", FetchMode::Cors),
            ("no_cors", FetchMode::NoCors),
            ("same_origin", FetchMode::SameOrigin),
            ("websocket", FetchMode::Websocket),
            ("absent", FetchMode::Absent),
            ("unknown", FetchMode::Other),
        ] {
            let _ = write!(
                s,
                " {key}={}",
                count(&|o| o.meta.is_some_and(|m| m.mode == v))
            );
        }
        let _ = write!(s, "\nfetch_dest_{}:", scene.name());
        for (key, v) in [
            ("document", FetchDest::Document),
            ("empty", FetchDest::Empty),
            ("iframe", FetchDest::Iframe),
            ("absent", FetchDest::Absent),
            ("unknown", FetchDest::Other),
        ] {
            let _ = write!(
                s,
                " {key}={}",
                count(&|o| o.meta.is_some_and(|m| m.dest == v))
            );
        }
        let _ = write!(s, "\nfetch_user_{}:", scene.name());
        for (key, v) in [
            ("true", FetchUser::True),
            ("false", FetchUser::False),
            ("absent", FetchUser::Absent),
            ("unknown", FetchUser::Other),
        ] {
            let _ = write!(
                s,
                " {key}={}",
                count(&|o| o.meta.is_some_and(|m| m.user == v))
            );
        }
        let _ = write!(
            s,
            "\nop_{}: authorize_once={} continue_once={} returned_once={}",
            scene.name(),
            count(&|o| o.op.authorize == 1),
            count(&|o| o.op.proceed == 1),
            count(&|o| o.op.returned == 1),
        );
        s
    }

    pub fn render(&self) -> String {
        let ev = AuthenticatorKind::WebDriverVirtual.evidence();
        let major = match self.version {
            BrowserVersion::Known { major, .. } => major.to_string(),
            _ => "unknown".to_string(),
        };
        let mut o = String::new();
        let _ = writeln!(o, "format: fandhe-auth-e2e-state-cookie-same-site-record/1");
        let _ = writeln!(o, "browser: {:?}", self.browser);
        let _ = writeln!(o, "browser_version_major: {major}");
        let _ = writeln!(o, "evidence: {ev:?}");
        let _ = writeln!(o, "counts_as_real_device: {}", ev.counts_as_real_device());
        let _ = writeln!(o, "counts_as_safari: {}", ev.counts_as_safari());
        let _ = writeln!(o, "client_code_exercised: false");
        let _ = writeln!(o, "transport: http loopback");
        let _ = writeln!(o, "same_site: {}", self.config.word());
        let _ = writeln!(o, "runs_per_scene: {}", self.runs_per_scene);
        for scene in SCENES {
            let _ = writeln!(o, "{}", self.row(scene));
            if scene.is_return() {
                let _ = writeln!(o, "{}", self.fetch_rows(scene));
            }
        }
        let _ = writeln!(o, "completed: {}", self.completed);
        let invalid: usize = self.invalid_runs().iter().map(|(_, n)| n).sum();
        let _ = writeln!(o, "invalid_runs: {invalid}");
        let _ = writeln!(
            o,
            "note: not a pass of CSRF-49 or OCL-49; test host, no client code; not a real-device result"
        );
        o
    }

    /// 全回を流し終えたときに呼ぶ。
    pub fn finish(mut self) {
        self.completed = true;
        self.emit();
    }

    fn emit(&mut self) {
        self.emitted = true;
        let _ = write!(std::io::stdout().lock(), "\n{}", self.render());
    }
}

impl Drop for SameSiteRecord {
    fn drop(&mut self) {
        if !self.emitted {
            self.emit();
        }
    }
}

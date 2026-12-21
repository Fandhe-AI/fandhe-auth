//! handle なしログインの試験の共通の流れ（TASK-33 2/8。手順は `docs/harness/handle-less-login.md` の 4 節）。
//!
//! 1 回 = 1 セッションで、各 H を [`RUNS`] 回流し、各回を記録してから最後にまとめて判定する。結果は〔仮想〕で、
//! 実機・Safari に数えない（ACPT-7・ACPT-8）。サーバー側の検証は `TASK-716` 待ちで、`PKEY-30` の確定を主張しない。
//! 出力は英語で、URL・ポート・ID・`userHandle`・署名は出さない（SECR-11・SECR-23）。
#![allow(dead_code)]

use std::io::Write;
use std::ops::Deref;
use std::time::Duration;

use fandhe_auth_e2e_harness::{
    AuthenticatorId, Browser, ChromeDriverComponent, ChromeDriverConfig, ChromeHandle,
    CredentialRef, DriverHandle, E2eConfig, E2eHarness, FirefoxHandle, GeckoDriverComponent,
    GeckoDriverConfig, Mediation, PasskeyOperation, ResidentKeyRequirement, RunResult, RunningE2e,
    VirtualAuthenticatorOptions, authenticate_handle_less_once, authenticate_once, diagnose_once,
    register_resident_once,
};

use super::TestOrigin;
use super::passkey::{RecordSink, authenticator_options};

/// 1/8 の 4 節・9 節の回数。PoC の値で、要件の値ではない。
pub const RUNS: usize = 10;

/// ケース B（resident でない既存の passkey）の作り方。採る案は人が 3/8 の前に確かめる（3 節）。
#[derive(Clone, Copy)]
pub enum CaseB {
    /// 仮想 authenticator が resident を持たない（`hasResidentKey: false`）で `discouraged` 登録。
    NoResidentCapability,
    /// resident 可のまま `discouraged` で登録。
    ResidentCapableDiscouraged,
}

/// 仮置き。変えるときは文書の 11 節も直す。
pub const CASE_B: CaseB = CaseB::NoResidentCapability;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Case {
    A,
    B,
}

impl Case {
    fn options(self) -> VirtualAuthenticatorOptions {
        let mut o = authenticator_options();
        if self == Case::B {
            o.has_resident_key = matches!(CASE_B, CaseB::ResidentCapableDiscouraged);
        }
        o
    }

    fn requirement(self) -> ResidentKeyRequirement {
        match self {
            Case::A => ResidentKeyRequirement::Required,
            Case::B => ResidentKeyRequirement::Discouraged,
        }
    }

    fn expect_resident(self) -> bool {
        self == Case::A
    }
}

enum Handle {
    Chrome(ChromeHandle),
    Firefox(FirefoxHandle),
}

/// 1 回分のブラウザのセッション。停止は [`Session::stop`] か `Drop`。
pub struct Session {
    origin: TestOrigin,
    handle: Handle,
    running: RunningE2e,
}

impl Session {
    pub fn start(browser: Browser) -> Self {
        let origin = TestOrigin::start();
        let config = |b| E2eConfig::new(PasskeyOperation::Authentication, b);
        let (handle, running) = match browser {
            Browser::Chrome => {
                let d = ChromeDriverComponent::new(ChromeDriverConfig::new("chromedriver"));
                let h = d.handle();
                let r = E2eHarness::start(config(browser).with(Box::new(d))).expect("start");
                (Handle::Chrome(h), r)
            }
            Browser::Firefox => {
                let d = GeckoDriverComponent::new(GeckoDriverConfig::new("geckodriver"));
                let h = d.handle();
                let r = E2eHarness::start(config(browser).with(Box::new(d))).expect("start");
                (Handle::Firefox(h), r)
            }
        };
        Self {
            origin,
            handle,
            running,
        }
    }

    fn h(&self) -> &DriverHandle {
        match &self.handle {
            Handle::Chrome(h) => h.deref(),
            Handle::Firefox(h) => h.deref(),
        }
    }

    pub fn sink(&self, browser: Browser) -> RecordSink {
        RecordSink::new(self.h(), browser, PasskeyOperation::Authentication)
    }

    pub fn stop(self) {
        self.running.stop().expect("stop");
    }

    /// 仮想 authenticator を足し、試験用 origin へ移動して H0 の診断を 1 行出す。
    fn prepare(&self, case: Case) -> AuthenticatorId {
        let h = self.h();
        let aid = h
            .add_virtual_authenticator(&case.options())
            .expect("authenticator");
        h.navigate(&self.origin.origin()).expect("navigate");
        h.set_script_timeout(Duration::from_secs(20))
            .expect("timeout");
        // H0: 合否に数えない。
        let line = diagnose_once(h)
            .map(|d| d.line())
            .unwrap_or_else(|_| "diagnostic: unavailable".to_owned());
        let _ = writeln!(std::io::stdout().lock(), "{line}");
        aid
    }

    /// credential がちょうど 1 件・RP ID が `localhost`・resident の有無が期待どおりか。取得の誤りは `Err` にして記録に残す。
    fn credential_ok(&self, aid: &AuthenticatorId, case: Case) -> Result<bool, RunResult> {
        match self.h().credentials(aid) {
            Ok(c) => Ok(c.len() == 1
                && c[0].rp_id == "localhost"
                && c[0].is_resident == case.expect_resident()),
            Err(e) => Err(RunResult::HarnessError(e.kind())),
        }
    }

    /// 呼び出しの結果に後続の credential の検査をあわせる。成功は検査に失敗すれば成功にしない。
    fn merge(&self, run: RunResult, aid: &AuthenticatorId, case: Case) -> RunResult {
        match self.credential_ok(aid, case) {
            Ok(true) => run,
            Ok(false) => RunResult::CheckFailed,
            Err(r) => r,
        }
    }

    /// 登録（ケース A・B）。`Succeeded` でなければ credential を返さない。記録に 1 件足す。
    fn register(
        &self,
        case: Case,
        sink: &mut RecordSink,
    ) -> (AuthenticatorId, Result<CredentialRef, RunResult>) {
        let aid = self.prepare(case);
        let r = register_resident_once(
            self.h(),
            &self.origin.origin(),
            "localhost",
            case.requirement(),
        );
        let run = RunResult::from_registration(&r);
        let run = if run == RunResult::Succeeded {
            self.merge(run, &aid, case)
        } else {
            run
        };
        sink.record(PasskeyOperation::Registration, run)
            .expect("record");
        let cred = match (&r, run) {
            (Ok(o), RunResult::Succeeded) if o.succeeded() => {
                Ok(o.credential().expect("credential").clone())
            }
            (_, run) => Err(run),
        };
        (aid, cred)
    }

    fn handle_less(
        &self,
        aid: &AuthenticatorId,
        case: Case,
        m: Mediation,
        sink: Option<&mut RecordSink>,
    ) -> RunResult {
        let r = authenticate_handle_less_once(self.h(), &self.origin.origin(), "localhost", m);
        if let Ok(o) = &r {
            assert!(!o.evidence().counts_as_real_device());
            assert!(!o.evidence().counts_as_safari());
        }
        let run = RunResult::from_handle_less(&r);
        // H4（ケース B）の成功は成功のまま残す（成功 0 件の判定を検査の失敗で隠さない）。それ以外は検査に失敗すれば成功にしない。
        let run = if run == RunResult::Succeeded && case == Case::B {
            run
        } else {
            self.merge(run, aid, case)
        };
        if let Some(s) = sink {
            s.record(PasskeyOperation::Authentication, run)
                .expect("record");
        }
        run
    }

    /// ハンドル入力の対照（`authenticate_once`）。
    fn handle_input(
        &self,
        aid: &AuthenticatorId,
        case: Case,
        cred: &CredentialRef,
        sink: &mut RecordSink,
    ) -> RunResult {
        let r = authenticate_once(self.h(), &self.origin.origin(), "localhost", cred);
        if let Ok(o) = &r {
            assert!(!o.evidence().counts_as_real_device());
            assert!(!o.evidence().counts_as_safari());
        }
        let run = RunResult::from_authentication(&r);
        let run = self.merge(run, aid, case);
        sink.record(PasskeyOperation::Authentication, run)
            .expect("record");
        run
    }
}

/// 1 回の数え方。
#[derive(Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Pass,
    Fail,
    /// ハーネスの問題で数えない回。1 件でもあれば試験を失敗にする。
    Invalid,
}

#[derive(Default)]
struct Tally {
    pass: usize,
    fail: usize,
    invalid: usize,
}

fn series(browser: Browser, mut body: impl FnMut(&Session, &mut RecordSink) -> Verdict) -> Tally {
    let mut sink: Option<RecordSink> = None;
    let mut t = Tally::default();
    for _ in 0..RUNS {
        let s = Session::start(browser);
        let sk = sink.get_or_insert_with(|| s.sink(browser));
        match body(&s, sk) {
            Verdict::Pass => t.pass += 1,
            Verdict::Fail => t.fail += 1,
            Verdict::Invalid => t.invalid += 1,
        }
        s.stop();
    }
    sink.expect("sink").finish().expect("record");
    let _ = writeln!(
        std::io::stdout().lock(),
        "tally: pass={} fail={} invalid={} of {RUNS}",
        t.pass,
        t.fail,
        t.invalid
    );
    t
}

/// 1 回の結果を数え方に写す。ハーネス起因（事前確認の失敗・検査の失敗・ドライバの誤り）は無効にし、通常の失敗と分ける。
fn judge(run: RunResult) -> Verdict {
    match run {
        RunResult::Succeeded => Verdict::Pass,
        RunResult::PreflightFailed | RunResult::CheckFailed | RunResult::HarnessError(_) => {
            Verdict::Invalid
        }
        _ => Verdict::Fail,
    }
}

/// H1: ケース A の登録が成功し、resident の credential が 1 件。合格は 10/10。
pub fn h1(browser: Browser) {
    let t = series(browser, |s, sink| {
        let (_aid, cred) = s.register(Case::A, sink);
        match cred {
            Ok(_) => Verdict::Pass,
            Err(run) => judge(run),
        }
    });
    assert_eq!(
        (t.pass, t.invalid),
        (RUNS, 0),
        "H1 expects all runs to pass"
    );
}

/// H2・H3: ケース A で登録した後の handle なし認証。合格は 10/10。
pub fn h2_h3(browser: Browser, m: Mediation) {
    let t = series(browser, |s, sink| {
        let (aid, cred) = s.register(Case::A, sink);
        if let Err(run) = cred {
            return judge(run);
        }
        judge(s.handle_less(&aid, Case::A, m, Some(sink)))
    });
    assert_eq!(
        (t.pass, t.invalid),
        (RUNS, 0),
        "handle-less login expects all runs to pass"
    );
}

/// H4: ケース B で handle なしは成功 0 件。対照のハンドル入力が先に成功する。無効の回が 1 件でもあれば失敗にする。
pub fn h4(browser: Browser, m: Mediation) {
    let mut control = None;
    let t = series(browser, |s, sink| {
        let (aid, cred) = s.register(Case::B, sink);
        let Ok(cred) = cred else {
            return Verdict::Invalid;
        };
        // 対照の記録は別の sink に分ける。
        let c = control.get_or_insert_with(|| s.sink(browser));
        if s.handle_input(&aid, Case::B, &cred, c) != RunResult::Succeeded {
            return Verdict::Invalid;
        }
        match s.handle_less(&aid, Case::B, m, Some(sink)) {
            RunResult::Succeeded => Verdict::Fail,
            RunResult::Rejected(_) | RunResult::HarnessTimedOut => Verdict::Pass,
            _ => Verdict::Invalid,
        }
    });
    if let Some(c) = control {
        c.finish().expect("record");
    }
    assert_eq!(t.invalid, 0, "invalid runs hide harness problems");
    assert_eq!(t.fail, 0, "handle-less login must not succeed for case B");
}

/// H5: handle なしの 2 形（H2・H3）を試みた同じセッションの後で、ハンドル入力の認証が成功する。数えるのは最後の 1 件だけ。
pub fn h5(browser: Browser, case: Case) {
    let t = series(browser, |s, sink| {
        let (aid, cred) = s.register(case, sink);
        let cred = match cred {
            Ok(c) => c,
            Err(run) => return judge(run),
        };
        // 前提の操作。結果は数えない・判定しない。
        for m in [Mediation::Modal, Mediation::Conditional] {
            s.handle_less(&aid, case, m, None);
        }
        judge(s.handle_input(&aid, case, &cred, sink))
    });
    assert_eq!(
        (t.pass, t.invalid),
        (RUNS, 0),
        "H5 expects all runs to pass"
    );
}

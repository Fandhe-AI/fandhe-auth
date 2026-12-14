//! 適合性テストのモジュールを 1 件ずつ流し、callback まで進んだ件数を数える部品（`TASK-675` の 3/4。`DPOL-27`）。
//!
//! 役割: モジュールごとにブラウザをやり直し（新しいセッション・新しい仮想 authenticator）、段ごとに
//! [`login_once`](crate::conformance_login::login_once) と同じ手順で操作し、結果を [`ModuleRunRecord`] に集計する。
//! 次の操作は関数で受ける（2 つ目の URL が 1 つ目の完了後にしか分からない場合があるため）。suite の起動・REST の操作は持たない
//! （組込み先・`TASK-716`・`TASK-112` 待ち。`docs/harness/conformance-login.md`）。
//!
//! 結果は〔仮想〕で、実機・Safari に数えない（ACPT-7・ACPT-8）。fixture の結果を suite の結果に数えない。
//! 記録はモジュールの番号と列挙の名前・件数だけで、名前・URL・選択子・ポート・ID・パスを持たない（SECR-11・SECR-23）。
//! 件数・段数の上限はハーネスの安全上の値で、要件の値ではない。

use std::fmt;
use std::time::Duration;

use crate::browser::{AuthenticatorKind, Browser, Evidence};
use crate::component::E2eComponentKind;
use crate::conformance_login::{LoginOutcome, LoginPlan, login_counted};
use crate::driver_process::DriverHandle;
use crate::harness::{E2eError, E2eErrorKind, RunningE2e};
use crate::record::BrowserVersion;
use crate::virtual_authenticator::VirtualAuthenticatorOptions;

/// 記録の形式の識別子。`E2eRunRecord` の形式（`/1`）とは別。形式を変えるときは末尾の版を上げる。
pub const MODULE_RECORD_FORMAT: &str = "fandhe-auth-e2e-module-run-record/1";
/// 1 回の実行で流すモジュール数の上限。
pub const MAX_MODULES: usize = 200;
/// 1 モジュールの段数の上限。
pub const MAX_STEPS: u32 = 4;

/// 次の操作の供給。
#[derive(Debug, Clone)]
pub enum StepSupply {
    /// この計画で次の操作を行う。
    Open(Box<LoginPlan>),
    /// このモジュールの操作は終わり。
    Done,
    /// 次の操作が得られない（失敗に数える）。
    Unavailable,
}

/// 1 モジュールの結果。成功は `ReachedCallback` だけ。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModuleOutcome {
    /// 全段が callback まで進み、ログインのボタンを 1 回以上押した。
    ReachedCallback,
    /// ある段の操作が callback に着かなかった（成功以外の `LoginOutcome`）。
    LoginFailed(LoginOutcome),
    /// 起動・命令・停止の失敗。
    HarnessError(E2eErrorKind),
    /// 段が 0 件だった。
    NoSteps,
    /// 段数の上限を超えた。
    StepLimitExceeded,
    /// 次の操作が得られなかった。
    NextStepUnavailable,
    /// callback には着いたが、ログインのボタンを一度も押していない（素通りを成功に数えない）。
    NoLoginPerformed,
}

impl fmt::Display for ModuleOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReachedCallback => f.write_str("reached_callback"),
            Self::LoginFailed(o) => write!(f, "login_failed:{o:?}"),
            Self::HarnessError(k) => write!(f, "harness_error:{k:?}"),
            Self::NoSteps => f.write_str("no_steps"),
            Self::StepLimitExceeded => f.write_str("step_limit_exceeded"),
            Self::NextStepUnavailable => f.write_str("next_step_unavailable"),
            Self::NoLoginPerformed => f.write_str("no_login_performed"),
        }
    }
}

/// 対象の種類。今は fixture だけ。suite の種類は実体を結線する段で足す。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetKind {
    /// 試験用の画面（fixture）。suite の結果に数えない。
    Fixture,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ModuleResult {
    outcome: ModuleOutcome,
    steps: u32,
    clicks: u32,
}

/// モジュール列の実行の記録。合否の判定でも spec の「確定」でもない。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleRunRecord {
    browser: Browser,
    version: BrowserVersion,
    authenticator: AuthenticatorKind,
    target: TargetKind,
    expected: usize,
    completed: bool,
    results: Vec<ModuleResult>,
}

impl ModuleRunRecord {
    /// 期待した件数。
    pub fn expected(&self) -> usize {
        self.expected
    }

    /// 流した件数。
    pub fn executed(&self) -> usize {
        self.results.len()
    }

    /// callback まで進んだ件数。
    pub fn reached(&self) -> usize {
        self.results
            .iter()
            .filter(|r| r.outcome == ModuleOutcome::ReachedCallback)
            .count()
    }

    /// 失敗に数えた件数（流した件数 - 到達した件数）。
    pub fn failed(&self) -> usize {
        self.executed() - self.reached()
    }

    /// 最後まで流し終えたか。
    pub fn is_completed(&self) -> bool {
        self.completed
    }

    /// 番号 `index`（0 始まり）のモジュールの結果。
    pub fn outcome(&self, index: usize) -> Option<ModuleOutcome> {
        self.results.get(index).map(|r| r.outcome)
    }

    /// 完了していて、流した件数 = 期待 = 到達で、期待が 1 以上か。件数の照合の結果で、合否の判定ではない。
    pub fn all_reached_without_failure(&self) -> bool {
        self.completed
            && self.expected >= 1
            && self.executed() == self.expected
            && self.reached() == self.expected
    }

    /// 証拠の種類。常に〔仮想〕（ACPT-7・ACPT-8）。
    pub fn evidence(&self) -> Evidence {
        self.authenticator.evidence()
    }
}

impl fmt::Display for ModuleRunRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ev = self.evidence();
        writeln!(f, "format: {MODULE_RECORD_FORMAT}")?;
        writeln!(f, "harness_version: {}", env!("CARGO_PKG_VERSION"))?;
        writeln!(f, "browser: {:?}", self.browser)?;
        writeln!(f, "browser_version_major: {}", self.version)?;
        writeln!(f, "authenticator: {:?}", self.authenticator)?;
        writeln!(f, "evidence: {ev:?}")?;
        writeln!(f, "counts_as_real_device: {}", ev.counts_as_real_device())?;
        writeln!(f, "counts_as_safari: {}", ev.counts_as_safari())?;
        writeln!(f, "target_kind: {:?}", self.target)?;
        writeln!(f, "completed: {}", self.completed)?;
        writeln!(f, "expected_modules: {}", self.expected)?;
        writeln!(f, "executed_modules: {}", self.executed())?;
        writeln!(f, "reached_callback: {}", self.reached())?;
        writeln!(f, "failed: {}", self.failed())?;
        writeln!(
            f,
            "all_reached_without_failure: {}",
            self.all_reached_without_failure()
        )?;
        for (i, r) in self.results.iter().enumerate() {
            writeln!(
                f,
                "module: {} {} steps={} clicks={}",
                i + 1,
                r.outcome,
                r.steps,
                r.clicks
            )?;
        }
        writeln!(
            f,
            "note: fixture results are not suite results; virtual authenticator results are not counted as real-device or Safari results (ACPT-7, ACPT-8)"
        )
    }
}

fn rejected() -> E2eError {
    E2eError::new(E2eErrorKind::CommandFailed, E2eComponentKind::BrowserDriver)
}

fn failure(outcome: ModuleOutcome, steps: u32, clicks: u32) -> ModuleResult {
    ModuleResult {
        outcome,
        steps,
        clicks,
    }
}

/// 起動済みの 1 モジュールぶんのブラウザを操作する。`i` は 0 始まりのモジュール番号。
fn drive<S>(
    handle: &DriverHandle,
    i: usize,
    authenticator: &VirtualAuthenticatorOptions,
    step_timeout: Duration,
    supply: &mut S,
) -> ModuleResult
where
    S: FnMut(usize, u32) -> StepSupply,
{
    if let Err(e) = handle.add_virtual_authenticator(authenticator) {
        return failure(ModuleOutcome::HarnessError(e.kind()), 0, 0);
    }
    let (mut steps, mut clicks) = (0u32, 0u32);
    loop {
        match supply(i, steps) {
            StepSupply::Done => break,
            StepSupply::Unavailable => {
                return failure(ModuleOutcome::NextStepUnavailable, steps, clicks);
            }
            StepSupply::Open(plan) => {
                if steps >= MAX_STEPS {
                    return failure(ModuleOutcome::StepLimitExceeded, steps, clicks);
                }
                steps += 1;
                let mut c = 0;
                let r = login_counted(handle, &plan, step_timeout, &mut c);
                clicks += c;
                match r {
                    Ok(LoginOutcome::ReachedCallback) => {}
                    Ok(other) => return failure(ModuleOutcome::LoginFailed(other), steps, clicks),
                    Err(e) => return failure(ModuleOutcome::HarnessError(e.kind()), steps, clicks),
                }
            }
        }
    }
    let outcome = if steps == 0 {
        ModuleOutcome::NoSteps
    } else if clicks == 0 {
        ModuleOutcome::NoLoginPerformed
    } else {
        ModuleOutcome::ReachedCallback
    };
    failure(outcome, steps, clicks)
}

/// モジュールを `expected` 件、1 件ずつ流して集計する。
///
/// `launch` は 1 モジュールごとに 1 回呼ばれ、起動済みのハーネスとドライバの入口を返す（モジュールごとに新しいセッション）。
/// 1 件が失敗しても残りを流す。期限の延長・失敗の再試行はしない。`expected` が 0 または [`MAX_MODULES`] 超なら、
/// `launch` を呼ばずに拒否する。
pub fn run_modules<L, S>(
    browser: Browser,
    expected: usize,
    authenticator: &VirtualAuthenticatorOptions,
    step_timeout: Duration,
    mut launch: L,
    mut supply: S,
) -> Result<ModuleRunRecord, E2eError>
where
    L: FnMut() -> Result<(RunningE2e, DriverHandle), E2eError>,
    S: FnMut(usize, u32) -> StepSupply,
{
    if expected == 0 || expected > MAX_MODULES {
        return Err(rejected());
    }
    let mut record = ModuleRunRecord {
        browser,
        version: BrowserVersion::Unknown,
        authenticator: AuthenticatorKind::WebDriverVirtual,
        target: TargetKind::Fixture,
        expected,
        completed: false,
        results: Vec::new(),
    };
    for i in 0..expected {
        let (running, handle) = match launch() {
            Ok(x) => x,
            Err(e) => {
                record
                    .results
                    .push(failure(ModuleOutcome::HarnessError(e.kind()), 0, 0));
                continue;
            }
        };
        // ACPT-7・ACPT-8: 起動済みのブラウザが記録の対象と違えば、別ブラウザの結果を混ぜずに失敗として数える。
        if running.browser() != browser {
            let _ = running.stop();
            record.results.push(failure(
                ModuleOutcome::HarnessError(E2eErrorKind::BrowserMismatch),
                0,
                0,
            ));
            continue;
        }
        if let (BrowserVersion::Unknown, Ok(v)) = (record.version, handle.browser_version()) {
            record.version = v;
        }
        let mut result = drive(&handle, i, authenticator, step_timeout, &mut supply);
        // 停止の失敗は成功を上書きする。操作の失敗の種類は残す。
        if let Err(e) = running.stop()
            && result.outcome == ModuleOutcome::ReachedCallback
        {
            result.outcome = ModuleOutcome::HarnessError(e.kind());
        }
        record.results.push(result);
    }
    record.completed = true;
    Ok(record)
}

#[cfg(test)]
mod tests {
    //! 偽のドライバでの集計の試験。通信の形と件数の確認で、E2E の合格に数えない（ACPT-7）。

    use super::*;
    use crate::component::E2eComponent;
    use crate::conformance_login::LoginTarget;
    use crate::conformance_login::tests::{Fake, SESSION, el, plan};
    use crate::harness::{E2eConfig, E2eHarness};
    use crate::scope::PasskeyOperation;
    use crate::virtual_authenticator::{Protocol, Transport};
    use std::cell::Cell;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    const T: Duration = Duration::from_secs(5);

    fn options() -> VirtualAuthenticatorOptions {
        VirtualAuthenticatorOptions {
            protocol: Protocol::Ctap2,
            transport: Transport::Internal,
            has_resident_key: true,
            has_user_verification: true,
            is_user_verified: true,
        }
    }

    /// 開いた URL に `/pass` を含むと、押さずに callback へ進む。それ以外は押すと callback へ進む。
    fn fake() -> Fake {
        let clicked = Arc::new(AtomicBool::new(false));
        let pass = Arc::new(AtomicBool::new(false));
        Fake::start(Box::new(move |m, p, b| {
            let last = p.rsplit('/').next().unwrap_or("");
            let at_callback = clicked.load(Ordering::SeqCst) || pass.load(Ordering::SeqCst);
            match (m, last) {
                ("POST", "session") => {
                    clicked.store(false, Ordering::SeqCst);
                    pass.store(false, Ordering::SeqCst);
                    SESSION.into()
                }
                ("POST", "authenticator") => r#""auth-1""#.into(),
                ("POST", "url") => {
                    clicked.store(false, Ordering::SeqCst);
                    pass.store(b.contains("/pass"), Ordering::SeqCst);
                    "null".into()
                }
                ("POST", "click") => {
                    clicked.store(true, Ordering::SeqCst);
                    "null".into()
                }
                ("GET", "url") if at_callback => r#""http://localhost:4001/callback""#.into(),
                ("GET", "url") => r#""http://localhost:4002/login""#.into(),
                ("POST", "elements") => {
                    if b.contains("#done") && at_callback {
                        el("done-1")
                    } else if !at_callback && (b.contains("#screen") || b.contains("#reg")) {
                        el("btn-1")
                    } else {
                        "[]".into()
                    }
                }
                _ => "null".into(),
            }
        }))
    }

    fn step(path: &str) -> StepSupply {
        StepSupply::Open(Box::new(plan(
            LoginTarget::get(&format!("http://localhost:4002{path}")).unwrap(),
        )))
    }

    fn launcher(fake: &Fake) -> impl FnMut() -> Result<(RunningE2e, DriverHandle), E2eError> + '_ {
        || {
            let running = E2eHarness::start(E2eConfig::new(
                PasskeyOperation::Registration,
                Browser::Chrome,
            ))?;
            Ok((running, fake.handle()))
        }
    }

    fn run(fake: &Fake, n: usize, supply: impl FnMut(usize, u32) -> StepSupply) -> ModuleRunRecord {
        run_modules(Browser::Chrome, n, &options(), T, launcher(fake), supply).unwrap()
    }

    #[test]
    fn every_module_reaches_callback_with_one_click_each() {
        let f = fake();
        let r = run(&f, 3, |_, s| {
            if s == 0 {
                step("/login")
            } else {
                StepSupply::Done
            }
        });
        assert_eq!(
            (r.expected(), r.executed(), r.reached(), r.failed()),
            (3, 3, 3, 0)
        );
        assert!(r.is_completed() && r.all_reached_without_failure());
        assert!(!r.evidence().counts_as_real_device() && !r.evidence().counts_as_safari());
        // モジュールごとに新しいセッションと新しい仮想 authenticator。
        let reqs = f.requests();
        let count = |needle: &str| reqs.iter().filter(|x| x.contains(needle)).count();
        assert_eq!(count("POST /session "), 3);
        assert_eq!(count("/webauthn/authenticator"), 3);
        assert_eq!(count("/click"), 3);
    }

    #[test]
    fn two_steps_count_both_clicks_and_a_passthrough_step_is_allowed_after_a_click() {
        let f = fake();
        let r = run(&f, 2, |i, s| match (i, s) {
            (_, 0) => step("/login"),
            (0, 1) => step("/login"),
            (1, 1) => step("/pass"),
            _ => StepSupply::Done,
        });
        assert_eq!(r.reached(), 2);
        assert!(
            r.to_string()
                .contains("module: 1 reached_callback steps=2 clicks=2")
        );
        assert!(
            r.to_string()
                .contains("module: 2 reached_callback steps=2 clicks=1")
        );
    }

    #[test]
    fn passthrough_without_any_click_is_not_a_success() {
        let f = fake();
        let r = run(&f, 1, |_, s| {
            if s == 0 {
                step("/pass")
            } else {
                StepSupply::Done
            }
        });
        assert_eq!(r.outcome(0), Some(ModuleOutcome::NoLoginPerformed));
        assert_eq!((r.reached(), r.failed()), (0, 1));
        assert!(!r.all_reached_without_failure());
    }

    #[test]
    fn one_failure_does_not_stop_the_rest() {
        let f = fake();
        let r = run(&f, 3, |i, s| match (i, s) {
            (1, 0) => StepSupply::Open(Box::new(plan(
                LoginTarget::get("http://example.com:80/").unwrap(),
            ))),
            (_, 0) => step("/login"),
            _ => StepSupply::Done,
        });
        assert_eq!((r.executed(), r.reached(), r.failed()), (3, 2, 1));
        assert_eq!(
            r.outcome(1),
            Some(ModuleOutcome::LoginFailed(LoginOutcome::PreflightRejected))
        );
        // 許可リスト外の URL ではブラウザへ移動の命令を送らない（送ったのは他の 2 件の移動だけ）。
        let navs = f
            .requests()
            .iter()
            .filter(|x| x.starts_with("POST ") && x.contains("/url "))
            .count();
        assert_eq!(navs, 2);
        assert!(!r.all_reached_without_failure());
    }

    #[test]
    fn steps_none_unavailable_and_over_limit_are_failures() {
        let f = fake();
        let r = run(&f, 3, |i, s| match (i, s) {
            (0, _) => StepSupply::Done,
            (1, _) => StepSupply::Unavailable,
            _ => step("/login"),
        });
        assert_eq!(r.outcome(0), Some(ModuleOutcome::NoSteps));
        assert_eq!(r.outcome(1), Some(ModuleOutcome::NextStepUnavailable));
        assert_eq!(r.outcome(2), Some(ModuleOutcome::StepLimitExceeded));
        assert_eq!(r.failed(), 3);
    }

    #[test]
    fn invalid_counts_are_rejected_before_any_launch() {
        let f = fake();
        for n in [0, MAX_MODULES + 1] {
            let launched = Cell::new(0);
            let res = run_modules(
                Browser::Chrome,
                n,
                &options(),
                T,
                || {
                    launched.set(launched.get() + 1);
                    Err(rejected())
                },
                |_, _| StepSupply::Done,
            );
            assert!(res.is_err());
            assert_eq!(launched.get(), 0);
        }
        assert!(f.requests().is_empty());
    }

    struct FailStop;

    impl E2eComponent for FailStop {
        fn kind(&self) -> E2eComponentKind {
            E2eComponentKind::BrowserDriver
        }
        fn browser(&self) -> Option<Browser> {
            Some(Browser::Chrome)
        }
        fn start(&mut self) -> Result<(), E2eError> {
            Ok(())
        }
        fn stop(&mut self) -> Result<(), E2eError> {
            Err(E2eError::new(
                E2eErrorKind::StopFailed,
                E2eComponentKind::BrowserDriver,
            ))
        }
    }

    #[test]
    fn launch_and_stop_failures_count_as_failures() {
        let f = fake();
        let n = Cell::new(0);
        let r = run_modules(
            Browser::Chrome,
            2,
            &options(),
            T,
            || {
                n.set(n.get() + 1);
                if n.get() == 1 {
                    return Err(E2eError::new(
                        E2eErrorKind::StartFailed,
                        E2eComponentKind::BrowserDriver,
                    ));
                }
                let running = E2eHarness::start(
                    E2eConfig::new(PasskeyOperation::Registration, Browser::Chrome)
                        .with(Box::new(FailStop)),
                )?;
                Ok((running, f.handle()))
            },
            |_, s| {
                if s == 0 {
                    step("/login")
                } else {
                    StepSupply::Done
                }
            },
        )
        .unwrap();
        assert_eq!(
            r.outcome(0),
            Some(ModuleOutcome::HarnessError(E2eErrorKind::StartFailed))
        );
        assert_eq!(
            r.outcome(1),
            Some(ModuleOutcome::HarnessError(E2eErrorKind::StopFailed))
        );
        assert_eq!(r.reached(), 0);
    }

    #[test]
    fn launched_browser_mismatch_is_a_harness_failure() {
        let f = fake();
        let r = run_modules(
            Browser::Chrome,
            1,
            &options(),
            T,
            || {
                let running = E2eHarness::start(E2eConfig::new(
                    PasskeyOperation::Registration,
                    Browser::Firefox,
                ))?;
                Ok((running, f.handle()))
            },
            |_, _| step("/login"),
        )
        .unwrap();
        assert_eq!(
            r.outcome(0),
            Some(ModuleOutcome::HarnessError(E2eErrorKind::BrowserMismatch))
        );
        assert_eq!((r.reached(), r.failed()), (0, 1));
    }

    #[test]
    fn record_shows_no_url_port_or_selector_and_incomplete_is_not_all_reached() {
        let f = fake();
        let r = run(&f, 1, |_, s| {
            if s == 0 {
                step("/login")
            } else {
                StepSupply::Done
            }
        });
        let text = r.to_string();
        for banned in [
            "localhost",
            "4001",
            "4002",
            "#screen",
            "#reg",
            "http",
            "abc-1",
        ] {
            assert!(!text.contains(banned), "{banned}");
        }
        assert!(text.contains("counts_as_real_device: false"));
        assert!(text.contains("counts_as_safari: false"));
        assert!(text.contains("target_kind: Fixture"));
        assert!(text.contains("all_reached_without_failure: true"));
        let mut partial = r.clone();
        partial.completed = false;
        assert!(!partial.all_reached_without_failure());
        let mut short = r;
        short.expected = 2;
        assert!(!short.all_reached_without_failure());
    }
}

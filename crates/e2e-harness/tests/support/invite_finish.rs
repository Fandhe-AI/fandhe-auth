//! 招待の登録の完了の模擬の台帳と、ブラウザで流す手順・記録（TASK-247 7/8。試験コードの中だけ）。
//!
//! 台帳が見るのは、届いた応答がこの受付の出した要求と対応するかだけ（state が未使用で一致し、
//! `clientDataJSON` の type・origin・challenge が期待どおりで、credential の ID と attestation の長さがある）。
//! WebAuthn の検証でも `LIFE-10` の完了の判定でもなく、ここが通っても `LIFE-10`・`LIFE-11` の合格に数えない（ACPT-7）。
//! HTTP の応答は `invite_host.rs` が書く。記録に URL・招待・state・challenge・credential の ID を出さない（SECR-11・SECR-23）。
#![allow(dead_code)]

use std::fmt::Write as _;
use std::io::Write as _;
use std::ops::Deref;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fandhe_auth_e2e_harness::{
    AuthenticatorKind, Browser, BrowserVersion, DriverHandle, InviteStartObservation,
    PasskeyOperation, RegisterFinishObservation, RunResult, RunningE2e, authenticate_once,
    post_invite_start_once, register_invited_once,
};
use fandhe_auth_secret::SecretString;
use serde_json::{Value, json};

use super::invite_host::{InviteHost, fresh_invite};
use super::passkey::{
    RecordSink, authentication_run_result, authenticator_options, registration_run_result,
};
use super::rand_hex;

/// 成立を数える回数（受け入れ条件の 3 回）。
pub const RUNS: usize = 3;

/// 台帳が期待する challenge。`Other` は陰性対照（出した値と違う値を期待する。AUDB-6）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Expect {
    Issued,
    Other,
}

enum Phase {
    Idle,
    Armed,
    Issued {
        state: SecretString,
        challenge: SecretString,
    },
    Used,
}

pub struct Ledger {
    expect: Expect,
    phase: Mutex<Phase>,
    issued: AtomicUsize,
    reached: AtomicUsize,
    accepted: AtomicUsize,
}

impl Ledger {
    pub fn new(expect: Expect) -> Arc<Self> {
        Arc::new(Self {
            expect,
            phase: Mutex::new(Phase::Idle),
            issued: AtomicUsize::new(0),
            reached: AtomicUsize::new(0),
            accepted: AtomicUsize::new(0),
        })
    }

    /// (options を出した回数, 完了が届いた回数, 完了を受理した回数)。
    pub fn counts(&self) -> (usize, usize, usize) {
        let get = |c: &AtomicUsize| c.load(Ordering::SeqCst);
        (get(&self.issued), get(&self.reached), get(&self.accepted))
    }

    /// 開始の受理で呼ぶ。1 つの台帳が受け付ける登録は 1 回だけ。
    pub fn arm(&self) {
        let mut phase = self.phase.lock().expect("lock");
        if matches!(*phase, Phase::Idle) {
            *phase = Phase::Armed;
        }
    }

    /// 開始の後の 1 回だけ、options の本文を返す。値は 64 桁の 16 進で、ページは base64url として読む。
    pub fn issue(&self) -> Option<String> {
        let mut phase = self.phase.lock().expect("lock");
        if !matches!(*phase, Phase::Armed) {
            return None;
        }
        let (state, challenge, user_id) = (rand_hex(32), rand_hex(32), rand_hex(32));
        let body = json!({ "state": state, "challenge": challenge, "userId": user_id }).to_string();
        let expected = match self.expect {
            Expect::Issued => challenge,
            Expect::Other => rand_hex(32),
        };
        *phase = Phase::Issued {
            state: SecretString::new(state),
            challenge: SecretString::new(expected),
        };
        self.issued.fetch_add(1, Ordering::SeqCst);
        Some(body)
    }

    /// 完了の照合。state が一致した時点で使用済みにする（以後の再使用は拒否）。
    pub fn finish(&self, body: &Value, origin: &str) -> bool {
        self.reached.fetch_add(1, Ordering::SeqCst);
        let text = |k: &str| body.get(k).and_then(Value::as_str);
        let mut phase = self.phase.lock().expect("lock");
        let Phase::Issued { state, challenge } = &*phase else {
            return false;
        };
        if text("state") != Some(state.expose()) {
            return false;
        }
        let client = text("clientDataJSON").and_then(|s| serde_json::from_str::<Value>(s).ok());
        let field = |k: &str| client.as_ref()?.get(k)?.as_str();
        let ok = field("type") == Some("webauthn.create")
            && field("origin") == Some(origin)
            && field("challenge") == Some(challenge.expose())
            && text("credentialId").is_some_and(|id| !id.is_empty())
            && body
                .get("attestationLen")
                .and_then(Value::as_u64)
                .is_some_and(|n| n > 0);
        *phase = Phase::Used;
        if ok {
            self.accepted.fetch_add(1, Ordering::SeqCst);
        }
        ok
    }
}

/// 1 回の観測。値は列挙と真偽だけ。
#[derive(Debug, Clone, Copy)]
pub struct RunOutcome {
    pub start: InviteStartObservation,
    pub registration: RunResult,
    /// `None` は観測なし（手順がエラーで、完了を送ったか分からない）。
    pub finish: Option<RegisterFinishObservation>,
    pub authentication: Option<RunResult>,
    /// (開始の受理, options, 完了の到達, 完了の受理)。
    pub counts: (usize, usize, usize, usize),
}

impl RunOutcome {
    /// 招待からの登録が成立し、作った passkey が使え、受付の件数が 1 回分か。
    pub fn established(&self) -> bool {
        self.start == InviteStartObservation::Accepted
            && self.registration == RunResult::Succeeded
            && self.finish == Some(RegisterFinishObservation::Accepted)
            && self.authentication == Some(RunResult::Succeeded)
            && self.counts == (1, 1, 1, 1)
    }
}

/// 試験の要約（標準出力へ `key: value`）。panic しても `completed: false` を `Drop` で残す。
pub struct FinishRecord {
    browser: Browser,
    version: BrowserVersion,
    expect: Expect,
    runs: Vec<RunOutcome>,
    completed: bool,
    emitted: bool,
}

impl FinishRecord {
    pub fn new(browser: Browser, expect: Expect) -> Self {
        Self {
            browser,
            version: BrowserVersion::Unknown,
            expect,
            runs: Vec::new(),
            completed: false,
            emitted: false,
        }
    }

    pub fn push(&mut self, version: BrowserVersion, run: RunOutcome) {
        self.version = version;
        self.runs.push(run);
    }

    pub fn established(&self) -> usize {
        self.runs.iter().filter(|r| r.established()).count()
    }

    pub fn render(&self) -> String {
        let ev = AuthenticatorKind::WebDriverVirtual.evidence();
        let control = match self.expect {
            Expect::Issued => "none",
            Expect::Other => "other_challenge",
        };
        let mut o = String::new();
        let _ = writeln!(o, "format: fandhe-auth-e2e-invite-finish-record/1");
        let _ = writeln!(o, "browser: {:?}", self.browser);
        let _ = writeln!(o, "browser_version_major: {}", self.version);
        let _ = writeln!(o, "evidence: {ev:?}");
        let _ = writeln!(o, "counts_as_real_device: {}", ev.counts_as_real_device());
        let _ = writeln!(o, "counts_as_safari: {}", ev.counts_as_safari());
        let _ = writeln!(o, "completion: simulated");
        let _ = writeln!(o, "webauthn_verification: none");
        let _ = writeln!(o, "control: {control}");
        let _ = writeln!(o, "runs: {}", self.runs.len());
        let _ = writeln!(o, "established: {}", self.established());
        for (i, r) in self.runs.iter().enumerate() {
            let auth = r
                .authentication
                .map_or_else(|| "not_run".to_string(), |a| a.to_string());
            let finish = r
                .finish
                .map_or_else(|| "not_observed".to_string(), |f| format!("{f:?}"));
            let _ = writeln!(
                o,
                "run_{}: start={:?} registration={} finish={finish} authentication={auth}",
                i + 1,
                r.start,
                r.registration
            );
        }
        let _ = writeln!(o, "completed: {}", self.completed);
        let _ = writeln!(
            o,
            "note: not a pass of LIFE-10 or LIFE-11; simulated completion without WebAuthn verification"
        );
        o
    }

    pub fn finish(&mut self) {
        self.completed = true;
        self.emit();
    }

    fn emit(&mut self) {
        self.emitted = true;
        let _ = write!(std::io::stdout().lock(), "\n{}", self.render());
    }
}

impl Drop for FinishRecord {
    fn drop(&mut self) {
        if !self.emitted {
            self.emit();
        }
    }
}

/// 新しいドライバのセッションを起動する手順（ブラウザごとに試験ファイルが渡す）。
pub type Start<H> = fn() -> (H, RunningE2e);

/// 新しい受付・セッション・仮想 authenticator・招待で 1 回流す。
fn run_once<H: Deref<Target = DriverHandle>>(
    start: Start<H>,
    browser: Browser,
    expect: Expect,
    record: &mut FinishRecord,
) {
    let (handle, running) = start();
    let mut sink = RecordSink::new(&handle, browser, PasskeyOperation::Registration);
    let ledger = Ledger::new(expect);
    let invite = fresh_invite();
    let known = invite.clone();
    let host = InviteHost::start_with_registration(
        Arc::new(move |v| v.expose() == known.expose()),
        Arc::clone(&ledger),
    );
    let origin = host.origin();
    let aid = handle
        .add_virtual_authenticator(&authenticator_options())
        .expect("authenticator");
    handle.navigate(&origin).expect("navigate");
    // ページ内の打ち切りの合計（20 秒）より長く、command timeout（30 秒）より短くする。
    handle
        .set_script_timeout(Duration::from_secs(25))
        .expect("timeout");

    let started = post_invite_start_once(&handle, &origin, Some(&invite)).expect("invite start");
    let invited = register_invited_once(&handle, &origin);
    let finish = invited.as_ref().ok().map(|o| o.finish());
    let result = invited.map(|o| o.registration().clone());
    let (registration, check_ok) = registration_run_result(&handle, &aid, &result);
    let accepted = finish == Some(RegisterFinishObservation::Accepted);
    let recorded = match registration {
        RunResult::Succeeded if !accepted => RunResult::CheckFailed,
        other => other,
    };
    sink.record(PasskeyOperation::Registration, recorded)
        .expect("record");

    let credential = result.as_ref().ok().and_then(|o| o.credential());
    let authentication = credential.filter(|_| check_ok && accepted).map(|cred| {
        let auth = authenticate_once(&handle, &origin, "localhost", cred);
        let (run, _) = authentication_run_result(&handle, &aid, &auth);
        sink.record(PasskeyOperation::Authentication, run)
            .expect("record");
        run
    });

    let (issued, reached, finished) = ledger.counts();
    let version = handle.browser_version().unwrap_or(BrowserVersion::Unknown);
    record.push(
        version,
        RunOutcome {
            start: started,
            registration,
            finish,
            authentication,
            counts: (host.accepted(), issued, reached, finished),
        },
    );
    running.stop().expect("stop");
    sink.finish().expect("record");
}

/// 3 回とも流して記録してから、成立 3 をまとめて判定する。再試行しない。
pub fn all_runs_establish<H: Deref<Target = DriverHandle>>(start: Start<H>, browser: Browser) {
    let mut record = FinishRecord::new(browser, Expect::Issued);
    for _ in 0..RUNS {
        run_once(start, browser, Expect::Issued, &mut record);
    }
    record.finish();
    assert_eq!(record.runs.len(), RUNS);
    assert_eq!(record.established(), RUNS, "see the record above");
}

/// 陰性対照（AUDB-6）: ブラウザの登録は成功しても、別の challenge を期待する受付では成立しない。
pub fn other_challenge_is_not_established<H: Deref<Target = DriverHandle>>(
    start: Start<H>,
    browser: Browser,
) {
    let mut record = FinishRecord::new(browser, Expect::Other);
    run_once(start, browser, Expect::Other, &mut record);
    record.finish();
    let run = record.runs[0];
    assert_eq!(run.start, InviteStartObservation::Accepted);
    assert_eq!(run.registration, RunResult::Succeeded);
    assert_eq!(run.finish, Some(RegisterFinishObservation::RegisterFailed));
    assert_eq!(run.counts, (1, 1, 1, 0));
    assert_eq!(record.established(), 0);
}

//! 適合性テストのログイン操作（`TASK-675` の 2/4・3/4）を確かめる試験用の画面と、ブラウザ共通の場面（シナリオ）。
//!
//! ここは試験用の fixture で、通常のログイン画面でも suite でもない。fixture での確認を、通常のログイン画面・suite での
//! 合格に数えない（`docs/harness/conformance-login.md` の 7 節）。結果は〔仮想〕で、実機・人の操作に数えない（ACPT-7・ACPT-8）。
//! 2 つの loopback の origin（port 違い）を持つ: 「suite 役」（開始・POST の送信元・callback）と「ログイン画面役」。
//! `code`・`state` は秘密値に見えない固定の試験値。`unsafe-*` は付けない。`form-action` は POST の送信元のページだけ、
//! ログイン画面役の origin へ広げる（試験用の fixture に限る。本番の画面の要求値ではない）。
#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use fandhe_auth_e2e_harness::{
    AllowedOrigins, Browser, CallbackMatcher, DriverHandle, E2eError, LoginAction, LoginOutcome,
    LoginPlan, LoginSelectors, LoginTarget, ModuleRunRecord, Protocol, RunningE2e, StepSupply,
    Transport, VirtualAuthenticatorOptions, login_once, run_modules,
};

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 4 * 1024;
const REQUEST_DEADLINE: Duration = Duration::from_secs(2);
const MAX_CONNECTIONS: usize = 64;

static ACTIVE: AtomicUsize = AtomicUsize::new(0);

struct Resp {
    status: &'static str,
    content_type: &'static str,
    csp_form_action: String,
    location: Option<String>,
    body: String,
}

fn page(body: &str, form_action: &str) -> Resp {
    Resp {
        status: "200 OK",
        content_type: "text/html; charset=utf-8",
        csp_form_action: form_action.to_owned(),
        location: None,
        body: body.to_owned(),
    }
}

fn script(body: &str) -> Resp {
    Resp {
        content_type: "text/javascript; charset=utf-8",
        ..page(body, "'self'")
    }
}

fn status(s: &'static str) -> Resp {
    Resp {
        status: s,
        ..page("", "'self'")
    }
}

const LOGIN_JS: &str = r#"
const cb = document.body.dataset.callback;
const rnd = (n) => crypto.getRandomValues(new Uint8Array(n));
document.getElementById('register').addEventListener('click', async () => {
    try {
        await navigator.credentials.create({ publicKey: {
            rp: { id: 'localhost', name: 'fixture' },
            user: { id: rnd(16), name: 'fixture-user', displayName: 'fixture-user' },
            challenge: rnd(32),
            pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
            authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
            attestation: 'none',
            timeout: 60000
        }});
        location.assign(cb);
    } catch (e) { document.title = 'failed'; }
});
document.getElementById('reauthenticate').addEventListener('click', async () => {
    try {
        await navigator.credentials.get({ publicKey: {
            rpId: 'localhost', challenge: rnd(32), userVerification: 'required', timeout: 60000
        }});
        location.assign(cb);
    } catch (e) { document.title = 'failed'; }
});
"#;

const CALLBACK_JS: &str = r#"
const p = document.createElement('p');
p.id = 'done';
p.textContent = 'done';
document.body.appendChild(p);
"#;

#[derive(Clone, Copy)]
enum Role {
    Suite,
    Login,
}

/// 2 つの origin。`Drop` で止める。
pub struct ConformanceFixture {
    suite_port: u16,
    login_port: u16,
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

impl ConformanceFixture {
    pub fn start() -> Self {
        let bind = || TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        let (sl, ll) = (bind(), bind());
        let suite_port = sl.local_addr().unwrap().port();
        let login_port = ll.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let mut threads = Vec::new();
        for (listener, role, port) in [(sl, Role::Suite, suite_port), (ll, Role::Login, login_port)]
        {
            let flag = Arc::clone(&stop);
            threads.push(std::thread::spawn(move || {
                for conn in listener.incoming() {
                    if flag.load(Ordering::SeqCst) {
                        break;
                    }
                    if let Ok(s) = conn {
                        if ACTIVE.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
                            ACTIVE.fetch_sub(1, Ordering::SeqCst);
                            continue;
                        }
                        std::thread::spawn(move || {
                            serve(s, role, port, suite_port, login_port);
                            ACTIVE.fetch_sub(1, Ordering::SeqCst);
                        });
                    }
                }
            }));
        }
        Self {
            suite_port,
            login_port,
            stop,
            threads,
        }
    }

    pub fn suite_origin(&self) -> String {
        format!("http://localhost:{}", self.suite_port)
    }

    pub fn login_origin(&self) -> String {
        format!("http://localhost:{}", self.login_port)
    }
}

impl Drop for ConformanceFixture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        for p in [self.suite_port, self.login_port] {
            let _ = TcpStream::connect(SocketAddr::from((Ipv4Addr::LOCALHOST, p)));
        }
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

fn route(role: Role, method: &str, path: &str, suite_port: u16, login_port: u16) -> Resp {
    let path = path.split(['?', '#']).next().unwrap_or("");
    let login_origin = format!("http://localhost:{login_port}");
    match (role, method, path) {
        (Role::Suite, "GET", "/start") => Resp {
            status: "302 Found",
            location: Some(format!("{login_origin}/login")),
            ..page("", "'self'")
        },
        // 押さずに callback へ進む開始点（ログイン済みの扱いの形）。
        (Role::Suite, "GET", "/pass") => Resp {
            status: "302 Found",
            location: Some("/callback?code=fixture-code&state=fixture-state".to_owned()),
            ..page("", "'self'")
        },
        (Role::Suite, "GET", "/post-source") => page(
            "<!doctype html><html><head><meta charset=\"utf-8\"><title>src</title></head><body>src</body></html>",
            &format!("'self' {login_origin}"),
        ),
        (Role::Suite, "GET", "/callback") => page(
            "<!doctype html><html><head><meta charset=\"utf-8\"><title>cb</title></head><body><script src=\"/callback.js\"></script></body></html>",
            "'self'",
        ),
        (Role::Suite, "GET", "/callback.js") => script(CALLBACK_JS),
        (Role::Login, "GET" | "POST", "/login") => page(
            &format!(
                "<!doctype html><html><head><meta charset=\"utf-8\"><title>login</title></head><body data-callback=\"http://localhost:{suite_port}/callback?code=fixture-code&amp;state=fixture-state\"><main id=\"login-screen\"><button id=\"register\" type=\"button\">register</button><button id=\"reauthenticate\" type=\"button\">sign in</button></main><script src=\"/login.js\"></script></body></html>"
            ),
            "'self'",
        ),
        (Role::Login, "GET", "/login.js") => script(LOGIN_JS),
        (_, "GET" | "POST", _) => status("404 Not Found"),
        _ => status("405 Method Not Allowed"),
    }
}

fn serve(mut s: TcpStream, role: Role, port: u16, suite_port: u16, login_port: u16) {
    let deadline = Instant::now() + REQUEST_DEADLINE;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    let end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let Some(left) = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
        else {
            return;
        };
        let _ = s.set_read_timeout(Some(left));
        if buf.len() >= MAX_HEADER_BYTES {
            return;
        }
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let head = String::from_utf8_lossy(&buf[..end]).into_owned();
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let (method, path) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let hosts: Vec<&str> = lines
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim().eq_ignore_ascii_case("host").then(|| v.trim())
        })
        .collect();
    // 本文は上限まで読み捨てる（POST を受けた直後に閉じて接続を壊さない）。
    let content_length = head
        .split("\r\n")
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())
        })
        .flatten()
        .unwrap_or(0)
        .min(MAX_BODY_BYTES);
    let mut have = buf.len() - (end + 4);
    while have < content_length {
        let Some(left) = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
        else {
            break;
        };
        let _ = s.set_read_timeout(Some(left));
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => have += n,
        }
    }
    let resp = if hosts.as_slice() != [format!("localhost:{port}").as_str()] {
        status("400 Bad Request")
    } else {
        route(role, method, path, suite_port, login_port)
    };
    let loc = resp
        .location
        .as_ref()
        .map(|l| format!("Location: {l}\r\n"))
        .unwrap_or_default();
    let out = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nCache-Control: no-store\r\n{loc}Content-Security-Policy: default-src 'none'; script-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action {}\r\nX-Frame-Options: DENY\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        resp.status,
        resp.content_type,
        resp.csp_form_action,
        resp.body.len(),
        resp.body
    );
    let _ = s.write_all(out.as_bytes());
}

fn plan(fx: &ConformanceFixture, target: LoginTarget, action: LoginAction) -> LoginPlan {
    let allowed = AllowedOrigins::new(&[&fx.suite_origin(), &fx.login_origin()]).expect("allowed");
    let selectors =
        LoginSelectors::new("#login-screen", Some("#register"), Some("#reauthenticate"))
            .expect("selectors");
    let callback =
        CallbackMatcher::new(&fx.suite_origin(), "/callback", "#done").expect("callback");
    LoginPlan::new(allowed, target, selectors, action, callback).expect("plan")
}

/// ブラウザ共通の場面。fixture での確認で、suite・通常のログイン画面での合格ではない。
/// (a) GET で開いて登録 → callback、(b) 同じセッションで再認証 → callback、(c) POST の送信元のページから送って callback、
/// (d) 許可リストの外の URL は何も送らずに拒否。
pub fn run_fixture_scenarios(handle: &DriverHandle) {
    let fx = ConformanceFixture::start();
    handle
        .add_virtual_authenticator(&VirtualAuthenticatorOptions {
            protocol: Protocol::Ctap2,
            transport: Transport::Internal,
            has_resident_key: true,
            has_user_verification: true,
            is_user_verified: true,
        })
        .expect("authenticator");
    let t = Duration::from_secs(30);
    let start = format!("{}/start", fx.suite_origin());

    let out = login_once(
        handle,
        &plan(
            &fx,
            LoginTarget::get(&start).unwrap(),
            LoginAction::Register,
        ),
        t,
    )
    .expect("register");
    assert_eq!(out, LoginOutcome::ReachedCallback, "(a) register");
    assert!(!out.evidence().counts_as_real_device());
    assert!(!out.evidence().counts_as_safari());

    let out = login_once(
        handle,
        &plan(
            &fx,
            LoginTarget::get(&start).unwrap(),
            LoginAction::Reauthenticate,
        ),
        t,
    )
    .expect("reauthenticate");
    assert_eq!(out, LoginOutcome::ReachedCallback, "(b) reauthenticate");

    let post = LoginTarget::post(
        &format!("{}/post-source", fx.suite_origin()),
        &format!("{}/login", fx.login_origin()),
        &[("ticket", "fixture-ticket")],
    )
    .unwrap();
    let out = login_once(handle, &plan(&fx, post, LoginAction::Reauthenticate), t).expect("post");
    assert_eq!(out, LoginOutcome::ReachedCallback, "(c) post");

    let outside = LoginTarget::get("http://example.invalid:80/").unwrap();
    let out = login_once(handle, &plan(&fx, outside, LoginAction::Register), t).expect("outside");
    assert_eq!(out, LoginOutcome::PreflightRejected, "(d) outside");
}

/// fixture に流すモジュール数。試験側の値で、suite のモジュール数ではない。
pub const FIXTURE_MODULES: usize = 30;

/// モジュールごとの形（4 種を順に混ぜる。配分は試験の都合の値）。
/// 0: GET で登録、1: 登録の後に 2 つ目の URL で再認証、2: 登録の後に押さずに callback へ進む URL、3: POST の送信元から送って登録。
fn fixture_step(fx: &ConformanceFixture, module: usize, step: u32) -> StepSupply {
    let start = format!("{}/start", fx.suite_origin());
    let get = |u: &str, a| StepSupply::Open(Box::new(plan(fx, LoginTarget::get(u).unwrap(), a)));
    match (module % 4, step) {
        (0..=2, 0) => get(&start, LoginAction::Register),
        (1, 1) => get(&start, LoginAction::Reauthenticate),
        (2, 1) => get(
            &format!("{}/pass", fx.suite_origin()),
            LoginAction::Register,
        ),
        (3, 0) => {
            let post = LoginTarget::post(
                &format!("{}/post-source", fx.suite_origin()),
                &format!("{}/login", fx.login_origin()),
                &[("ticket", "fixture-ticket")],
            )
            .unwrap();
            StepSupply::Open(Box::new(plan(fx, post, LoginAction::Register)))
        }
        _ => StepSupply::Done,
    }
}

/// fixture へ `FIXTURE_MODULES` 件を流し、記録を返す。`launch` はモジュールごとに新しいブラウザを起動する。
/// fixture での確認で、suite での合格ではない。
pub fn run_fixture_modules<L>(browser: Browser, launch: L) -> ModuleRunRecord
where
    L: FnMut() -> Result<(RunningE2e, DriverHandle), E2eError>,
{
    let fx = ConformanceFixture::start();
    let options = VirtualAuthenticatorOptions {
        protocol: Protocol::Ctap2,
        transport: Transport::Internal,
        has_resident_key: true,
        has_user_verification: true,
        is_user_verified: true,
    };
    run_modules(
        browser,
        FIXTURE_MODULES,
        &options,
        Duration::from_secs(30),
        launch,
        |m, s| fixture_step(&fx, m, s),
    )
    .expect("run modules")
}

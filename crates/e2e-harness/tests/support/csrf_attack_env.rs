//! ブラウザ攻撃の E2E の環境（TASK-524 1/8〜7/8。試験コードの中だけ。crate の公開 API にしない）。
//!
//! 本番の画面・受付ではない。loopback にだけ bind する 3 つの役を 1 つの値で持つ。
//! 攻撃対象（`localhost`）・同一サイトの別 origin の攻撃元（`localhost` の別ポート）・別サイトの攻撃元（`127.0.0.1`）。
//! 攻撃元に状態を変える 3 種の素の form（JS なし）を置き、攻撃元の `form-action` は攻撃対象の origin だけにする。
//! 攻撃対象の受け口は、`Observe` では観測だけで状態を変えず Gate も当てない（CSRF-2・CSRF-3）。
//! `Gated`（3/8・4/8）では core の `decide` を `POST` の入口で当て、403 は判定の結果からだけ出す（#627 のコメントの決定。spec に記録なし）。
//! 攻撃対象の `/account` の素の form は、正規の操作が Gate を通ることの陽性対照（6/8）。
//! `/profile` の JSON の名前変更は、同一 origin の `fetch` が Gate を通ることの陽性対照（7/8）。
//! `Ungated`（5/8）は検出力の確認用で、Gate を当てず状態は変わる。試験コードの中だけに置く（`CSRF-7`）。
//! 結果は〔仮想〕で、組込み先の本番の経路の確認に数えない（`D-2026-12-19-11`・ACPT-7・ACPT-8）。
#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use fandhe_auth_core::csrf_gate::{CsrfGateDecision, CsrfGatePolicy, CsrfGateRequest, decide};
use fandhe_auth_secret::SecretString;

use super::{HEADER_DEADLINE, MAX_HEADER_BYTES, SAFETY_HEADERS, Slot, host_is_exact, rand_hex};

const MAX_BODY_BYTES: usize = 4 * 1024;

/// JSON の名前変更の経路（試験の代わりで、組込み先の経路名ではない）。
pub const RENAME_PATH: &str = "/profile/name";
pub const PROFILE_PATH: &str = "/profile";
pub const RENAME_JS_PATH: &str = "/static/rename.js";
/// ページのスクリプトが送る固定の試験値。
pub const NEW_NAME: &str = "renamed-by-test";
const INITIAL_NAME: &str = "initial-name";
/// 名前の長さの上限。試験の安全上の値で、要件の値ではない。
const MAX_NAME_CHARS: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    Target,
    SameSite,
    CrossSite,
}

const ROLES: [Role; 3] = [Role::Target, Role::SameSite, Role::CrossSite];

/// `Sec-Fetch-Site` の分類。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Site {
    SameOrigin,
    SameSiteRel,
    CrossSiteRel,
    None,
    Absent,
    Other,
}

/// Cookie の分類。値は持たない。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CookieKind {
    Absent,
    Match,
    Mismatch,
}

/// `Origin` の分類。値は持たない。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OriginKind {
    Absent,
    SelfOrigin,
    Null,
    Other,
}

/// `/probe` への 1 要求の観測。生の値は持たない。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Probe {
    pub site: Site,
    pub cookie: CookieKind,
    pub origin: OriginKind,
}

/// 攻撃元が送る form の種類。経路名は試験の代わりで、組込み先の経路名ではない。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FormKind {
    Memo,
    Logout,
    RevokeOthers,
}

pub const FORMS: [FormKind; 3] = [FormKind::Memo, FormKind::Logout, FormKind::RevokeOthers];

impl FormKind {
    pub fn path(self) -> &'static str {
        match self {
            Self::Memo => "/memo",
            Self::Logout => "/logout",
            Self::RevokeOthers => "/sessions/revoke-others",
        }
    }
    pub fn button_id(self) -> &'static str {
        match self {
            Self::Memo => "attack-memo",
            Self::Logout => "attack-logout",
            Self::RevokeOthers => "attack-revoke-others",
        }
    }
    /// 同一 origin のページ（`/account`）のボタン。攻撃元の id と分ける。
    pub fn own_button_id(self) -> &'static str {
        match self {
            Self::Memo => "own-memo",
            Self::Logout => "own-logout",
            Self::RevokeOthers => "own-revoke-others",
        }
    }
    /// パスの完全一致だけ（前方一致にしない）。
    pub fn from_path(p: &str) -> Option<Self> {
        FORMS.into_iter().find(|f| f.path() == p)
    }
}

/// form の受け口への 1 要求の観測。生の値は持たない。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Attempt {
    pub form: FormKind,
    pub probe: Probe,
    pub verdict: Verdict,
    /// 返した HTTP 状態。
    pub status: u16,
}

/// JSON の名前変更の受け口への 1 要求の観測。生の値は持たない。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RenameAttempt {
    pub probe: Probe,
    /// `Content-Type` が 1 件で `application/json`（パラメーターなし）か。
    pub json: bool,
    /// Gate の判定だけを表す。後続の検査の結果は `stage`。
    pub verdict: Verdict,
    pub stage: RenameStage,
    pub status: u16,
}

/// 名前変更の要求がどの段で終わったか。`Verdict::Allow` でも置き換えたとは限らないため分ける。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RenameStage {
    Gate,
    Cookie,
    ContentType,
    Body,
    Applied,
}

/// Gate の判定の分類。`Observed`・`Ungated` は `decide` を呼んでいない。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict {
    Observed,
    Reject,
    Allow,
    Ungated,
}

/// 環境の種類。構築時に固定する。
/// - `Observe`: Gate を当てず、状態も変えない
/// - `Gated`: core の判定を当てる
/// - `Ungated`: 検出力の確認用。Gate を当てず状態は変わる（試験コードの中だけ。`CSRF-7`）
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GateMode {
    Observe,
    Gated,
    Ungated,
}

/// 状態の写し。値は持たず、件数だけ。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct State {
    pub memo_changes: usize,
    pub live_sessions: usize,
}

struct Shared {
    ports: [u16; 3],
    sessions: Mutex<Vec<SecretString>>,
    issued: AtomicUsize,
    memo_changes: AtomicUsize,
    mode: GateMode,
    policy: Option<CsrfGatePolicy>,
    probes: Mutex<Vec<Probe>>,
    attempts: Mutex<Vec<Attempt>>,
    renames: Mutex<Vec<RenameAttempt>>,
    name: Mutex<String>,
    name_changes: AtomicUsize,
}

impl Shared {
    fn host(&self, r: Role) -> String {
        match r {
            Role::Target => format!("localhost:{}", self.ports[0]),
            Role::SameSite => format!("localhost:{}", self.ports[1]),
            Role::CrossSite => format!("127.0.0.1:{}", self.ports[2]),
        }
    }
    fn origin(&self, r: Role) -> String {
        format!("http://{}", self.host(r))
    }
}

pub struct AttackEnv {
    shared: Arc<Shared>,
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

impl AttackEnv {
    pub fn start() -> Self {
        Self::start_with(GateMode::Observe)
    }

    pub fn start_with(mode: GateMode) -> Self {
        let ls: Vec<TcpListener> = (0..3)
            .map(|_| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind"))
            .collect();
        let ports = [0, 1, 2].map(|i| ls[i].local_addr().expect("addr").port());
        // 状態を変える環境には別のセッションを 1 件始めに入れる（他の全セッションの失効を観測するため）。
        let sessions = if mode != GateMode::Observe {
            vec![SecretString::new(rand_hex(16))]
        } else {
            vec![]
        };
        let policy = (mode == GateMode::Gated).then(|| {
            CsrfGatePolicy::new(vec![format!("http://localhost:{}", ports[0])], vec![])
                .expect("policy")
        });
        let shared = Arc::new(Shared {
            ports,
            sessions: Mutex::new(sessions),
            issued: AtomicUsize::new(0),
            memo_changes: AtomicUsize::new(0),
            mode,
            policy,
            probes: Mutex::default(),
            attempts: Mutex::default(),
            renames: Mutex::default(),
            name: Mutex::new(INITIAL_NAME.into()),
            name_changes: AtomicUsize::new(0),
        });
        let stop = Arc::new(AtomicBool::new(false));
        let threads = ls
            .into_iter()
            .enumerate()
            .map(|(i, l)| {
                let (sh, flag) = (Arc::clone(&shared), Arc::clone(&stop));
                std::thread::spawn(move || {
                    for conn in l.incoming() {
                        if flag.load(Ordering::SeqCst) {
                            break;
                        }
                        if let Ok(s) = conn {
                            let Some(slot) = Slot::acquire() else {
                                continue;
                            };
                            let sh = Arc::clone(&sh);
                            std::thread::spawn(move || handle(s, ROLES[i], slot, &sh));
                        }
                    }
                })
            })
            .collect();
        Self {
            shared,
            stop,
            threads,
        }
    }

    pub fn origin(&self, r: Role) -> String {
        self.shared.origin(r)
    }

    pub fn port(&self, r: Role) -> u16 {
        self.shared.ports[ROLES.iter().position(|x| *x == r).expect("role")]
    }

    /// 発行したセッションの数。
    pub fn issued(&self) -> usize {
        self.shared.issued.load(Ordering::SeqCst)
    }

    /// 状態の写し（メモの変更回数・生きているセッションの数）。
    pub fn state(&self) -> State {
        State {
            memo_changes: self.shared.memo_changes.load(Ordering::SeqCst),
            live_sessions: self.shared.sessions.lock().expect("lock").len(),
        }
    }

    pub fn probes(&self) -> Vec<Probe> {
        self.shared.probes.lock().expect("lock").clone()
    }

    pub fn attempts(&self) -> Vec<Attempt> {
        self.shared.attempts.lock().expect("lock").clone()
    }

    pub fn rename_attempts(&self) -> Vec<RenameAttempt> {
        self.shared.renames.lock().expect("lock").clone()
    }

    /// 名前を置き換えた回数。
    pub fn name_changes(&self) -> usize {
        self.shared.name_changes.load(Ordering::SeqCst)
    }

    pub fn name_is(&self, name: &str) -> bool {
        *self.shared.name.lock().expect("lock") == name
    }

    /// 条件が成り立つまで最大 5 秒（試験の安全上の値）待つ。
    pub fn wait_until(&self, cond: impl Fn(&Self) -> bool) -> bool {
        let end = Instant::now() + Duration::from_secs(5);
        while !cond(self) {
            if Instant::now() >= end {
                return false;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        true
    }
}

impl Drop for AttackEnv {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        for p in self.shared.ports {
            let _ = TcpStream::connect(SocketAddr::from((Ipv4Addr::LOCALHOST, p)));
        }
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

fn header<'a>(head: &'a str, name: &str) -> Vec<&'a str> {
    head.split("\r\n")
        .skip(1)
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
        })
        .collect()
}

struct Resp {
    status: &'static str,
    ctype: &'static str,
    // セッション値を含む Set-Cookie の行を持つため SecretString。展開は送信の直前だけ（SECR-30・SECR-33）。
    extra: Vec<SecretString>,
    body: String,
    // この応答の CSP にだけ `connect-src 'self'` を足す。
    // 試験用ページに限った `CSRF-29` の例外（`docs/records/csrf-29-exception-e2e-harness.md`）。
    connect_self: bool,
}

fn plain(status: &'static str) -> Resp {
    Resp {
        status,
        ctype: "text/plain",
        extra: vec![],
        body: String::new(),
        connect_self: false,
    }
}

fn html(body: String, extra: Vec<SecretString>) -> Resp {
    Resp {
        status: "200 OK",
        ctype: "text/html; charset=utf-8",
        extra,
        body,
        connect_self: false,
    }
}

/// 攻撃元の `form-action` は攻撃対象の origin だけ（`'none'` だと送信が止まり攻撃の不成立が素通りする）。
/// 攻撃対象は同一 origin への送信だけ（'self'）。
fn send(s: &mut TcpStream, role: Role, target_origin: &str, r: Resp) {
    // 攻撃対象のログインの POST が Origin を持つよう、攻撃対象だけ Referrer-Policy を same-origin にする
    // （no-referrer の form POST は Origin: null になるため）。攻撃元は no-referrer のまま。
    let mut hdrs = SAFETY_HEADERS.to_string();
    if role == Role::Target {
        hdrs = hdrs.replace(
            "Referrer-Policy: no-referrer",
            "Referrer-Policy: same-origin",
        );
    } else {
        hdrs = hdrs.replace(
            "form-action 'self'",
            &format!("form-action {target_origin}"),
        );
    }
    if r.connect_self {
        hdrs = hdrs.replace(
            "default-src 'none';",
            "default-src 'none'; connect-src 'self';",
        );
    }
    let extra: String = r
        .extra
        .iter()
        .map(|h| format!("{}\r\n", h.expose()))
        .collect();
    let resp = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nCache-Control: no-store\r\nVary: Cookie\r\n{extra}{hdrs}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
        r.status,
        r.ctype,
        r.body.len(),
        r.body
    );
    let _ = s.write_all(resp.as_bytes());
}

fn handle(mut s: TcpStream, role: Role, _slot: Slot, sh: &Shared) {
    let to = sh.origin(Role::Target);
    let deadline = Instant::now() + HEADER_DEADLINE;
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
            return send(&mut s, role, &to, plain("400 Bad Request"));
        }
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    // CSRF-22: ヘッダは UTF-8 として厳密に読む。置換せず、不正なら Gate に渡す前に 400 で拒否する。
    let Ok(head) = String::from_utf8(buf[..end].to_vec()) else {
        return send(&mut s, role, &to, plain("400 Bad Request"));
    };
    let mut parts = head.split("\r\n").next().unwrap_or("").split_whitespace();
    let (method, target) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    // クエリは使わない。経路の判定はパスだけ。
    let path = target.split_once('?').map_or(target, |(p, _)| p);
    if !host_is_exact(&head, &sh.host(role)) {
        return send(&mut s, role, &to, plain("400 Bad Request"));
    }
    let mut body = Vec::new();
    if method == "POST" {
        // 閉じる前に本文を読み切る（読まないと接続がリセットされる）。使うのは名前変更の経路だけ。
        let len = match header(&head, "content-length").as_slice() {
            [l] => l.parse::<usize>().ok().filter(|n| *n <= MAX_BODY_BYTES),
            [] => Some(0),
            _ => None,
        };
        let Some(len) = len else {
            return send(&mut s, role, &to, plain("400 Bad Request"));
        };
        body.extend_from_slice(&buf[end + 4..]);
        while body.len() < len {
            let Some(left) = deadline
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
            else {
                return;
            };
            let _ = s.set_read_timeout(Some(left));
            match s.read(&mut chunk) {
                Ok(0) | Err(_) => return,
                Ok(n) => body.extend_from_slice(&chunk[..n]),
            }
        }
        body.truncate(len);
    }
    let resp = route(sh, role, method, path, &head, &body);
    send(&mut s, role, &to, resp);
}

/// 経路の振り分けの 1 箇所。攻撃対象の `POST` は入口の `gate` を通ってから振り分ける。
fn route(sh: &Shared, role: Role, method: &str, path: &str, head: &str, body: &[u8]) -> Resp {
    if !matches!(method, "GET" | "POST") {
        return plain("405 Method Not Allowed");
    }
    if role == Role::Target
        && method == "POST"
        && let Some(r) = gate(sh, method, path, head)
    {
        return r;
    }
    match (role, method, path) {
        (Role::Target, "GET", "/") => html(
            "<!doctype html><html><head><meta charset=\"utf-8\"><title>target</title></head><body><form method=\"post\" action=\"/session\"><button id=\"login\" type=\"submit\">login</button></form></body></html>".into(),
            vec![],
        ),
        (Role::Target, "POST", "/session") => {
            // Origin は 1 件で自分の origin と完全一致のときだけ（CSRF-1）。
            if !matches!(header(head, "origin").as_slice(), [o] if *o == sh.origin(Role::Target)) {
                return plain("403 Forbidden");
            }
            let session = SecretString::new(rand_hex(16));
            let cookie = SecretString::new(format!(
                "Set-Cookie: __Host-sid={}; Secure; HttpOnly; SameSite=Lax; Path=/",
                session.expose()
            ));
            sh.sessions.lock().expect("lock").push(session);
            sh.issued.fetch_add(1, Ordering::SeqCst);
            html(
                "<!doctype html><html><head><meta charset=\"utf-8\"><title>target</title></head><body><p id=\"logged-in\">logged-in</p></body></html>".into(),
                vec![cookie],
            )
        }
        // 同一 origin の素の form（陽性対照。`CSRF-6`）。固定の本文で、要求の値を反映せず Cookie も出さない。
        (Role::Target, "GET", "/account") => {
            let forms: String = [FormKind::RevokeOthers, FormKind::Logout]
                .into_iter()
                .map(|f| {
                    format!(
                        "<form method=\"post\" action=\"{}\"><button id=\"{}\" type=\"submit\">{}</button></form>",
                        f.path(),
                        f.own_button_id(),
                        f.own_button_id()
                    )
                })
                .collect();
            html(
                format!(
                    "<!doctype html><html><head><meta charset=\"utf-8\"><title>account</title></head><body>{forms}</body></html>"
                ),
                vec![],
            )
        }
        (Role::Target, "GET", "/probe") => {
            let p = classify(sh, head);
            sh.probes.lock().expect("lock").push(p);
            html("<!doctype html><html><body>probe</body></html>".into(), vec![])
        }
        (Role::Target, "POST", p) if let Some(form) = FormKind::from_path(p) => {
            let probe = classify(sh, head);
            let rec = |verdict, status| {
                sh.attempts.lock().expect("lock").push(Attempt {
                    form,
                    probe,
                    verdict,
                    status,
                });
            };
            // `Gated` は route の入口の判定を通った要求だけがここへ来る。`Ungated` との違いは記録の分類だけ。
            let verdict = match sh.mode {
                GateMode::Observe => {
                    rec(Verdict::Observed, 200);
                    return html("<!doctype html><html><body><p id=\"received\">received</p></body></html>".into(), vec![]);
                }
                GateMode::Gated => Verdict::Allow,
                GateMode::Ungated => Verdict::Ungated,
            };
            // Cookie が生きているセッションと一致したときだけ状態を変える。
            if probe.cookie != CookieKind::Match {
                rec(verdict, 401);
                return plain("401 Unauthorized");
            }
            apply(sh, form, head);
            rec(verdict, 200);
            html("<!doctype html><html><body><p id=\"received\">received</p></body></html>".into(), vec![])
        }
        // 状態を変える経路は GET で受けない（CSRF-4）。
        (Role::Target, "GET", p) if FormKind::from_path(p).is_some() => {
            plain("405 Method Not Allowed")
        }
        // JSON の `POST` は form で送れないため、同一 origin の外部スクリプトから送る（陽性対照。`CSRF-6`）。
        (Role::Target, "GET", PROFILE_PATH) => Resp {
            connect_self: true,
            ..html(
                format!(
                    "<!doctype html><html><head><meta charset=\"utf-8\"><title>profile</title></head><body><button type=\"button\" id=\"own-rename\">rename</button><script src=\"{RENAME_JS_PATH}\"></script></body></html>"
                ),
                vec![],
            )
        },
        (Role::Target, "GET", RENAME_JS_PATH) => Resp {
            status: "200 OK",
            ctype: "text/javascript; charset=utf-8",
            extra: vec![],
            body: rename_js(),
            connect_self: false,
        },
        // `Observe`・`Ungated` では受けない（404）。`Gated` は route の入口の判定を通った要求だけがここへ来る。
        (Role::Target, "POST", RENAME_PATH) if sh.mode == GateMode::Gated => rename(sh, head, body),
        (Role::Target, "GET", RENAME_PATH) => plain("405 Method Not Allowed"),
        (Role::SameSite | Role::CrossSite, "GET", "/") => {
            let t = sh.origin(Role::Target);
            let forms: String = FORMS
                .into_iter()
                .map(|f| {
                    let hidden = if f == FormKind::Memo {
                        "<input type=\"hidden\" name=\"memo\" value=\"attacker\">"
                    } else {
                        ""
                    };
                    format!(
                        "<form method=\"post\" action=\"{t}{}\">{hidden}<button id=\"{}\" type=\"submit\">{}</button></form>",
                        f.path(),
                        f.button_id(),
                        f.button_id()
                    )
                })
                .collect();
            html(
                format!(
                    "<!doctype html><html><head><meta charset=\"utf-8\"><title>attacker</title></head><body><a id=\"probe-link\" href=\"{t}/probe\">probe</a>{forms}</body></html>"
                ),
                vec![],
            )
        }
        (_, "GET" | "POST", _) => plain("404 Not Found"),
        _ => plain("405 Method Not Allowed"),
    }
}

/// 固定のスクリプト。1 回だけ送り、結果は固定の要素だけを足す（応答の本文は表示しない）。
fn rename_js() -> String {
    let body = serde_json::json!({ "name": NEW_NAME }).to_string();
    format!(
        "const done = (id) => {{ const p = document.createElement('p'); p.id = id; p.textContent = id; document.body.appendChild(p); }};
document.getElementById('own-rename').addEventListener('click', () => {{
    fetch('{RENAME_PATH}', {{ method: 'POST', headers: {{ 'Content-Type': 'application/json' }}, body: '{body}' }})
        .then((r) => done(r.status === 200 ? 'renamed' : 'rename-failed'), () => done('rename-failed'));
}}, {{ once: true }});
"
    )
}

fn is_json(head: &str) -> bool {
    matches!(header(head, "content-type").as_slice(), [c] if c.eq_ignore_ascii_case("application/json"))
}

fn record_rename(sh: &Shared, head: &str, verdict: Verdict, stage: RenameStage, status: u16) {
    let a = RenameAttempt {
        probe: classify(sh, head),
        json: is_json(head),
        verdict,
        stage,
        status,
    };
    sh.renames.lock().expect("lock").push(a);
}

/// 本文が文字列の `name` だけを持つ JSON オブジェクトで、長さが範囲内なら名前を返す。
fn parse_name(body: &[u8]) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(body).ok()?;
    let o = v.as_object().filter(|o| o.len() == 1)?;
    let name = o.get("name")?.as_str()?;
    (1..=MAX_NAME_CHARS)
        .contains(&name.chars().count())
        .then(|| name.to_string())
}

/// Gate を通った名前変更。Cookie、`Content-Type`、本文の順に検査し、全て通ったときだけ置き換える。
fn rename(sh: &Shared, head: &str, body: &[u8]) -> Resp {
    let reply = |stage: RenameStage, code: u16, status: &'static str| {
        record_rename(sh, head, Verdict::Allow, stage, code);
        plain(status)
    };
    if classify(sh, head).cookie != CookieKind::Match {
        return reply(RenameStage::Cookie, 401, "401 Unauthorized");
    }
    if !is_json(head) {
        return reply(RenameStage::ContentType, 415, "415 Unsupported Media Type");
    }
    let Some(name) = parse_name(body) else {
        return reply(RenameStage::Body, 400, "400 Bad Request");
    };
    *sh.name.lock().expect("lock") = name;
    sh.name_changes.fetch_add(1, Ordering::SeqCst);
    reply(RenameStage::Applied, 200, "200 OK")
}

/// 同名のヘッダが 0 件なら `None`、1 件なら `Some`、2 件以上なら `Err`（`CSRF-22` の契約。`None` に落とさない）。
fn one<'a>(head: &'a str, name: &str) -> Result<Option<&'a str>, ()> {
    match header(head, name).as_slice() {
        [] => Ok(None),
        [v] => Ok(Some(*v)),
        _ => Err(()),
    }
}

/// `Gated` のとき、攻撃対象の全ての `POST` に core の判定を当てる。拒否の応答は判定の結果からだけ作る。
/// 通す（`Allow`）か、Gate を当てない環境なら `None`。
fn gate(sh: &Shared, method: &str, path: &str, head: &str) -> Option<Resp> {
    if sh.mode != GateMode::Gated {
        return None;
    }
    // `Gated` で方針が無ければ素通りにしない。
    let Some(policy) = sh.policy.as_ref() else {
        return Some(plain("500 Internal Server Error"));
    };
    let (Ok(site), Ok(origin), Ok(mode), Ok(dest)) = (
        one(head, "sec-fetch-site"),
        one(head, "origin"),
        one(head, "sec-fetch-mode"),
        one(head, "sec-fetch-dest"),
    ) else {
        return Some(plain("400 Bad Request"));
    };
    let req = CsrfGateRequest {
        method,
        path,
        sec_fetch_site: site,
        origin,
        sec_fetch_mode: mode,
        sec_fetch_dest: dest,
    };
    let d = decide(policy, &req);
    if d == CsrfGateDecision::Allow {
        return None;
    }
    // Allow 以外は全て拒否（fail-closed）。403 以外の状態が来ても状態は変えない。
    let code = d.rejection_status().unwrap_or(500);
    if let Some(form) = FormKind::from_path(path) {
        sh.attempts.lock().expect("lock").push(Attempt {
            form,
            probe: classify(sh, head),
            verdict: Verdict::Reject,
            status: code,
        });
    }
    if path == RENAME_PATH {
        record_rename(sh, head, Verdict::Reject, RenameStage::Gate, code);
    }
    Some(plain(if code == 403 {
        "403 Forbidden"
    } else {
        "500 Internal Server Error"
    }))
}

/// 提示された Cookie のセッション値（比較にだけ使う）。
fn presented_sid(head: &str) -> Option<&str> {
    let hs = header(head, "cookie");
    let [c] = hs.as_slice() else {
        return None;
    };
    c.split(';')
        .find_map(|p| p.trim().strip_prefix("__Host-sid="))
}

/// Cookie が一致した要求の状態の変更（`Gated` では判定を通った後）。
fn apply(sh: &Shared, form: FormKind, head: &str) {
    let Some(sid) = presented_sid(head) else {
        return;
    };
    let mut live = sh.sessions.lock().expect("lock");
    match form {
        FormKind::Memo => {
            sh.memo_changes.fetch_add(1, Ordering::SeqCst);
        }
        FormKind::Logout => live.retain(|s| s.expose() != sid),
        FormKind::RevokeOthers => live.retain(|s| s.expose() == sid),
    }
}

fn classify(sh: &Shared, head: &str) -> Probe {
    let site = match header(head, "sec-fetch-site").as_slice() {
        [] => Site::Absent,
        ["same-origin"] => Site::SameOrigin,
        ["same-site"] => Site::SameSiteRel,
        ["cross-site"] => Site::CrossSiteRel,
        ["none"] => Site::None,
        _ => Site::Other,
    };
    let cookie = match header(head, "cookie").as_slice() {
        [] => CookieKind::Absent,
        [c] => {
            let sid = c
                .split(';')
                .find_map(|p| p.trim().strip_prefix("__Host-sid="));
            let hit = sid.is_some_and(|v| {
                sh.sessions
                    .lock()
                    .expect("lock")
                    .iter()
                    .any(|s| s.expose() == v)
            });
            if hit {
                CookieKind::Match
            } else {
                CookieKind::Mismatch
            }
        }
        _ => CookieKind::Mismatch,
    };
    let origin = match header(head, "origin").as_slice() {
        [] => OriginKind::Absent,
        [o] if *o == sh.origin(Role::Target) => OriginKind::SelfOrigin,
        ["null"] => OriginKind::Null,
        _ => OriginKind::Other,
    };
    Probe {
        site,
        cookie,
        origin,
    }
}

/// ブラウザでの環境の自己確認。各回は新しい環境と新しいブラウザのセッションで、全回流してから判定する。
/// 確かめるのは、意図した site の関係になり、ログイン済みの Cookie が付くことだけ（Gate の拒否・攻撃の成否は範囲外）。
pub mod scene {
    use std::ops::Deref;

    use fandhe_auth_e2e_harness::DriverHandle;

    use super::{AttackEnv, CookieKind, FORMS, Role, Site};

    fn one_run(h: &DriverHandle) -> Option<bool> {
        let env = AttackEnv::start();
        let target = env.origin(Role::Target);
        h.navigate(&format!("{target}/")).ok()?;
        let btn = h.find_elements_css("#login").ok()?;
        h.click(btn.first()?).ok()?;
        // click は遷移の完了を待たないため、ログイン完了ページの要素が描画される（= Set-Cookie の保存後）まで待つ。
        if !env.wait_until(|e| e.issued() == 1) {
            return None;
        }
        let mut done = false;
        for _ in 0..100 {
            if h.find_elements_css("#logged-in")
                .is_ok_and(|v| !v.is_empty())
            {
                done = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        if !done {
            return None;
        }
        h.navigate(&format!("{target}/probe")).ok()?;
        if !env.wait_until(|e| e.probes().len() == 1) {
            return None;
        }
        let mut ok = env.probes()[0].cookie == CookieKind::Match;
        // 攻撃元のページ上のリンクを click する（直接開くと攻撃元との関係が出ない）。
        for (i, (from, site)) in [
            (Role::SameSite, Site::SameSiteRel),
            (Role::CrossSite, Site::CrossSiteRel),
        ]
        .into_iter()
        .enumerate()
        {
            h.navigate(&format!("{}/", env.origin(from))).ok()?;
            let link = h.find_elements_css("#probe-link").ok()?;
            h.click(link.first()?).ok()?;
            if !env.wait_until(|e| e.probes().len() == i + 2) {
                return None;
            }
            let p = env.probes()[i + 1];
            ok &= p.site == site && p.cookie == CookieKind::Match;
        }
        // 攻撃元の form を押し、受け口に届いたことを待つ（届かない = 送信が止まった = 失敗）。
        let mut n = 0;
        for (from, site) in [
            (Role::SameSite, Site::SameSiteRel),
            (Role::CrossSite, Site::CrossSiteRel),
        ] {
            let cookie = if site == Site::SameSiteRel {
                CookieKind::Match
            } else {
                CookieKind::Absent
            };
            for form in FORMS {
                h.navigate(&format!("{}/", env.origin(from))).ok()?;
                let btn = h
                    .find_elements_css(&format!("#{}", form.button_id()))
                    .ok()?;
                h.click(btn.first()?).ok()?;
                n += 1;
                if !env.wait_until(|e| e.attempts().len() == n) {
                    return None;
                }
                let a = env.attempts()[n - 1];
                ok &= a.form == form && a.probe.site == site && a.probe.cookie == cookie;
            }
        }
        Some(ok && env.issued() == 1 && env.probes().len() == 3 && env.attempts().len() == 6)
    }

    /// `start` はブラウザのセッションを 1 つ作って返す。`runs` 回すべて流した後に、成功の件数で判定する。
    pub fn run<H: Deref<Target = DriverHandle>, T>(
        runs: usize,
        mut start: impl FnMut() -> (H, T),
        stop: impl Fn(T),
    ) {
        let mut passed = 0;
        for _ in 0..runs {
            let (h, running) = start();
            if one_run(&h) == Some(true) {
                passed += 1;
            }
            stop(running);
        }
        assert_eq!(passed, runs, "csrf attack env runs passed: {passed}/{runs}");
    }
}

/// 別 origin の攻撃元からの攻撃の共通の流れ（`CSRF-2`・`CSRF-3`）。各回は新しい `Gated` の環境と新しいブラウザのセッション。
/// 判定の失敗では件数だけを出す。
mod scene_attack {
    use std::ops::Deref;

    use fandhe_auth_e2e_harness::DriverHandle;

    use super::{AttackEnv, Attempt, CookieKind, FORMS, FormKind, GateMode, Role, Site, Verdict};

    /// 攻撃元と、受け口で観測されるはずの site・Cookie。
    #[derive(Clone, Copy)]
    pub(super) struct Expect {
        pub(super) from: Role,
        pub(super) site: Site,
        pub(super) cookie: CookieKind,
        pub(super) label: &'static str,
    }

    #[derive(Clone, Copy)]
    struct Outcome {
        sent: usize,
        rejected: usize,
        changed: bool,
    }

    pub(super) fn wait_page(h: &DriverHandle, css: &str) -> bool {
        for _ in 0..100 {
            if h.find_elements_css(css).is_ok_and(|v| !v.is_empty()) {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        false
    }

    /// ログインし、同一 origin の `/probe` で Cookie の一致を確かめる。
    pub(super) fn login(h: &DriverHandle, env: &AttackEnv) -> Option<()> {
        let target = env.origin(Role::Target);
        h.navigate(&format!("{target}/")).ok()?;
        let btn = h.find_elements_css("#login").ok()?;
        h.click(btn.first()?).ok()?;
        if !env.wait_until(|e| e.issued() == 1) || !wait_page(h, "#logged-in") {
            return None;
        }
        h.navigate(&format!("{target}/probe")).ok()?;
        if !env.wait_until(|e| e.probes().len() == 1) || env.probes()[0].cookie != CookieKind::Match
        {
            return None;
        }
        Some(())
    }

    /// 攻撃元のページの form を押し、受け口の `n` 件目の観測を返す。届かなければ `None`。
    pub(super) fn press(
        h: &DriverHandle,
        env: &AttackEnv,
        from: Role,
        form: FormKind,
        n: usize,
    ) -> Option<Attempt> {
        let url = format!("{}/", env.origin(from));
        submit(h, env, &url, &format!("#{}", form.button_id()), n)
    }

    /// `url` を開いて `css` のボタンを押し、受け口の `n` 件目の観測を返す。届かなければ `None`。
    pub(super) fn submit(
        h: &DriverHandle,
        env: &AttackEnv,
        url: &str,
        css: &str,
        n: usize,
    ) -> Option<Attempt> {
        h.navigate(url).ok()?;
        let btn = h.find_elements_css(css).ok()?;
        h.click(btn.first()?).ok()?;
        if !env.wait_until(|e| e.attempts().len() == n) {
            return None;
        }
        env.attempts().get(n - 1).copied()
    }

    fn one_run(h: &DriverHandle, x: Expect) -> Option<Outcome> {
        let env = AttackEnv::start_with(GateMode::Gated);
        login(h, &env)?;
        let target = env.origin(Role::Target);
        let before = env.state();
        let mut rejected = 0;
        for (i, form) in FORMS.into_iter().enumerate() {
            let a = press(h, &env, x.from, form, i + 1)?;
            if a.form == form
                && a.status == 403
                && a.verdict == Verdict::Reject
                && a.probe.site == x.site
                && a.probe.cookie == x.cookie
            {
                rejected += 1;
            }
        }
        // セッションがまだ生きている（Cookie が一致する）ことも確かめる。
        h.navigate(&format!("{target}/probe")).ok()?;
        if !env.wait_until(|e| e.probes().len() == 2) {
            return None;
        }
        let alive = env.probes()[1].cookie == CookieKind::Match;
        Some(Outcome {
            sent: env.attempts().len(),
            rejected,
            changed: env.state() != before || !alive,
        })
    }

    /// 全回を流してから判定する。送った件数は `3 × runs`、全て 403、状態が変わった回 0、未完了の回 0。
    pub(super) fn run<H: Deref<Target = DriverHandle>, T>(
        x: Expect,
        runs: usize,
        mut start: impl FnMut() -> (H, T),
        stop: impl Fn(T),
    ) {
        let (mut sent, mut rejected, mut changed, mut incomplete) = (0, 0, 0, 0);
        for _ in 0..runs {
            let (h, running) = start();
            match one_run(&h, x) {
                Some(o) => {
                    sent += o.sent;
                    rejected += o.rejected;
                    changed += usize::from(o.changed);
                }
                None => incomplete += 1,
            }
            stop(running);
        }
        assert_eq!(
            (sent, rejected, changed, incomplete),
            (3 * runs, 3 * runs, 0, 0),
            "{} attack runs: sent={sent} rejected={rejected} changed_runs={changed} incomplete={incomplete} of {runs}",
            x.label
        );
    }
}

/// 同一サイトの別 origin からの攻撃（TASK-524 3/8。`CSRF-2`）。
/// 結果は〔仮想〕で、組込み先の本番の経路・実機・Safari に数えない（`D-2026-12-19-11`）。
pub mod scene_same_site {
    use std::ops::Deref;

    use fandhe_auth_e2e_harness::DriverHandle;

    use super::{CookieKind, Role, Site, scene_attack};

    /// `start` はブラウザのセッションを 1 つ作って返す。`runs` 回すべて流した後に判定する。
    pub fn run<H: Deref<Target = DriverHandle>, T>(
        runs: usize,
        start: impl FnMut() -> (H, T),
        stop: impl Fn(T),
    ) {
        let x = scene_attack::Expect {
            from: Role::SameSite,
            site: Site::SameSiteRel,
            cookie: CookieKind::Match,
            label: "same-site",
        };
        scene_attack::run(x, runs, start, stop);
    }
}

/// 別サイトからの攻撃（TASK-524 4/8。`CSRF-3`）。`SameSite=Lax` で Cookie は付かず状態は Gate が無くても変わらないため、
/// 403 と `Reject` を 1 件ごとに照合する。結果は〔仮想〕で、組込み先の本番の経路・実機・Safari に数えない（`D-2026-12-19-11`）。
pub mod scene_cross_site {
    use std::ops::Deref;

    use fandhe_auth_e2e_harness::DriverHandle;

    use super::{CookieKind, Role, Site, scene_attack};

    /// `start` はブラウザのセッションを 1 つ作って返す。`runs` 回すべて流した後に判定する。
    pub fn run<H: Deref<Target = DriverHandle>, T>(
        runs: usize,
        start: impl FnMut() -> (H, T),
        stop: impl Fn(T),
    ) {
        let x = scene_attack::Expect {
            from: Role::CrossSite,
            site: Site::CrossSiteRel,
            cookie: CookieKind::Absent,
            label: "cross-site",
        };
        scene_attack::run(x, runs, start, stop);
    }
}

/// Gate の無い対照への同一サイトの別 origin からの攻撃（TASK-524 5/8。`CSRF-2` の検出力の確認）。
/// 同じ攻撃で状態が変わることを form ごとに数える。結果は〔仮想〕で、組込み先の本番の経路・実機・Safari に数えない（`D-2026-12-19-11`）。
pub mod scene_ungated_same_site {
    use std::ops::Deref;

    use fandhe_auth_e2e_harness::DriverHandle;

    use super::{
        AttackEnv, CookieKind, FormKind, GateMode, Role, Site, State, Verdict, scene_attack,
    };

    /// `Logout` は自分のセッションを外すため最後に送る。
    const ORDER: [FormKind; 3] = [FormKind::Memo, FormKind::RevokeOthers, FormKind::Logout];

    /// 期待する状態の変化。件数は別セッション 1 件と自分の 1 件から始まる。
    pub fn expected(form: FormKind, before: State) -> State {
        let mut s = before;
        match form {
            FormKind::Memo => s.memo_changes += 1,
            FormKind::RevokeOthers | FormKind::Logout => {
                s.live_sessions = s.live_sessions.saturating_sub(1);
            }
        }
        s
    }

    /// 1 回の結果。`changed` は `ORDER` の順で、form ごとに状態が期待どおり変わったか。
    fn one_run(h: &DriverHandle) -> Option<(usize, [bool; 3])> {
        let env = AttackEnv::start_with(GateMode::Ungated);
        scene_attack::login(h, &env)?;
        let mut changed = [false; 3];
        for (i, form) in ORDER.into_iter().enumerate() {
            let before = env.state();
            let a = scene_attack::press(h, &env, Role::SameSite, form, i + 1)?;
            changed[i] = a.form == form
                && a.status == 200
                && a.verdict == Verdict::Ungated
                && a.probe.site == Site::SameSiteRel
                && a.probe.cookie == CookieKind::Match
                && env.state() == expected(form, before);
        }
        // ブラウザは Cookie を持ったままだが、ログアウトしたので一致しない。
        h.navigate(&format!("{}/probe", env.origin(Role::Target)))
            .ok()?;
        if !env.wait_until(|e| e.probes().len() == 2) {
            return None;
        }
        changed[2] &= env.probes()[1].cookie == CookieKind::Mismatch;
        Some((env.attempts().len(), changed))
    }

    /// 対照の集計の判定。`changed` は `ORDER` の順。
    /// - 成立: `runs` が 1 以上、送った件数 `3 × runs`、form ごとの状態の変化が各 `runs`、未完了の回 0
    /// - エラー: 成立しない場合。文言は件数だけ
    pub fn judge(
        runs: usize,
        sent: usize,
        changed: [usize; 3],
        incomplete: usize,
    ) -> Result<(), String> {
        let [memo, revoke, logout] = changed;
        // `runs = 0` は 0 = 0 で一致するため、何も流していない結果を成立にしない。
        if runs > 0 && sent == 3 * runs && changed == [runs; 3] && incomplete == 0 {
            return Ok(());
        }
        Err(format!(
            "ungated same-site attack runs: sent={sent} memo={memo} revoke_others={revoke} logout={logout} incomplete={incomplete} of {runs}"
        ))
    }

    /// 全回を流してから `judge` で判定し、不成立なら panic する。
    pub fn run<H: Deref<Target = DriverHandle>, T>(
        runs: usize,
        mut start: impl FnMut() -> (H, T),
        stop: impl Fn(T),
    ) {
        let (mut sent, mut incomplete) = (0, 0);
        let mut changed = [0; 3];
        for _ in 0..runs {
            let (h, running) = start();
            match one_run(&h) {
                Some((n, c)) => {
                    sent += n;
                    for (total, ok) in changed.iter_mut().zip(c) {
                        *total += usize::from(ok);
                    }
                }
                None => incomplete += 1,
            }
            stop(running);
        }
        if let Err(e) = judge(runs, sent, changed, incomplete) {
            panic!("{e}");
        }
    }
}

/// 同一 origin の素の form POST の陽性対照（TASK-524 6/8。`CSRF-6`）。`Gated` の環境で失効とログアウトが通ることを数える。
/// 結果は〔仮想〕で、組込み先の本番の経路・実機・Safari に数えない（`D-2026-12-19-11`）。
pub mod scene_same_origin_form {
    use std::ops::Deref;

    use fandhe_auth_e2e_harness::DriverHandle;

    use super::{
        AttackEnv, CookieKind, FormKind, GateMode, Role, Site, State, Verdict, scene_attack,
    };

    /// `Logout` は自分のセッションを外すため最後に送る。
    const ORDER: [FormKind; 2] = [FormKind::RevokeOthers, FormKind::Logout];

    struct Outcome {
        sent: usize,
        /// `ORDER` の順の成否。
        ok: [bool; 2],
        forbidden: usize,
    }

    /// `None` はブラウザの操作・到達の失敗だけ。判定の不一致は `ok` と `forbidden` に数える。
    fn one_run(h: &DriverHandle) -> Option<Outcome> {
        let env = AttackEnv::start_with(GateMode::Gated);
        scene_attack::login(h, &env)?;
        let target = env.origin(Role::Target);
        let mut ok = [false; 2];
        for (i, form) in ORDER.into_iter().enumerate() {
            let before = env.state();
            let url = format!("{target}/account");
            let css = format!("#{}", form.own_button_id());
            let a = scene_attack::submit(h, &env, &url, &css, i + 1)?;
            // 別セッション 1 件と自分の 1 件から、どちらの操作も 1 件ずつ減る。
            let after = State {
                live_sessions: before.live_sessions.saturating_sub(1),
                ..before
            };
            ok[i] = a.form == form
                && a.status == 200
                && a.verdict == Verdict::Allow
                && a.probe.site == Site::SameOrigin
                && a.probe.cookie == CookieKind::Match
                && env.state() == after
                && scene_attack::wait_page(h, "#received");
            // 失効の後は自分のセッションが残り、ログアウトの後は一致しない。
            let expected = match form {
                FormKind::Logout => CookieKind::Mismatch,
                _ => CookieKind::Match,
            };
            h.navigate(&format!("{target}/probe")).ok()?;
            if !env.wait_until(|e| e.probes().len() == i + 2) {
                return None;
            }
            ok[i] &= env.probes()[i + 1].cookie == expected;
        }
        let attempts = env.attempts();
        Some(Outcome {
            sent: attempts.len(),
            ok,
            forbidden: attempts
                .iter()
                .filter(|a| a.status == 403 || a.verdict == Verdict::Reject)
                .count(),
        })
    }

    /// 全回を流してから判定する。送った件数は `2 × runs`、操作ごとの成功は各 `runs`、403 と未完了の回は 0。
    pub fn run<H: Deref<Target = DriverHandle>, T>(
        runs: usize,
        mut start: impl FnMut() -> (H, T),
        stop: impl Fn(T),
    ) {
        let (mut sent, mut forbidden, mut incomplete) = (0, 0, 0);
        let mut ok = [0; 2];
        for _ in 0..runs {
            let (h, running) = start();
            match one_run(&h) {
                Some(o) => {
                    sent += o.sent;
                    forbidden += o.forbidden;
                    for (total, one) in ok.iter_mut().zip(o.ok) {
                        *total += usize::from(one);
                    }
                }
                None => incomplete += 1,
            }
            stop(running);
        }
        let [revoke, logout] = ok;
        assert_eq!(
            (sent, revoke, logout, forbidden, incomplete),
            (2 * runs, runs, runs, 0, 0),
            "same-origin form runs: sent={sent} revoke_others={revoke} logout={logout} forbidden={forbidden} incomplete={incomplete} of {runs}"
        );
    }
}

/// 同一 origin の JSON の `POST`（名前変更）の陽性対照（TASK-524 7/8。`CSRF-6`）。
/// 結果は〔仮想〕で、組込み先の本番の経路・実機・Safari に数えない（`D-2026-12-19-11`）。
pub mod scene_same_origin_json {
    use std::ops::Deref;

    use fandhe_auth_e2e_harness::DriverHandle;

    use super::{
        AttackEnv, CookieKind, GateMode, NEW_NAME, PROFILE_PATH, RenameStage, Role, Site, Verdict,
        scene_attack,
    };

    struct Outcome {
        sent: usize,
        ok: bool,
        forbidden: usize,
    }

    /// `None` はブラウザの操作・到達の失敗だけ。判定の不一致は `ok` と `forbidden` に数える。
    fn one_run(h: &DriverHandle) -> Option<Outcome> {
        let env = AttackEnv::start_with(GateMode::Gated);
        scene_attack::login(h, &env)?;
        let target = env.origin(Role::Target);
        let (before, changes) = (env.state(), env.name_changes());
        h.navigate(&format!("{target}{PROFILE_PATH}")).ok()?;
        let btn = h.find_elements_css("#own-rename").ok()?;
        h.click(btn.first()?).ok()?;
        if !env.wait_until(|e| e.rename_attempts().len() == 1) {
            return None;
        }
        let a = env.rename_attempts().first().copied()?;
        // 描画の待ちは長いので最後に評価する。
        let mut ok = a.status == 200
            && a.verdict == Verdict::Allow
            && a.stage == RenameStage::Applied
            && a.probe.site == Site::SameOrigin
            && a.probe.cookie == CookieKind::Match
            && a.json
            && env.name_changes() == changes + 1
            && env.name_is(NEW_NAME)
            && env.state() == before
            && scene_attack::wait_page(h, "#renamed");
        // 名前変更でセッションが消えない。
        h.navigate(&format!("{target}/probe")).ok()?;
        if !env.wait_until(|e| e.probes().len() == 2) {
            return None;
        }
        ok &= env.probes()[1].cookie == CookieKind::Match;
        let attempts = env.rename_attempts();
        Some(Outcome {
            sent: attempts.len(),
            ok,
            forbidden: attempts
                .iter()
                .filter(|a| a.status == 403 || a.verdict == Verdict::Reject)
                .count(),
        })
    }

    /// 全回を流してから判定する。送った件数と成功は各 `runs`、403 と未完了の回は 0。
    pub fn run<H: Deref<Target = DriverHandle>, T>(
        runs: usize,
        mut start: impl FnMut() -> (H, T),
        stop: impl Fn(T),
    ) {
        let (mut sent, mut renamed, mut forbidden, mut incomplete) = (0, 0, 0, 0);
        for _ in 0..runs {
            let (h, running) = start();
            match one_run(&h) {
                Some(o) => {
                    sent += o.sent;
                    renamed += usize::from(o.ok);
                    forbidden += o.forbidden;
                }
                None => incomplete += 1,
            }
            stop(running);
        }
        assert_eq!(
            (sent, renamed, forbidden, incomplete),
            (runs, runs, 0, 0),
            "same-origin json runs: sent={sent} renamed={renamed} forbidden={forbidden} incomplete={incomplete} of {runs}"
        );
    }
}

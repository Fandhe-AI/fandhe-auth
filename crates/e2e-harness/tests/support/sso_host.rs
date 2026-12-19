//! SSO のブラウザ E2E の試験用の受付（TASK-330 6/8 段階 A。試験コードの中だけ。crate の公開 API にしない）。
//!
//! 本番の画面・受付ではない。loopback にだけ bind する 3 つの役（OP・Service-A・Service-B）を 1 つの値で持つ。
//! `sub`・`sid` は本体の導出ではなく、差し込んだ供給関数から出す。経路（A でログインし、B はログインなしで入る）の確認で、
//! `CLM-7` の値の性質の合格には数えない。サービス役は Cookie を読まず、出しもしない。本文・期限は試験の安全上の値。
#![allow(dead_code)]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Instant;

use fandhe_auth_secret::SecretString;

use super::{HEADER_DEADLINE, MAX_HEADER_BYTES, SAFETY_HEADERS, Slot, host_is_exact};

const MAX_BODY_BYTES: usize = 4 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Role {
    A,
    B,
}

impl Role {
    fn client_id(self) -> &'static str {
        match self {
            Role::A => "e2e-client-a",
            Role::B => "e2e-client-b",
        }
    }
}

/// `(クライアントの役, OP のセッション)` から `(sub, sid)` を得る供給関数。
pub type Supply = Arc<dyn Fn(Role, &SecretString) -> (SecretString, SecretString) + Send + Sync>;

type Pair = (SecretString, SecretString);

fn new_pair() -> Pair {
    (
        SecretString::new(rand_hex(16)),
        SecretString::new(rand_hex(16)),
    )
}

/// 正しい形の供給: `(役, セッション)` の組ごとに初回だけ乱数の値を作り、同じ組には同じ値を返す。
pub fn per_client_supply() -> Supply {
    // キーは秘密値の型のまま持ち、比較の直前だけ `expose()` する（SECR-10・SECR-33）。
    let memo: Mutex<Vec<(Role, SecretString, Pair)>> = Mutex::default();
    Arc::new(move |role, session| {
        let mut m = memo.lock().expect("lock");
        if let Some((_, _, v)) = m
            .iter()
            .find(|(r, s, _)| *r == role && s.expose() == session.expose())
        {
            return v.clone();
        }
        let v = new_pair();
        m.push((role, session.clone(), v.clone()));
        v
    })
}

/// 陰性対照: クライアントを無視して、セッションごとに同じ値を返す。
pub fn client_blind_supply() -> Supply {
    let memo: Mutex<Vec<(SecretString, Pair)>> = Mutex::default();
    Arc::new(move |_role, session| {
        let mut m = memo.lock().expect("lock");
        if let Some((_, v)) = m.iter().find(|(s, _)| s.expose() == session.expose()) {
            return v.clone();
        }
        let v = new_pair();
        m.push((session.clone(), v.clone()));
        v
    })
}

/// OS の乱数源（Linux の `/dev/urandom`）から作る 16 進。固定の値をコミットしない。
pub fn rand_hex(bytes: usize) -> String {
    let mut b = vec![0u8; bytes];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .expect("OS random source /dev/urandom is not readable (e2e sso tests need Linux)");
    b.iter().map(|x| format!("{x:02x}")).collect()
}

struct CodeEntry {
    role: Role,
    session: SecretString,
    used: bool,
}

#[derive(Default)]
struct Counts {
    login_pages: AtomicUsize,
    login_posts: AtomicUsize,
    state_mismatch: AtomicUsize,
    code_reuse_rejected: AtomicUsize,
}

struct Shared {
    supply: Supply,
    ports: [u16; 3],
    sessions: Mutex<Vec<SecretString>>,
    codes: Mutex<Vec<(SecretString, CodeEntry)>>,
    pending_state: Mutex<HashMap<Role, SecretString>>,
    delivered: Mutex<HashMap<Role, (SecretString, SecretString, SecretString)>>,
    counts: Counts,
}

impl Shared {
    fn op(&self) -> String {
        format!("http://localhost:{}", self.ports[0])
    }
    fn svc(&self, r: Role) -> String {
        format!(
            "http://localhost:{}",
            self.ports[if r == Role::A { 1 } else { 2 }]
        )
    }
    fn callback(&self, r: Role) -> String {
        format!("{}/callback", self.svc(r))
    }
    fn issue_code(&self, role: Role, session: &SecretString) -> SecretString {
        let code = SecretString::new(rand_hex(16));
        self.codes.lock().expect("lock").push((
            code.clone(),
            CodeEntry {
                role,
                session: session.clone(),
                used: false,
            },
        ));
        code
    }
    /// コードの引き換え。1 回だけ・発行先の役だけが成功する。
    fn redeem(&self, role: Role, code: &str) -> bool {
        let mut codes = self.codes.lock().expect("lock");
        let Some((_, e)) = codes.iter_mut().find(|(c, _)| c.expose() == code) else {
            return false;
        };
        if e.role != role {
            return false;
        }
        if e.used {
            self.counts
                .code_reuse_rejected
                .fetch_add(1, Ordering::SeqCst);
            return false;
        }
        e.used = true;
        let session = e.session.clone();
        drop(codes);
        let (sub, sid) = (self.supply)(role, &session);
        self.delivered
            .lock()
            .expect("lock")
            .insert(role, (session, sub, sid));
        true
    }
}

/// 1 回分の観測。値は持たず、件数と真偽だけ。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Observation {
    pub login_pages: usize,
    pub login_posts: usize,
    pub a_delivered: bool,
    pub b_delivered: bool,
    pub same_op_session: bool,
    pub sub_equal: usize,
    pub sid_equal: usize,
    pub state_mismatch: usize,
    pub code_reuse_rejected: usize,
}

pub struct SsoHost {
    shared: Arc<Shared>,
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

impl SsoHost {
    pub fn start(supply: Supply) -> Self {
        let ls: Vec<TcpListener> = (0..3)
            .map(|_| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind"))
            .collect();
        let ports = [0, 1, 2].map(|i| ls[i].local_addr().expect("addr").port());
        let shared = Arc::new(Shared {
            supply,
            ports,
            sessions: Mutex::default(),
            codes: Mutex::default(),
            pending_state: Mutex::default(),
            delivered: Mutex::default(),
            counts: Counts::default(),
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
                            std::thread::spawn(move || handle(s, i, slot, &sh));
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

    pub fn op_origin(&self) -> String {
        self.shared.op()
    }

    pub fn service_origin(&self, r: Role) -> String {
        self.shared.svc(r)
    }

    pub fn op_port(&self) -> u16 {
        self.shared.ports[0]
    }

    pub fn service_port(&self, r: Role) -> u16 {
        self.shared.ports[if r == Role::A { 1 } else { 2 }]
    }

    pub fn redeem(&self, role: Role, code: &SecretString) -> bool {
        self.shared.redeem(role, code.expose())
    }

    /// 条件が成り立つまで最大 5 秒（試験の安全上の値）待ち、成り立った時点の観測を返す。
    pub fn wait_until(&self, cond: impl Fn(&Observation) -> bool) -> Option<Observation> {
        let end = Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let o = self.observe();
            if cond(&o) {
                return Some(o);
            }
            if Instant::now() >= end {
                return None;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    pub fn observe(&self) -> Observation {
        let c = &self.shared.counts;
        let d = self.shared.delivered.lock().expect("lock");
        let (a, b) = (d.get(&Role::A), d.get(&Role::B));
        let both = a.zip(b);
        Observation {
            login_pages: c.login_pages.load(Ordering::SeqCst),
            login_posts: c.login_posts.load(Ordering::SeqCst),
            a_delivered: a.is_some(),
            b_delivered: b.is_some(),
            same_op_session: both.is_some_and(|(x, y)| x.0.expose() == y.0.expose()),
            sub_equal: both.is_some_and(|(x, y)| x.1.expose() == y.1.expose()) as usize,
            sid_equal: both.is_some_and(|(x, y)| x.2.expose() == y.2.expose()) as usize,
            state_mismatch: c.state_mismatch.load(Ordering::SeqCst),
            code_reuse_rejected: c.code_reuse_rejected.load(Ordering::SeqCst),
        }
    }
}

impl Drop for SsoHost {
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

fn pct_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                let h = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
                out.push(u8::from_str_radix(h, 16).ok()?);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

pub fn pct_encode(s: &str) -> String {
    s.bytes()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == b'-' || c == b'_' || c == b'.' {
                (c as char).to_string()
            } else {
                format!("%{c:02X}")
            }
        })
        .collect()
}

fn params(s: &str) -> HashMap<String, String> {
    s.split('&')
        .filter_map(|kv| {
            let (k, v) = kv.split_once('=')?;
            Some((pct_decode(k)?, pct_decode(v)?))
        })
        .collect()
}

fn is_hex(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|c| c.is_ascii_hexdigit())
}

fn role_of(client_id: &str) -> Option<Role> {
    [Role::A, Role::B]
        .into_iter()
        .find(|r| r.client_id() == client_id)
}

struct Resp {
    status: &'static str,
    ctype: &'static str,
    extra: Vec<String>,
    form_action: String,
    body: String,
}

fn plain(status: &'static str) -> Resp {
    Resp {
        status,
        ctype: "text/plain",
        extra: vec![],
        form_action: "'self'".into(),
        body: String::new(),
    }
}

/// 送信は fetch で行い、要求単位の referrerPolicy を same-origin にして `Origin` を付ける（ページの応答は no-referrer のまま）。
const LOGIN_JS: &str = "document.querySelector('form').addEventListener('submit',function(e){e.preventDefault();var f=e.target;fetch(f.action,{method:'POST',referrerPolicy:'same-origin',credentials:'same-origin',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams(new FormData(f)).toString()}).then(function(r){return r.text()}).then(function(t){var m=new DOMParser().parseFromString(t,'text/html').querySelector('meta[http-equiv=refresh]');if(m){location.assign(m.content.replace(/^0;url=/,''));}});});";

fn redirect(to: &str, mut extra: Vec<String>) -> Resp {
    extra.push(format!("Location: {to}"));
    Resp {
        status: "302 Found",
        ctype: "text/plain",
        extra,
        form_action: "'self'".into(),
        body: String::new(),
    }
}

fn send(s: &mut TcpStream, r: Resp) {
    // CSRF-32: Referrer-Policy は全応答で no-referrer のまま。ログインの POST が Origin を持つよう、
    // ページ内の script が fetch の要求単位の referrerPolicy で Origin を付ける（同一 origin への connect-src だけ足す）。
    let csp = SAFETY_HEADERS
        .replace(
            "form-action 'self'",
            &format!("form-action {}", r.form_action),
        )
        .replace(
            "default-src 'none';",
            "default-src 'none'; connect-src 'self';",
        );
    let extra: String = r.extra.iter().map(|h| format!("{h}\r\n")).collect();
    let resp = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nCache-Control: no-store\r\nVary: Cookie\r\n{extra}{csp}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
        r.status,
        r.ctype,
        r.body.len(),
        r.body
    );
    let _ = s.write_all(resp.as_bytes());
}

fn handle(mut s: TcpStream, which: usize, _slot: Slot, sh: &Shared) {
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
            return send(&mut s, plain("400 Bad Request"));
        }
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let head = String::from_utf8_lossy(&buf[..end]).into_owned();
    let mut parts = head.split("\r\n").next().unwrap_or("").split_whitespace();
    let (method, target) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    if !host_is_exact(&head, &format!("localhost:{}", sh.ports[which])) {
        return send(&mut s, plain("400 Bad Request"));
    }
    let mut body = Vec::new();
    if method == "POST" {
        let len = match header(&head, "content-length").as_slice() {
            [l] => l.parse::<usize>().ok().filter(|n| *n <= MAX_BODY_BYTES),
            _ => None,
        };
        let Some(len) = len else {
            return send(&mut s, plain("400 Bad Request"));
        };
        body = buf[end + 4..].to_vec();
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
    let resp = if which == 0 {
        op(sh, method, path, query, &head, &body)
    } else {
        service(
            sh,
            if which == 1 { Role::A } else { Role::B },
            method,
            path,
            query,
        )
    };
    send(&mut s, resp);
}

fn op_session(sh: &Shared, head: &str) -> Option<SecretString> {
    let cookies = header(head, "cookie");
    let [c] = cookies.as_slice() else {
        return None;
    };
    let sid = c
        .split(';')
        .find_map(|p| p.trim().strip_prefix("__Host-op_sid="))?;
    sh.sessions
        .lock()
        .expect("lock")
        .iter()
        .find(|s| s.expose() == sid)
        .cloned()
}

/// 登録した callback との完全一致だけを受ける。形の悪い state も受けない。
fn valid_request(sh: &Shared, p: &HashMap<String, String>) -> Option<(Role, String, String)> {
    let role = role_of(p.get("client_id")?)?;
    let uri = p.get("redirect_uri")?;
    let state = p.get("state")?;
    (*uri == sh.callback(role) && is_hex(state, 64)).then(|| (role, uri.clone(), state.clone()))
}

fn op(sh: &Shared, method: &str, path: &str, query: &str, head: &str, body: &[u8]) -> Resp {
    match (method, path) {
        ("GET", "/authorize") => {
            let Some((role, uri, state)) = valid_request(sh, &params(query)) else {
                return plain("400 Bad Request");
            };
            if let Some(session) = op_session(sh, head) {
                let code = sh.issue_code(role, &session);
                return redirect(
                    &format!("{uri}?code={}&state={state}", code.expose()),
                    vec![],
                );
            }
            sh.counts.login_pages.fetch_add(1, Ordering::SeqCst);
            Resp {
                status: "200 OK",
                ctype: "text/html; charset=utf-8",
                extra: vec![],
                form_action: "'self'".into(),
                body: format!(
                    "<!doctype html><html><head><meta charset=\"utf-8\"><title>login</title></head><body><form method=\"post\" action=\"/login\"><input type=\"hidden\" name=\"client_id\" value=\"{}\"><input type=\"hidden\" name=\"redirect_uri\" value=\"{uri}\"><input type=\"hidden\" name=\"state\" value=\"{state}\"><button type=\"submit\">login</button></form><script src=\"/login.js\"></script></body></html>",
                    role.client_id()
                ),
            }
        }
        ("GET", "/login.js") => Resp {
            status: "200 OK",
            ctype: "text/javascript; charset=utf-8",
            extra: vec![],
            form_action: "'self'".into(),
            body: LOGIN_JS.into(),
        },
        ("POST", "/login") => {
            // Origin は 1 件で自分の origin と完全一致（CSRF-1）。
            if !matches!(header(head, "origin").as_slice(), [o] if *o == sh.op()) {
                return plain("403 Forbidden");
            }
            let Some((role, uri, state)) =
                valid_request(sh, &params(&String::from_utf8_lossy(body)))
            else {
                return plain("400 Bad Request");
            };
            sh.counts.login_posts.fetch_add(1, Ordering::SeqCst);
            let session = SecretString::new(rand_hex(16));
            sh.sessions.lock().expect("lock").push(session.clone());
            let code = sh.issue_code(role, &session);
            // form-action 'self' を保つため、送信の応答では別 origin へ 302 せず、meta refresh の新しい遷移で渡す。
            let to = format!("{uri}?code={}&state={state}", code.expose()).replace('&', "&amp;");
            Resp {
                status: "200 OK",
                ctype: "text/html; charset=utf-8",
                extra: vec![format!(
                    "Set-Cookie: __Host-op_sid={}; Secure; HttpOnly; SameSite=Lax; Path=/",
                    session.expose()
                )],
                form_action: "'self'".into(),
                body: format!(
                    "<!doctype html><html><head><meta charset=\"utf-8\"><meta http-equiv=\"refresh\" content=\"0;url={to}\"><title>login</title></head><body></body></html>"
                ),
            }
        }
        ("GET" | "POST", _) => plain("404 Not Found"),
        _ => plain("405 Method Not Allowed"),
    }
}

fn service(sh: &Shared, role: Role, method: &str, path: &str, query: &str) -> Resp {
    if method != "GET" {
        return plain("405 Method Not Allowed");
    }
    match path {
        "/start" => {
            let state = SecretString::new(rand_hex(16));
            sh.pending_state
                .lock()
                .expect("lock")
                .insert(role, state.clone());
            let state = state.expose();
            redirect(
                &format!(
                    "{}/authorize?client_id={}&redirect_uri={}&state={state}",
                    sh.op(),
                    role.client_id(),
                    pct_encode(&sh.callback(role))
                ),
                vec![],
            )
        }
        "/callback" => {
            let p = params(query);
            let expected = sh.pending_state.lock().expect("lock").remove(&role);
            if expected.is_none()
                || p.get("state").map(String::as_str) != expected.as_ref().map(SecretString::expose)
            {
                sh.counts.state_mismatch.fetch_add(1, Ordering::SeqCst);
                return plain("400 Bad Request");
            }
            let ok = p.get("code").is_some_and(|c| sh.redeem(role, c));
            if !ok {
                return plain("400 Bad Request");
            }
            Resp {
                status: "200 OK",
                ctype: "text/html; charset=utf-8",
                extra: vec![],
                form_action: "'self'".into(),
                body: "<!doctype html><html><head><meta charset=\"utf-8\"><title>e2e</title></head><body>done</body></html>".into(),
            }
        }
        _ => plain("404 Not Found"),
    }
}

/// ブラウザ共通の場面。各回は新しい受付と新しいブラウザのセッションで、3 回とも流してから判定する。
pub mod scene {
    use std::ops::Deref;

    use fandhe_auth_e2e_harness::DriverHandle;

    use super::{Observation, Role, SsoHost, per_client_supply};

    /// 1 回の流れ。成功の判定は件数と真偽だけで、値・URL は出さない。
    fn one_run(h: &DriverHandle) -> Option<Observation> {
        let host = SsoHost::start(per_client_supply());
        h.navigate(&format!("{}/start", host.service_origin(Role::A)))
            .ok()?;
        let forms = h.find_elements_css("form button[type=submit]").ok()?;
        h.click(forms.first()?).ok()?;
        // click は遷移の完了を待たないため、A への引き渡しが届くまで待ってから次へ進む。
        host.wait_until(|o| o.a_delivered)?;
        h.navigate(&format!("{}/start", host.service_origin(Role::B)))
            .ok()?;
        host.wait_until(|o| o.b_delivered)?;
        Some(host.observe())
    }

    fn ok(o: &Observation) -> bool {
        o.login_pages == 1
            && o.login_posts == 1
            && o.a_delivered
            && o.b_delivered
            && o.same_op_session
            && o.sub_equal == 0
            && o.sid_equal == 0
            && o.state_mismatch == 0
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
            if one_run(&h).is_some_and(|o| ok(&o)) {
                passed += 1;
            }
            stop(running);
        }
        assert_eq!(passed, runs, "sso runs passed: {passed}/{runs}");
    }
}

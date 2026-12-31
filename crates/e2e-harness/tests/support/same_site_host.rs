//! `state` の Cookie の `SameSite` の 2 構成を比べる受付と場面（`CSRF-49`・`OCL-49`。TASK-538。試験コードの中だけ）。
//!
//! loopback の 3 役: `Rp`（`localhost`。開始・戻り・観測）、`Op`（`127.0.0.1`。認証側の代わり）、
//! `OtherSite`（`127.0.0.1` の別ポート。別サイトからの開始）。`Set-Cookie` の属性は client の対照表から読む。
//! client の開始・照合のコードは通らず、7 個の上限も模さない。場面と構成は起動時に決め、要求からは選べない。
//! 要求の値は応答に反映しない。結果は〔仮想〕で、実機・Safari・https に数えない（ACPT-7・ACPT-8）。
#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use fandhe_auth_core::csrf_gate::{CsrfGateDecision, CsrfGatePolicy, CsrfGateRequest, decide};
use fandhe_auth_secret::SecretString;

use super::{HEADER_DEADLINE, MAX_HEADER_BYTES, SAFETY_HEADERS, Slot, host_is_exact, rand_hex};

const CASES: &str =
    include_str!("../../../client/src/authorization_start/state_cookie/set_cookie_cases.txt");
const MAX_BODY_BYTES: usize = 4 * 1024;
/// 応答と観測を待つ期限。負荷の高い環境向けの試験の安全上の値で、要件の値ではない。
const WAIT_DEADLINE: Duration = Duration::from_secs(15);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Config {
    Lax,
    Strict,
}

impl Config {
    pub fn word(self) -> &'static str {
        match self {
            Self::Lax => "Lax",
            Self::Strict => "Strict",
        }
    }
}

/// `Return*` は 303 で戻る経路（`Screen` は認証側のページの操作あり、`Silent` は画面なし）。
/// `Start*` は、Cookie を 1 つ持った状態からの開始。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Scene {
    ReturnScreenOk,
    ReturnScreenReject,
    ReturnSilentOk,
    ReturnSilentReject,
    StartSameGet,
    StartSamePost,
    StartCrossGet,
    StartCrossPost,
}

pub const SCENES: [Scene; 8] = [
    Scene::ReturnScreenOk,
    Scene::ReturnScreenReject,
    Scene::ReturnSilentOk,
    Scene::ReturnSilentReject,
    Scene::StartSameGet,
    Scene::StartSamePost,
    Scene::StartCrossGet,
    Scene::StartCrossPost,
];

impl Scene {
    pub fn name(self) -> &'static str {
        match self {
            Self::ReturnScreenOk => "return_screen_success",
            Self::ReturnScreenReject => "return_screen_later_reject",
            Self::ReturnSilentOk => "return_silent_success",
            Self::ReturnSilentReject => "return_silent_later_reject",
            Self::StartSameGet => "start_same_origin_get",
            Self::StartSamePost => "start_same_origin_post",
            Self::StartCrossGet => "start_cross_site_get",
            Self::StartCrossPost => "start_cross_site_post",
        }
    }

    pub fn is_return(self) -> bool {
        matches!(
            self,
            Self::ReturnScreenOk
                | Self::ReturnScreenReject
                | Self::ReturnSilentOk
                | Self::ReturnSilentReject
        )
    }

    fn silent(self) -> bool {
        matches!(self, Self::ReturnSilentOk | Self::ReturnSilentReject)
    }

    fn later_reject(self) -> bool {
        matches!(self, Self::ReturnScreenReject | Self::ReturnSilentReject)
    }

    /// 観測する要求の `Sec-Fetch-Site` の想定（測り方の確認にだけ使う）。
    pub fn expected_site(self) -> Site {
        match self {
            Self::StartSameGet | Self::StartSamePost => Site::SameOrigin,
            _ => Site::Cross,
        }
    }

    /// `POST` の開始で Gate が通す想定。`GET` の場面は `None`。
    pub fn expected_gate(self) -> Option<bool> {
        match self {
            Self::StartSamePost => Some(true),
            Self::StartCrossPost => Some(false),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    Rp,
    Op,
    OtherSite,
}

const ROLES: [Role; 3] = [Role::Rp, Role::Op, Role::OtherSite];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Site {
    SameOrigin,
    SameSiteOnly,
    Cross,
    None,
    Absent,
    /// 知らない値と、同名のヘッダが 2 件以上。
    Other,
}

/// `Sec-Fetch-Mode` の分類。値そのものは持たない。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FetchMode {
    Navigate,
    Cors,
    NoCors,
    SameOrigin,
    Websocket,
    Absent,
    Other,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FetchDest {
    Document,
    Empty,
    Iframe,
    Absent,
    Other,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FetchUser {
    True,
    False,
    Absent,
    Other,
}

/// 戻りの要求の `Sec-Fetch-Mode`・`-Dest`・`-User`（`-Site` は [`ReturnSeen::site`]）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FetchMeta {
    pub mode: FetchMode,
    pub dest: FetchDest,
    pub user: FetchUser,
}

/// 認証側の役が 1 回の観測の中で受けた要求と、返した戻りの数。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct OpSeen {
    pub authorize: usize,
    pub proceed: usize,
    pub returned: usize,
}

/// 最初に発行した Cookie が要求に付いたか。値は持たない。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CookieKind {
    Absent,
    Match,
    Mismatch,
}

/// `/start` への 1 要求の観測。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct StartSeen {
    pub post: bool,
    pub site: Site,
    pub cookie: CookieKind,
    /// `POST` で Gate が通したか。`GET` は `None`。
    pub allowed: Option<bool>,
}

/// `/callback` への 1 要求の観測。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ReturnSeen {
    pub site: Site,
    pub cookie: CookieKind,
    pub state_ok: bool,
    pub cleared: bool,
    pub meta: FetchMeta,
}

/// 対照表の行（`issue`・`clear` は構成つき）。
pub fn case(key: &str) -> &'static str {
    let mut found = CASES
        .lines()
        .filter_map(|l| l.strip_prefix(key)?.strip_prefix(' '));
    match (found.next(), found.next()) {
        (Some(v), None) => v,
        _ => panic!("set_cookie_cases.txt: row missing or duplicated: {key}"),
    }
}

fn case_len(key: &str) -> usize {
    case(key).parse().expect("length in set_cookie_cases.txt")
}

/// 最初の開始で作る値。`Debug` は実装しない。
struct Pending {
    state: SecretString,
    name: String,
    value: SecretString,
}

struct Shared {
    ports: [u16; 3],
    config: Config,
    scene: Scene,
    policy: CsrfGatePolicy,
    pending: Mutex<Option<Pending>>,
    starts: Mutex<Vec<StartSeen>>,
    returns: Mutex<Vec<ReturnSeen>>,
    probes: Mutex<Vec<CookieKind>>,
    op: Mutex<OpSeen>,
}

impl Shared {
    fn host(&self, r: Role) -> String {
        match r {
            Role::Rp => format!("localhost:{}", self.ports[0]),
            Role::Op => format!("127.0.0.1:{}", self.ports[1]),
            Role::OtherSite => format!("127.0.0.1:{}", self.ports[2]),
        }
    }
    fn origin(&self, r: Role) -> String {
        format!("http://{}", self.host(r))
    }
}

pub struct SameSiteHost {
    shared: Arc<Shared>,
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

impl SameSiteHost {
    pub fn start(config: Config, scene: Scene) -> Self {
        let ls: Vec<TcpListener> = (0..3)
            .map(|_| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind"))
            .collect();
        let ports = [0, 1, 2].map(|i| ls[i].local_addr().expect("addr").port());
        let policy = CsrfGatePolicy::new(vec![format!("http://localhost:{}", ports[0])], vec![])
            .expect("policy");
        let shared = Arc::new(Shared {
            ports,
            config,
            scene,
            policy,
            pending: Mutex::default(),
            starts: Mutex::default(),
            returns: Mutex::default(),
            probes: Mutex::default(),
            op: Mutex::default(),
        });
        let stop = Arc::new(AtomicBool::new(false));
        let threads = ls
            .into_iter()
            .zip(ROLES)
            .map(|(l, role)| {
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
                            std::thread::spawn(move || handle(s, role, slot, &sh));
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

    pub fn starts(&self) -> Vec<StartSeen> {
        self.shared.starts.lock().expect("lock").clone()
    }

    pub fn returns(&self) -> Vec<ReturnSeen> {
        self.shared.returns.lock().expect("lock").clone()
    }

    pub fn probes(&self) -> Vec<CookieKind> {
        self.shared.probes.lock().expect("lock").clone()
    }

    pub fn op(&self) -> OpSeen {
        *self.shared.op.lock().expect("lock")
    }

    /// 条件が成り立つまで最大 [`WAIT_DEADLINE`] 待つ。
    pub fn wait_until(&self, cond: impl Fn(&Self) -> bool) -> bool {
        let end = Instant::now() + WAIT_DEADLINE;
        while !cond(self) {
            if Instant::now() >= end {
                return false;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        true
    }
}

impl Drop for SameSiteHost {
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

pub(super) struct Resp {
    pub(super) status: &'static str,
    // `state`・Cookie の値を含むヘッダの行。展開は送信の直前だけ（SECR-30・SECR-33）。
    pub(super) extra: Vec<SecretString>,
    pub(super) body: String,
}

pub(super) fn empty(status: &'static str) -> Resp {
    Resp {
        status,
        extra: vec![],
        body: String::new(),
    }
}

pub(super) fn page(status: &'static str, inner: &str) -> Resp {
    Resp {
        status,
        extra: vec![],
        body: format!(
            "<!doctype html><html><head><meta charset=\"utf-8\"><title>e2e</title></head><body>{inner}</body></html>"
        ),
    }
}

pub(super) fn redirect(location: SecretString) -> Resp {
    Resp {
        status: "303 See Other",
        extra: vec![location],
        body: String::new(),
    }
}

pub(super) fn header<'a>(head: &'a str, name: &str) -> Vec<&'a str> {
    head.split("\r\n")
        .skip(1)
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
        })
        .collect()
}

fn send(s: &mut TcpStream, role: Role, sh: &Shared, r: Resp) {
    let mut hdrs = SAFETY_HEADERS.to_string();
    if role == Role::OtherSite {
        // 別サイトからの `POST` を送るための、この役だけの違い。送り先は `Rp` の origin 1 つ。
        hdrs = hdrs.replace(
            "form-action 'self'",
            &format!("form-action {}", sh.origin(Role::Rp)),
        );
    }
    let extra: String = r
        .extra
        .iter()
        .map(|h| format!("{}\r\n", h.expose()))
        .collect();
    let resp = format!(
        "HTTP/1.1 {}\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nVary: Cookie\r\n{extra}{hdrs}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
        r.status,
        r.body.len(),
        r.body
    );
    let _ = s.write_all(resp.as_bytes());
}

fn handle(mut s: TcpStream, role: Role, _slot: Slot, sh: &Shared) {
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
            return send(&mut s, role, sh, empty("400 Bad Request"));
        }
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let Ok(head) = String::from_utf8(buf[..end].to_vec()) else {
        return send(&mut s, role, sh, empty("400 Bad Request"));
    };
    if !host_is_exact(&head, &sh.host(role)) {
        return send(&mut s, role, sh, empty("400 Bad Request"));
    }
    let mut parts = head.split("\r\n").next().unwrap_or("").split_whitespace();
    let (method, target) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    if method == "POST" {
        // 本文は使わない。閉じる前に読み切る（読まないと接続がリセットされる）。
        let len = match header(&head, "content-length").as_slice() {
            [l] => l.parse::<usize>().ok().filter(|n| *n <= MAX_BODY_BYTES),
            [] => Some(0),
            _ => None,
        };
        let Some(len) = len else {
            return send(&mut s, role, sh, empty("400 Bad Request"));
        };
        let mut got = buf.len() - (end + 4);
        while got < len {
            let Some(left) = deadline
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
            else {
                return;
            };
            let _ = s.set_read_timeout(Some(left));
            match s.read(&mut chunk) {
                Ok(0) | Err(_) => return,
                Ok(n) => got += n,
            }
        }
    }
    let resp = route(sh, role, method, target, &head);
    send(&mut s, role, sh, resp);
}

fn route(sh: &Shared, role: Role, method: &str, target: &str, head: &str) -> Resp {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let rp = sh.origin(Role::Rp);
    match (role, method, path) {
        (Role::Rp, "GET", "/") => page(
            "200 OK",
            "<a id=\"start\" href=\"/start\">start</a><form method=\"post\" action=\"/start\"><button id=\"start-post\" type=\"submit\">start</button></form>",
        ),
        (Role::Rp, "GET" | "POST", "/start") => start(sh, method, path, head),
        (Role::Rp, "GET", "/callback") => callback(sh, query, head),
        (Role::Rp, "GET", "/probe") => {
            let seen = classify(sh, head);
            sh.probes.lock().expect("lock").push(seen);
            page("200 OK", "<p id=\"probed\">probed</p>")
        }
        (Role::Op, "GET", "/authorize") => {
            sh.op.lock().expect("lock").authorize += 1;
            if sh.scene.silent() {
                back_to_rp(sh)
            } else {
                page(
                    "200 OK",
                    "<a id=\"continue\" href=\"/continue\">continue</a>",
                )
            }
        }
        (Role::Op, "GET", "/continue") => {
            sh.op.lock().expect("lock").proceed += 1;
            back_to_rp(sh)
        }
        (Role::OtherSite, "GET", "/") => page(
            "200 OK",
            &format!(
                "<a id=\"cross-get\" href=\"{rp}/start\">start</a><form method=\"post\" action=\"{rp}/start\"><button id=\"cross-post\" type=\"submit\">start</button></form>"
            ),
        ),
        _ => empty("404 Not Found"),
    }
}

fn back_to_rp(sh: &Shared) -> Resp {
    let pending = sh.pending.lock().expect("lock");
    let Some(p) = pending.as_ref() else {
        return empty("400 Bad Request");
    };
    sh.op.lock().expect("lock").returned += 1;
    redirect(SecretString::new(format!(
        "Location: {}/callback?state={}",
        sh.origin(Role::Rp),
        p.state.expose()
    )))
}

fn start(sh: &Shared, method: &str, path: &str, head: &str) -> Resp {
    let cookie = classify(sh, head);
    let post = method == "POST";
    let allowed = post.then(|| gate(sh, method, path, head));
    sh.starts.lock().expect("lock").push(StartSeen {
        post,
        site: site(head),
        cookie,
        allowed,
    });
    if allowed == Some(false) {
        return empty("403 Forbidden");
    }
    let name = format!("{}{}", case("prefix"), rand_hex(case_len("tag_chars") / 2));
    let value = SecretString::new(rand_hex(case_len("value_chars") / 2));
    let set_cookie = SecretString::new(format!(
        "Set-Cookie: {name}={}{}",
        value.expose(),
        case(&format!("issue {}", sh.config.word()))
    ));
    let state = SecretString::new(rand_hex(16));
    // 観測の対象は最初に発行した 1 つ。
    sh.pending
        .lock()
        .expect("lock")
        .get_or_insert(Pending { state, name, value });
    // `POST` は別 origin へ 303 しない（`form-action 'self'` のまま）。
    let mut resp = if sh.scene.is_return() && !post {
        redirect(SecretString::new(format!(
            "Location: {}/authorize",
            sh.origin(Role::Op)
        )))
    } else {
        page("200 OK", "<p id=\"started\">started</p>")
    };
    resp.extra.push(set_cookie);
    resp
}

/// 発行した `state` と Cookie の両方が一致するときだけ使い終えた扱いにし、消去を付ける。
fn callback(sh: &Shared, query: &str, head: &str) -> Resp {
    let cookie = classify(sh, head);
    let pending = sh.pending.lock().expect("lock");
    let state_ok = pending.as_ref().is_some_and(|p| {
        query
            .strip_prefix("state=")
            .is_some_and(|v| v == p.state.expose())
    });
    let used = state_ok && cookie == CookieKind::Match;
    let status = if used && !sh.scene.later_reject() {
        "200 OK"
    } else {
        "403 Forbidden"
    };
    let mut resp = page(status, "<p id=\"returned\">returned</p>");
    if let (true, Some(p)) = (used, pending.as_ref()) {
        resp.extra.push(SecretString::new(format!(
            "Set-Cookie: {}={}",
            p.name,
            case(&format!("clear {}", sh.config.word()))
        )));
    }
    sh.returns.lock().expect("lock").push(ReturnSeen {
        site: site(head),
        cookie,
        state_ok,
        // 応答に消去の行を実際に付けたか。
        cleared: !resp.extra.is_empty(),
        meta: fetch_meta(head),
    });
    resp
}

/// core の判定を当て、`Allow` だけを通す。同名のヘッダが 2 件以上なら通さない（`CSRF-22`）。
fn gate(sh: &Shared, method: &str, path: &str, head: &str) -> bool {
    let one = |name| match header(head, name).as_slice() {
        [] => Ok(None),
        [v] => Ok(Some(*v)),
        _ => Err(()),
    };
    let (Ok(sec_fetch_site), Ok(origin), Ok(sec_fetch_mode), Ok(sec_fetch_dest)) = (
        one("sec-fetch-site"),
        one("origin"),
        one("sec-fetch-mode"),
        one("sec-fetch-dest"),
    ) else {
        return false;
    };
    let req = CsrfGateRequest {
        method,
        path,
        sec_fetch_site,
        origin,
        sec_fetch_mode,
        sec_fetch_dest,
    };
    decide(&sh.policy, &req) == CsrfGateDecision::Allow
}

pub(super) fn site(head: &str) -> Site {
    match header(head, "sec-fetch-site").as_slice() {
        ["same-origin"] => Site::SameOrigin,
        ["cross-site"] => Site::Cross,
        ["same-site"] => Site::SameSiteOnly,
        ["none"] => Site::None,
        [] => Site::Absent,
        _ => Site::Other,
    }
}

fn fetch_meta(head: &str) -> FetchMeta {
    FetchMeta {
        mode: match header(head, "sec-fetch-mode").as_slice() {
            ["navigate"] => FetchMode::Navigate,
            ["cors"] => FetchMode::Cors,
            ["no-cors"] => FetchMode::NoCors,
            ["same-origin"] => FetchMode::SameOrigin,
            ["websocket"] => FetchMode::Websocket,
            [] => FetchMode::Absent,
            _ => FetchMode::Other,
        },
        dest: match header(head, "sec-fetch-dest").as_slice() {
            ["document"] => FetchDest::Document,
            ["empty"] => FetchDest::Empty,
            ["iframe"] => FetchDest::Iframe,
            [] => FetchDest::Absent,
            _ => FetchDest::Other,
        },
        user: match header(head, "sec-fetch-user").as_slice() {
            ["?1"] => FetchUser::True,
            ["?0"] => FetchUser::False,
            [] => FetchUser::Absent,
            _ => FetchUser::Other,
        },
    }
}

fn classify(sh: &Shared, head: &str) -> CookieKind {
    let pending = sh.pending.lock().expect("lock");
    let Some(p) = pending.as_ref() else {
        return CookieKind::Absent;
    };
    let headers = header(head, "cookie");
    let mut values = headers
        .iter()
        .flat_map(|h| h.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .filter(|(name, _)| *name == p.name)
        .map(|(_, value)| value);
    match (values.next(), values.next()) {
        (None, _) => CookieKind::Absent,
        (Some(v), None) if v == p.value.expose() => CookieKind::Match,
        _ => CookieKind::Mismatch,
    }
}

/// ブラウザでの 2 構成の比較。各回は新しい受付と新しいブラウザのセッションで流す。
pub mod scene {
    use std::ops::Deref;
    use std::time::{Duration, Instant};

    use fandhe_auth_e2e_harness::{Browser, BrowserVersion, DriverHandle};

    use super::super::same_site_record::{Outcome, SameSiteRecord};
    use super::{Config, Role, SCENES, SameSiteHost, Scene, WAIT_DEADLINE};

    /// 場面ごとの回数。
    pub const RUNS: usize = 10;

    fn wait_page(h: &DriverHandle, css: &str) -> bool {
        let end = Instant::now() + WAIT_DEADLINE;
        while Instant::now() < end {
            if h.find_elements_css(css).is_ok_and(|v| !v.is_empty()) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        false
    }

    fn open_and_click(h: &DriverHandle, url: &str, css: &str) -> Option<()> {
        h.navigate(url).ok()?;
        let found = h.find_elements_css(css).ok()?;
        h.click(found.first()?).ok()
    }

    /// 対象の要求を 1 つ起こす。観測は受付が持ち、ここでは応答（と `Set-Cookie` の保存）を待つだけ。
    fn drive(h: &DriverHandle, host: &SameSiteHost, scene: Scene) -> Option<()> {
        let rp = format!("{}/", host.origin(Role::Rp));
        let other = format!("{}/", host.origin(Role::OtherSite));
        if scene.is_return() {
            open_and_click(h, &rp, "#start")?;
            if !scene.silent() {
                if !wait_page(h, "#continue") {
                    return None;
                }
                let found = h.find_elements_css("#continue").ok()?;
                h.click(found.first()?).ok()?;
            }
            return wait_page(h, "#returned").then_some(());
        }
        // 先に 1 つ保存する。
        open_and_click(h, &rp, "#start")?;
        if !wait_page(h, "#started") {
            return None;
        }
        let (url, css) = match scene {
            Scene::StartSameGet => (&rp, "#start"),
            Scene::StartSamePost => (&rp, "#start-post"),
            Scene::StartCrossGet => (&other, "#cross-get"),
            _ => (&other, "#cross-post"),
        };
        open_and_click(h, url, css)?;
        if !host.wait_until(|x| x.starts().len() == 2) {
            return None;
        }
        // 拒否の応答は本文が無く、Cookie も出さないので待たない。
        if scene.expected_gate() == Some(false) {
            return Some(());
        }
        wait_page(h, "#started").then_some(())
    }

    fn one_run(h: &DriverHandle, config: Config, scene: Scene) -> Outcome {
        let host = SameSiteHost::start(config, scene);
        // 途中で失敗しても、受付に届いた分は記録する。
        if drive(h, &host, scene).is_some()
            && h.navigate(&format!("{}/probe", host.origin(Role::Rp)))
                .is_ok()
        {
            host.wait_until(|x| !x.probes().is_empty());
        }
        Outcome::observe(&host, scene)
    }

    /// `start` はブラウザのセッションを 1 つ作って返す。全場面を流して記録を出した後に、測り方だけを判定する。
    /// Cookie が付いたか・消えたかは記録だけで、合否にしない。
    pub fn run<H: Deref<Target = DriverHandle>, T>(
        browser: Browser,
        config: Config,
        mut start: impl FnMut() -> (H, T),
        stop: impl Fn(T),
    ) {
        let mut record = SameSiteRecord::new(browser, config, RUNS);
        for scene in SCENES {
            for _ in 0..RUNS {
                let (h, running) = start();
                record.browser_version(h.browser_version().unwrap_or(BrowserVersion::Unknown));
                record.add(scene, one_run(&h, config, scene));
                stop(running);
            }
        }
        let invalid = record.invalid_runs();
        record.finish();
        assert!(
            invalid.is_empty(),
            "measurement broken (scene, invalid runs): {invalid:?}"
        );
    }
}

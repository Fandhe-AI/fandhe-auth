//! loopback の http で `state` の Cookie（`__Host-`）がブラウザに保存・送信・消去されるかを測る受付・場面・記録
//! （`CSRF-49`・`OCL-49`。TASK-538。試験コードの中だけ）。
//!
//! host の形ごとに別の受付で流す。主の Cookie の属性は client の対照表の `Lax` の行のままで、弱めた属性は発行しない。
//! 対照は `__Host-` の名前で `Path` だけを `/probe` にした 1 つ（接頭辞の規則が効けば付かない）。
//! client のコードは通らない。結果は〔仮想〕で、実機・Safari・https に数えない（ACPT-7・ACPT-8）。
#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Instant;

use fandhe_auth_e2e_harness::{AuthenticatorKind, Browser, BrowserVersion};
use fandhe_auth_secret::SecretString;

use super::same_site_host::{CookieKind, Resp, case, empty, header, page};
use super::{HEADER_DEADLINE, MAX_HEADER_BYTES, SAFETY_HEADERS, Slot, host_is_exact, rand_hex};

/// 対照の Cookie の名前。主の Cookie の接頭辞（`case("prefix")`）では始めない。
pub const CONTROL_NAME: &str = "__Host-t538-scoped";
/// 対照の値。秘密値ではない固定の印。
const CONTROL_VALUE: &str = "1";

/// 測る host の形。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HostKind {
    Localhost,
    SubLocalhost,
    Ipv4Literal,
    Ipv6Literal,
}

pub const HOST_KINDS: [HostKind; 4] = [
    HostKind::Localhost,
    HostKind::SubLocalhost,
    HostKind::Ipv4Literal,
    HostKind::Ipv6Literal,
];

impl HostKind {
    /// 記録のキー。
    pub fn key(self) -> &'static str {
        match self {
            Self::Localhost => "localhost",
            Self::SubLocalhost => "sub_localhost",
            Self::Ipv4Literal => "ipv4_literal",
            Self::Ipv6Literal => "ipv6_literal",
        }
    }

    /// `Host` ヘッダと origin の `<host>:<port>`。
    pub fn authority(self, port: u16) -> String {
        let name = match self {
            Self::Localhost => "localhost",
            Self::SubLocalhost => "rp.localhost",
            Self::Ipv4Literal => "127.0.0.1",
            Self::Ipv6Literal => "[::1]",
        };
        format!("{name}:{port}")
    }

    pub fn bind_ip(self) -> IpAddr {
        match self {
            Self::Ipv6Literal => IpAddr::V6(Ipv6Addr::LOCALHOST),
            _ => IpAddr::V4(Ipv4Addr::LOCALHOST),
        }
    }
}

/// 対照の `Set-Cookie` の属性。主の行と `Path` だけが違う。
pub fn control_attributes() -> String {
    let issue = case("issue Lax");
    let scoped = issue.replacen("Path=/;", "Path=/probe;", 1);
    assert!(scoped != issue, "the issue row has no Path=/");
    scoped
}

/// 受けた要求の観測。値は持たない。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Step {
    Start,
    Probe { main: CookieKind, control: bool },
    Clear,
}

/// 1 回の開始で作る値。`Debug` は実装しない。
struct Issued {
    name: String,
    value: SecretString,
}

#[derive(Default)]
struct Table {
    issued: Option<Issued>,
    steps: Vec<Step>,
}

/// 要求の先頭部から応答を作る側。socket を持たない。
pub struct Responder {
    host: String,
    table: Mutex<Table>,
}

impl Responder {
    pub fn new(kind: HostKind, port: u16) -> Self {
        Self {
            host: kind.authority(port),
            table: Mutex::default(),
        }
    }

    pub fn steps(&self) -> Vec<Step> {
        self.table.lock().expect("lock").steps.clone()
    }

    /// `head`（`\r\n\r\n` の前）への応答の全体。Cookie の値を含み得る。
    pub fn respond(&self, head: &str) -> SecretString {
        render(self.route(head))
    }

    fn route(&self, head: &str) -> Resp {
        if !host_is_exact(head, &self.host) {
            return empty("400 Bad Request");
        }
        let mut parts = head.split("\r\n").next().unwrap_or("").split_whitespace();
        match (parts.next(), parts.next()) {
            (Some("GET"), Some("/")) => page("200 OK", "<a id=\"start\" href=\"/start\">start</a>"),
            (Some("GET"), Some("/start")) => self.start(),
            (Some("GET"), Some("/probe")) => self.probe(head),
            (Some("GET"), Some("/clear")) => self.clear(),
            _ => empty("404 Not Found"),
        }
    }

    fn start(&self) -> Resp {
        let case_len =
            |key| -> usize { case(key).parse().expect("length in set_cookie_cases.txt") };
        let name = format!("{}{}", case("prefix"), rand_hex(case_len("tag_chars") / 2));
        let value = SecretString::new(rand_hex(case_len("value_chars") / 2));
        let main = SecretString::new(format!(
            "Set-Cookie: {name}={}{}",
            value.expose(),
            case("issue Lax")
        ));
        let control = SecretString::new(format!(
            "Set-Cookie: {CONTROL_NAME}={CONTROL_VALUE}{}",
            control_attributes()
        ));
        let mut resp = page(
            "200 OK",
            "<p id=\"started\">started</p><a id=\"probe\" href=\"/probe\">probe</a>",
        );
        resp.extra = vec![main, control];
        let mut t = self.table.lock().expect("lock");
        t.steps.push(Step::Start);
        t.issued = Some(Issued { name, value });
        resp
    }

    fn probe(&self, head: &str) -> Resp {
        let mut t = self.table.lock().expect("lock");
        let main = t
            .issued
            .as_ref()
            .map_or(CookieKind::Absent, |i| classify(i, head));
        let control = cookies(head).any(|(name, _)| name == CONTROL_NAME);
        t.steps.push(Step::Probe { main, control });
        page(
            "200 OK",
            "<p id=\"probed\">probed</p><a id=\"clear\" href=\"/clear\">clear</a>",
        )
    }

    /// Cookie が付いたかに依らず、発行した名前の消去を返す。
    fn clear(&self) -> Resp {
        let mut t = self.table.lock().expect("lock");
        let Some(clear) = t
            .issued
            .as_ref()
            .map(|i| SecretString::new(format!("Set-Cookie: {}={}", i.name, case("clear Lax"))))
        else {
            return empty("400 Bad Request");
        };
        t.steps.push(Step::Clear);
        let mut resp = page(
            "200 OK",
            "<p id=\"cleared\">cleared</p><a id=\"probe\" href=\"/probe\">probe</a>",
        );
        resp.extra = vec![clear];
        resp
    }
}

fn cookies(head: &str) -> impl Iterator<Item = (&str, &str)> {
    header(head, "cookie")
        .into_iter()
        .flat_map(|h| h.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
}

fn classify(issued: &Issued, head: &str) -> CookieKind {
    let mut values = cookies(head)
        .filter(|(name, _)| *name == issued.name)
        .map(|(_, value)| value);
    match (values.next(), values.next()) {
        (None, _) => CookieKind::Absent,
        (Some(v), None) if v == issued.value.expose() => CookieKind::Match,
        _ => CookieKind::Mismatch,
    }
}

fn render(r: Resp) -> SecretString {
    let extra: String = r
        .extra
        .iter()
        .map(|h| format!("{}\r\n", h.expose()))
        .collect();
    SecretString::new(format!(
        "HTTP/1.1 {}\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nVary: Cookie\r\n{extra}{SAFETY_HEADERS}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
        r.status,
        r.body.len(),
        r.body
    ))
}

/// 1 つの host の形の受付。loopback にだけ bind する。
pub struct LoopbackCookieHost {
    responder: Arc<Responder>,
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl LoopbackCookieHost {
    pub fn start(kind: HostKind) -> Self {
        let listener = TcpListener::bind((kind.bind_ip(), 0)).expect("bind");
        let addr = listener.local_addr().expect("addr");
        let responder = Arc::new(Responder::new(kind, addr.port()));
        let stop = Arc::new(AtomicBool::new(false));
        let (shared, flag) = (Arc::clone(&responder), Arc::clone(&stop));
        let thread = std::thread::spawn(move || {
            for conn in listener.incoming() {
                if flag.load(Ordering::SeqCst) {
                    break;
                }
                if let Ok(s) = conn {
                    let Some(slot) = Slot::acquire() else {
                        continue;
                    };
                    let shared = Arc::clone(&shared);
                    std::thread::spawn(move || handle(s, slot, &shared));
                }
            }
        });
        Self {
            responder,
            addr,
            stop,
            thread: Some(thread),
        }
    }

    pub fn origin(&self) -> String {
        format!("http://{}", self.responder.host)
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    pub fn steps(&self) -> Vec<Step> {
        self.responder.steps()
    }
}

impl Drop for LoopbackCookieHost {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn handle(mut s: TcpStream, _slot: Slot, responder: &Responder) {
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
            let _ = s.write_all(render(empty("400 Bad Request")).expose().as_bytes());
            return;
        }
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let response = match std::str::from_utf8(&buf[..end]) {
        Ok(head) => responder.respond(head),
        Err(_) => render(empty("400 Bad Request")),
    };
    let _ = s.write_all(response.expose().as_bytes());
}

/// 有効な回は、操作を最後まで流せ、要求の列が開始・確認・消去・確認で、値の不一致が無い回。
/// Cookie が付いたか・消えたかは有効の条件に入れない。ただし 1 回目に無く、消去の後に付いた回は無効。
pub fn is_valid(driven: bool, steps: &[Step]) -> bool {
    driven
        && matches!(
            steps,
            [
                Step::Start,
                Step::Probe { main: first, .. },
                Step::Clear,
                Step::Probe { main: second, .. },
            ] if *first != CookieKind::Mismatch
                && *second != CookieKind::Mismatch
                && (*first, *second) != (CookieKind::Absent, CookieKind::Match)
        )
}

/// 主の Cookie の、`nth` 番目（0 始まり）の確認での分類。
fn probed(steps: &[Step], nth: usize) -> Option<CookieKind> {
    steps
        .iter()
        .filter_map(|s| match s {
            Step::Probe { main, .. } => Some(*main),
            _ => None,
        })
        .nth(nth)
}

/// 件数と分類だけの記録。Cookie の名前・値・URL・ポートは出さない（SECR-11・SECR-23）。
/// 形式の名前とキーは仮。途中で止まっても `completed: false` の記録を `Drop` で残す。
pub struct LoopbackRecord {
    browser: Browser,
    version: BrowserVersion,
    kind: HostKind,
    runs_per_host: usize,
    /// 操作を最後まで流せたかと、受付が見たもの。
    runs: Vec<(bool, Vec<Step>)>,
    completed: bool,
    emitted: bool,
}

impl LoopbackRecord {
    pub fn new(browser: Browser, kind: HostKind, runs_per_host: usize) -> Self {
        Self {
            browser,
            version: BrowserVersion::Unknown,
            kind,
            runs_per_host,
            runs: Vec::new(),
            completed: false,
            emitted: false,
        }
    }

    pub fn browser_version(&mut self, version: BrowserVersion) {
        self.version = version;
    }

    pub fn add(&mut self, driven: bool, steps: Vec<Step>) {
        self.runs.push((driven, steps));
    }

    /// 測り方が壊れた回と、足りない回の合計。
    pub fn invalid_runs(&self) -> usize {
        let valid = self.runs.iter().filter(|(d, s)| is_valid(*d, s)).count();
        self.runs_per_host.saturating_sub(valid)
    }

    pub fn render(&self) -> String {
        let ev = AuthenticatorKind::WebDriverVirtual.evidence();
        let major = match self.version {
            BrowserVersion::Known { major, .. } => major.to_string(),
            _ => "unknown".to_string(),
        };
        let count = |f: &dyn Fn(&[Step]) -> bool| self.runs.iter().filter(|(_, s)| f(s)).count();
        let used = |s: &[Step]| probed(s, 0) == Some(CookieKind::Match);
        format!(
            "format: fandhe-auth-e2e-state-cookie-loopback-record/1\nbrowser: {:?}\nbrowser_version_major: {major}\nevidence: {ev:?}\ncounts_as_real_device: {}\ncounts_as_safari: {}\nclient_code_exercised: false\ntransport: http loopback\nsame_site: Lax\nhost_kind: {}\nruns_per_host: {}\nruns: {}\nstored_and_sent: {}\nnot_sent: {}\ncleared: {}\nremaining_after_clear: {}\ncontrol_sent: {}\ninvalid_runs: {}\ncompleted: {}\nnote: not a pass of CSRF-49 or OCL-49; test host, no client code; not a real-device result\n",
            self.browser,
            ev.counts_as_real_device(),
            ev.counts_as_safari(),
            self.kind.key(),
            self.runs_per_host,
            self.runs.len(),
            count(&used),
            count(&|s| probed(s, 0) == Some(CookieKind::Absent)),
            count(&|s| used(s) && probed(s, 1) == Some(CookieKind::Absent)),
            count(&|s| used(s) && probed(s, 1) == Some(CookieKind::Match)),
            count(&|s| s
                .iter()
                .any(|x| matches!(x, Step::Probe { control: true, .. }))),
            self.invalid_runs(),
            self.completed,
        )
    }

    /// 全回を流し終えたときに呼ぶ。
    pub fn finish(&mut self) {
        self.completed = true;
        self.emit();
    }

    fn emit(&mut self) {
        self.emitted = true;
        let _ = write!(std::io::stdout().lock(), "\n{}", self.render());
    }
}

impl Drop for LoopbackRecord {
    fn drop(&mut self) {
        if !self.emitted {
            self.emit();
        }
    }
}

/// ブラウザでの確認。各回は新しい受付と新しいブラウザのセッションで流す。
pub mod scene {
    use std::ops::Deref;
    use std::time::{Duration, Instant};

    use fandhe_auth_e2e_harness::{Browser, BrowserVersion, DriverHandle};

    use super::{HostKind, LoopbackCookieHost, LoopbackRecord};

    /// host の形ごとの回数。ハーネスの値で、要件の値ではない。
    pub const RUNS: usize = 10;
    const WAIT_DEADLINE: Duration = Duration::from_secs(15);

    fn wait(cond: impl Fn() -> bool) -> Option<()> {
        let end = Instant::now() + WAIT_DEADLINE;
        while !cond() {
            if Instant::now() >= end {
                return None;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Some(())
    }

    fn wait_page(h: &DriverHandle, css: &str) -> Option<()> {
        wait(|| h.find_elements_css(css).is_ok_and(|v| !v.is_empty()))
    }

    fn click(h: &DriverHandle, css: &str) -> Option<()> {
        let found = h.find_elements_css(css).ok()?;
        h.click(found.first()?).ok()
    }

    fn drive(h: &DriverHandle, host: &LoopbackCookieHost) -> Option<()> {
        h.navigate(&format!("{}/", host.origin())).ok()?;
        click(h, "#start")?;
        wait_page(h, "#started")?;
        click(h, "#probe")?;
        wait_page(h, "#probed")?;
        click(h, "#clear")?;
        wait_page(h, "#cleared")?;
        click(h, "#probe")?;
        wait_page(h, "#probed")?;
        wait(|| host.steps().len() >= 4)
    }

    /// `start` はブラウザのセッションを 1 つ作って返す。記録を出した後に、測り方だけを判定する。
    pub fn run<H: Deref<Target = DriverHandle>, T>(
        browser: Browser,
        kind: HostKind,
        mut start: impl FnMut() -> (H, T),
        stop: impl Fn(T),
    ) {
        let mut record = LoopbackRecord::new(browser, kind, RUNS);
        for _ in 0..RUNS {
            let (h, running) = start();
            record.browser_version(h.browser_version().unwrap_or(BrowserVersion::Unknown));
            let host = LoopbackCookieHost::start(kind);
            // 途中で失敗しても、受付に届いた分は記録する。
            let driven = drive(&h, &host).is_some();
            record.add(driven, host.steps());
            stop(running);
        }
        record.finish();
        let invalid = record.invalid_runs();
        assert!(invalid == 0, "measurement broken: {invalid} invalid runs");
    }
}

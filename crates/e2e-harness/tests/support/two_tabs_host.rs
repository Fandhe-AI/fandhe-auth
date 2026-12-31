//! 同じブラウザの 2 つのタブで認可要求を重ねて始める受付・場面・記録（`CSRF-49`・`OCL-49`。TASK-538。試験コードの中だけ）。
//!
//! loopback の 2 役: `Rp`（`localhost`。開始・戻り・観測）と `Op`（`127.0.0.1`。認証側の代わり）。
//! `Set-Cookie` の属性は client の対照表の `Lax` の行から読む。client の開始・照合のコードは通らず、
//! 7 個の上限・1 回限りの使用・期限も模さない。要求の値は応答に反映しない。
//! 結果は〔仮想〕で、実機・Safari・https に数えない（ACPT-7・ACPT-8）。
#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Instant;

use fandhe_auth_e2e_harness::{AuthenticatorKind, Browser, BrowserVersion};
use fandhe_auth_secret::SecretString;

use super::same_site_host::{CookieKind, Resp, Site, case, empty, header, page, redirect, site};
use super::{HEADER_DEADLINE, MAX_HEADER_BYTES, SAFETY_HEADERS, Slot, host_is_exact, rand_hex};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    Rp,
    Op,
}

const ROLES: [Role; 2] = [Role::Rp, Role::Op];

/// 戻す順。値は開始の番号（0 がタブ A、1 がタブ B）。
pub const ORDERS: [[usize; 2]; 2] = [[0, 1], [1, 0]];

pub fn order_name(order: [usize; 2]) -> &'static str {
    if order == [0, 1] {
        "a_then_b"
    } else {
        "b_then_a"
    }
}

/// `/callback` への 1 要求の観測。値は持たない。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ReturnSeen {
    /// `state` が指す開始の番号。知らない `state` は `None`。
    pub entry: Option<usize>,
    pub cookie: CookieKind,
    /// もう一方の開始の Cookie が正しい値で付いていたか。
    pub other_attached: bool,
    pub cleared: bool,
    pub site: Site,
}

/// 受付が見た 1 回分。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Outcome {
    pub starts: usize,
    pub distinct_names: bool,
    /// 開始ごとの、認証側が受けた `/authorize` と `/continue` の数。
    pub op: Vec<(usize, usize)>,
    pub returns: Vec<ReturnSeen>,
    /// `/probe` の要求ごとの、付いていた `state` の Cookie の数。
    pub remaining: Vec<usize>,
}

impl Outcome {
    /// 2 件とも指定の順で成立し、片方の完了がもう片方の Cookie を壊していないか。
    pub fn both_complete(&self, order: [usize; 2]) -> bool {
        let [first, second] = self.returns.as_slice() else {
            return false;
        };
        let done = |r: &ReturnSeen, i: usize| {
            r.entry == Some(i)
                && r.cookie == CookieKind::Match
                && r.cleared
                // 同じサイトからの戻りは `CSRF-49` の前提の外。送らないブラウザの値は落とさない。
                && !matches!(r.site, Site::SameOrigin | Site::SameSiteOnly)
        };
        self.starts == 2
            && self.distinct_names
            && self.op == [(1, 1), (1, 1)]
            && done(first, order[0])
            && done(second, order[1])
            // 1 件目の戻りでは両方が残っていて、2 件目の戻りでは 1 件目が消えている。
            && first.other_attached
            && !second.other_attached
            && self.remaining == [0]
    }
}

/// 1 回の開始で作る値。`Debug` は実装しない。
struct Entry {
    state: SecretString,
    name: String,
    value: SecretString,
    authorize: usize,
    proceed: usize,
}

#[derive(Default)]
struct Table {
    entries: Vec<Entry>,
    returns: Vec<ReturnSeen>,
    remaining: Vec<usize>,
}

struct Shared {
    ports: [u16; 2],
    table: Mutex<Table>,
}

impl Shared {
    fn host(&self, r: Role) -> String {
        match r {
            Role::Rp => format!("localhost:{}", self.ports[0]),
            Role::Op => format!("127.0.0.1:{}", self.ports[1]),
        }
    }
    fn origin(&self, r: Role) -> String {
        format!("http://{}", self.host(r))
    }
}

pub struct TwoTabsHost {
    shared: Arc<Shared>,
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

impl TwoTabsHost {
    pub fn start() -> Self {
        let ls: Vec<TcpListener> = ROLES
            .iter()
            .map(|_| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind"))
            .collect();
        let ports = [0, 1].map(|i| ls[i].local_addr().expect("addr").port());
        let shared = Arc::new(Shared {
            ports,
            table: Mutex::default(),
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

    pub fn outcome(&self) -> Outcome {
        let t = self.shared.table.lock().expect("lock");
        Outcome {
            starts: t.entries.len(),
            distinct_names: t
                .entries
                .iter()
                .enumerate()
                .all(|(i, e)| t.entries[..i].iter().all(|x| x.name != e.name)),
            op: t.entries.iter().map(|e| (e.authorize, e.proceed)).collect(),
            returns: t.returns.clone(),
            remaining: t.remaining.clone(),
        }
    }
}

impl Drop for TwoTabsHost {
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

fn send(s: &mut TcpStream, r: Resp) {
    let extra: String = r
        .extra
        .iter()
        .map(|h| format!("{}\r\n", h.expose()))
        .collect();
    let resp = format!(
        "HTTP/1.1 {}\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nVary: Cookie\r\n{extra}{SAFETY_HEADERS}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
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
            return send(&mut s, empty("400 Bad Request"));
        }
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let Ok(head) = String::from_utf8(buf[..end].to_vec()) else {
        return send(&mut s, empty("400 Bad Request"));
    };
    if !host_is_exact(&head, &sh.host(role)) {
        return send(&mut s, empty("400 Bad Request"));
    }
    let mut parts = head.split("\r\n").next().unwrap_or("").split_whitespace();
    let (method, target) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let resp = route(sh, role, method, target, &head);
    send(&mut s, resp);
}

fn route(sh: &Shared, role: Role, method: &str, target: &str, head: &str) -> Resp {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    match (role, method, path) {
        (Role::Rp, "GET", "/") => page("200 OK", "<a id=\"start\" href=\"/start\">start</a>"),
        (Role::Rp, "GET", "/start") => start(sh),
        (Role::Rp, "GET", "/callback") => callback(sh, query, head),
        (Role::Rp, "GET", "/probe") => {
            let count = cookies(head)
                .filter(|(name, _)| name.starts_with(case("prefix")))
                .count();
            sh.table.lock().expect("lock").remaining.push(count);
            page("200 OK", "<p id=\"probed\">probed</p>")
        }
        (Role::Op, "GET", "/authorize") => authorize(sh, query),
        (Role::Op, "GET", "/continue") => proceed(sh, query),
        _ => empty("404 Not Found"),
    }
}

fn start(sh: &Shared) -> Resp {
    let case_len = |key| -> usize { case(key).parse().expect("length in set_cookie_cases.txt") };
    let name = format!("{}{}", case("prefix"), rand_hex(case_len("tag_chars") / 2));
    let value = SecretString::new(rand_hex(case_len("value_chars") / 2));
    let set_cookie = SecretString::new(format!(
        "Set-Cookie: {name}={}{}",
        value.expose(),
        case("issue Lax")
    ));
    let mut t = sh.table.lock().expect("lock");
    // 開始の番号。秘密値ではないので URL と本文に出す。
    let entry = t.entries.len();
    let mut resp = redirect(SecretString::new(format!(
        "Location: {}/authorize?entry={entry}",
        sh.origin(Role::Op)
    )));
    resp.extra.push(set_cookie);
    t.entries.push(Entry {
        state: SecretString::new(rand_hex(16)),
        name,
        value,
        authorize: 0,
        proceed: 0,
    });
    resp
}

fn requested<'a>(t: &'a mut Table, query: &str) -> Option<(usize, &'a mut Entry)> {
    let i: usize = query.strip_prefix("entry=")?.parse().ok()?;
    Some((i, t.entries.get_mut(i)?))
}

fn authorize(sh: &Shared, query: &str) -> Resp {
    let mut t = sh.table.lock().expect("lock");
    let Some((i, e)) = requested(&mut t, query) else {
        return empty("400 Bad Request");
    };
    e.authorize += 1;
    page(
        "200 OK",
        &format!("<a id=\"continue\" href=\"/continue?entry={i}\">continue</a>"),
    )
}

fn proceed(sh: &Shared, query: &str) -> Resp {
    let mut t = sh.table.lock().expect("lock");
    let Some((_, e)) = requested(&mut t, query) else {
        return empty("400 Bad Request");
    };
    e.proceed += 1;
    redirect(SecretString::new(format!(
        "Location: {}/callback?state={}",
        sh.origin(Role::Rp),
        e.state.expose()
    )))
}

fn cookies(head: &str) -> impl Iterator<Item = (&str, &str)> {
    header(head, "cookie")
        .into_iter()
        .flat_map(|h| h.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
}

fn classify(e: &Entry, head: &str) -> CookieKind {
    let mut values = cookies(head)
        .filter(|(name, _)| *name == e.name)
        .map(|(_, value)| value);
    match (values.next(), values.next()) {
        (None, _) => CookieKind::Absent,
        (Some(v), None) if v == e.value.expose() => CookieKind::Match,
        _ => CookieKind::Mismatch,
    }
}

/// `state` が指す開始の Cookie が一致するときだけ成立させ、その名前だけの消去を付ける。
fn callback(sh: &Shared, query: &str, head: &str) -> Resp {
    let mut t = sh.table.lock().expect("lock");
    let entry = query
        .strip_prefix("state=")
        .and_then(|state| t.entries.iter().position(|e| e.state.expose() == state));
    let cookie = entry.map_or(CookieKind::Absent, |i| classify(&t.entries[i], head));
    let other_attached = t
        .entries
        .iter()
        .enumerate()
        .any(|(i, e)| Some(i) != entry && classify(e, head) == CookieKind::Match);
    let mut resp = page("403 Forbidden", "<p id=\"returned\">returned</p>");
    if let (Some(i), CookieKind::Match) = (entry, cookie) {
        resp.status = "200 OK";
        resp.extra.push(SecretString::new(format!(
            "Set-Cookie: {}={}",
            t.entries[i].name,
            case("clear Lax")
        )));
    }
    t.returns.push(ReturnSeen {
        entry,
        cookie,
        other_attached,
        cleared: !resp.extra.is_empty(),
        site: site(head),
    });
    resp
}

/// 件数と分類だけの記録。Cookie の名前・値・`state`・URL・ポート・窓の handle は出さない（SECR-11・SECR-23）。
/// 形式の名前とキーは仮。途中で止まっても `completed: false` の記録を `Drop` で残す。
pub struct TwoTabsRecord {
    browser: Browser,
    version: BrowserVersion,
    runs_per_order: usize,
    /// 順、操作を最後まで流せたか、受付が見たもの。
    runs: Vec<([usize; 2], bool, Outcome)>,
    completed: bool,
    emitted: bool,
}

impl TwoTabsRecord {
    pub fn new(browser: Browser, runs_per_order: usize) -> Self {
        Self {
            browser,
            version: BrowserVersion::Unknown,
            runs_per_order,
            runs: Vec::new(),
            completed: false,
            emitted: false,
        }
    }

    pub fn browser_version(&mut self, version: BrowserVersion) {
        self.version = version;
    }

    pub fn add(&mut self, order: [usize; 2], driven: bool, outcome: Outcome) {
        self.runs.push((order, driven, outcome));
    }

    /// 成立しなかった回数（不足を含む）。
    pub fn failed_runs(&self) -> usize {
        ORDERS
            .into_iter()
            .map(|order| {
                let ok = self
                    .runs
                    .iter()
                    .filter(|(o, driven, x)| *o == order && *driven && x.both_complete(order))
                    .count();
                self.runs_per_order.saturating_sub(ok)
            })
            .sum()
    }

    pub fn render(&self) -> String {
        let ev = AuthenticatorKind::WebDriverVirtual.evidence();
        let major = match self.version {
            BrowserVersion::Known { major, .. } => major.to_string(),
            _ => "unknown".to_string(),
        };
        let mut o = format!(
            "format: fandhe-auth-e2e-state-cookie-two-tabs-record/1\nbrowser: {:?}\nbrowser_version_major: {major}\nevidence: {ev:?}\ncounts_as_real_device: {}\ncounts_as_safari: {}\nclient_code_exercised: false\ntransport: http loopback\nsame_site: Lax\nruns_per_order: {}\n",
            self.browser,
            ev.counts_as_real_device(),
            ev.counts_as_safari(),
            self.runs_per_order,
        );
        for order in ORDERS {
            let runs: Vec<_> = self.runs.iter().filter(|(x, ..)| *x == order).collect();
            let count = |f: &dyn Fn(bool, &Outcome) -> bool| {
                runs.iter().filter(|(_, d, x)| f(*d, x)).count()
            };
            let nth = |x: &Outcome, i: usize| x.returns.get(i).is_some_and(|r| r.other_attached);
            o.push_str(&format!(
                "order_{}: runs={} driven={} both_complete={} other_attached_first={} other_attached_second={} remaining_zero={}\n",
                order_name(order),
                runs.len(),
                count(&|d, _| d),
                count(&|d, x| d && x.both_complete(order)),
                count(&|_, x| nth(x, 0)),
                count(&|_, x| nth(x, 1)),
                count(&|_, x| x.remaining == [0]),
            ));
            o.push_str(&format!("fetch_site_{}:", order_name(order)));
            for (key, v) in [
                ("cross_site", Site::Cross),
                ("same_site", Site::SameSiteOnly),
                ("same_origin", Site::SameOrigin),
                ("none", Site::None),
                ("absent", Site::Absent),
                ("unknown", Site::Other),
            ] {
                let n = runs
                    .iter()
                    .flat_map(|(_, _, x)| &x.returns)
                    .filter(|r| r.site == v)
                    .count();
                o.push_str(&format!(" {key}={n}"));
            }
            o.push('\n');
        }
        o.push_str(&format!(
            "completed: {}\nfailed_runs: {}\nnote: not a pass of CSRF-49 or OCL-49; test host, no client code; not a real-device result\n",
            self.completed,
            self.failed_runs()
        ));
        o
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

impl Drop for TwoTabsRecord {
    fn drop(&mut self) {
        if !self.emitted {
            self.emit();
        }
    }
}

/// ブラウザでの 2 タブの確認。各回は新しい受付と新しいブラウザのセッション（残りの Cookie は 0 個）で流す。
pub mod scene {
    use std::ops::Deref;
    use std::time::{Duration, Instant};

    use fandhe_auth_e2e_harness::{Browser, BrowserVersion, DriverHandle, WindowHandle};

    use super::{ORDERS, Role, TwoTabsHost, TwoTabsRecord};

    /// 順ごとの回数。ハーネスの値で、要件の値ではない。
    pub const RUNS: usize = 10;
    const WAIT_DEADLINE: Duration = Duration::from_secs(15);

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

    fn click(h: &DriverHandle, css: &str) -> Option<()> {
        let found = h.find_elements_css(css).ok()?;
        h.click(found.first()?).ok()
    }

    /// 2 つのタブの開始を両方済ませて認証側のページで待たせ、指定の順に戻す。
    fn drive(h: &DriverHandle, host: &TwoTabsHost, order: [usize; 2]) -> Option<()> {
        let a = h.current_window().ok()?;
        let b = h.new_tab().ok()?;
        let tabs: [WindowHandle; 2] = [a, b];
        for tab in &tabs {
            h.switch_to_window(tab).ok()?;
            h.navigate(&format!("{}/", host.origin(Role::Rp))).ok()?;
            click(h, "#start")?;
            wait_page(h, "#continue").then_some(())?;
        }
        for i in order {
            h.switch_to_window(&tabs[i]).ok()?;
            click(h, "#continue")?;
            wait_page(h, "#returned").then_some(())?;
        }
        h.navigate(&format!("{}/probe", host.origin(Role::Rp)))
            .ok()?;
        wait_page(h, "#probed").then_some(())
    }

    /// `start` はブラウザのセッションを 1 つ作って返す。全回を流して記録を出した後に判定する。
    pub fn run<H: Deref<Target = DriverHandle>, T>(
        browser: Browser,
        mut start: impl FnMut() -> (H, T),
        stop: impl Fn(T),
    ) {
        let mut record = TwoTabsRecord::new(browser, RUNS);
        for order in ORDERS {
            for _ in 0..RUNS {
                let (h, running) = start();
                record.browser_version(h.browser_version().unwrap_or(BrowserVersion::Unknown));
                let host = TwoTabsHost::start();
                // 途中で失敗しても、受付に届いた分は記録する。
                let driven = drive(&h, &host, order).is_some();
                record.add(order, driven, host.outcome());
                stop(running);
            }
        }
        record.finish();
        let failed = record.failed_runs();
        assert!(failed == 0, "two-tab runs not completed: {failed}");
    }
}

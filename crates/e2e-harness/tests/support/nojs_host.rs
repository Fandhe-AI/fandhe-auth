//! JavaScript 無効の実ブラウザの試験用の受付と画面（TASK-771 7/8、`UISF-35`・`UISF-8` の一部。試験コードの中だけ。crate の公開 API にしない）。
//!
//! 本番の画面・受付ではない。loopback にだけ bind し、経路ごとの到達の回数を数えるだけで、認証・CSRF の判定はしない
//! （判定は本体・組込み先の担当。試験用の受付で真似ない）。`Origin` は分類して数え、記録に出す。
//! 要求の本文は解釈しない（読み捨てる）。応答は固定のリテラルで、要求の値を反映しない。`Set-Cookie` は出さない。
//! 画面は 3 つとも同じ操作（`navigator.credentials.create`）にした試験用の単純化で、本番の画面の作りを示すものではない。
//! 待ち時間・期限は試験の安全上の暫定値で、要件の値ではない（PoC の値を写さない）。
#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use fandhe_auth_e2e_harness::{
    Browser, DriverHandle, Protocol, Transport, VirtualAuthenticatorOptions,
};

use super::nojs_record::{NojsRecord, ScreenRow};
use super::{HEADER_DEADLINE, MAX_HEADER_BYTES, SAFETY_HEADERS, Slot, host_is_exact};

/// 捨てる本文の上限。超えた分は読まない。
const MAX_DRAIN_BYTES: usize = 4 * 1024;
/// JavaScript 無効の後の待ち。暫定値。
pub const SETTLE: Duration = Duration::from_secs(2);
/// 数の変化を待つ期限。暫定値。
pub const POLL_DEADLINE: Duration = Duration::from_secs(10);

/// passkey の操作を持つ画面。
pub const SCREENS: [&str; 3] = ["/login", "/reauth", "/passkey/add"];

const GUIDE: &str = "<noscript><p id=\"js-required\">JavaScript is required.</p></noscript>";
const SCRIPT_TAG: &str = "<script src=\"/static/page.js\"></script>";

const PAGE_JS: &str = "fetch('/probe').catch(function(){});\
var b=document.getElementById('passkey-op');\
if(b){b.addEventListener('click',function(){\
fetch('/op/begin',{method:'POST'}).then(function(){\
var c=new Uint8Array(32),u=new Uint8Array(16);crypto.getRandomValues(c);crypto.getRandomValues(u);\
return navigator.credentials.create({publicKey:{challenge:c,rp:{id:'localhost',name:'e2e'},\
user:{id:u,name:'e2e',displayName:'e2e'},pubKeyCredParams:[{type:'public-key',alg:-7}],\
authenticatorSelection:{residentKey:'required',userVerification:'required'}}});\
}).then(function(){return fetch('/op/finish',{method:'POST'});}).catch(function(){});});}";

/// 経路ごとの到達の回数。
#[derive(Default)]
pub struct Counts {
    pub shown: AtomicUsize,
    pub page_js: AtomicUsize,
    pub probe: AtomicUsize,
    pub op_begin: AtomicUsize,
    pub op_finish: AtomicUsize,
    pub other_changing: AtomicUsize,
    pub post_logout: AtomicUsize,
    pub post_revoke: AtomicUsize,
    pub get_logout: AtomicUsize,
    pub get_revoke: AtomicUsize,
    pub done: AtomicUsize,
    pub barrier: AtomicUsize,
    pub origin_own: AtomicUsize,
    pub origin_null: AtomicUsize,
    pub origin_none: AtomicUsize,
    pub origin_other: AtomicUsize,
}

fn get(a: &AtomicUsize) -> usize {
    a.load(Ordering::SeqCst)
}

fn bump(a: &AtomicUsize) {
    a.fetch_add(1, Ordering::SeqCst);
}

pub struct NojsHost {
    port: u16,
    stop: Arc<AtomicBool>,
    counts: Arc<Counts>,
    thread: Option<JoinHandle<()>>,
}

impl NojsHost {
    pub fn start() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let stop = Arc::new(AtomicBool::new(false));
        let counts = Arc::new(Counts::default());
        let (flag, c) = (Arc::clone(&stop), Arc::clone(&counts));
        let thread = std::thread::spawn(move || {
            for conn in listener.incoming() {
                if flag.load(Ordering::SeqCst) {
                    break;
                }
                if let Ok(s) = conn {
                    let Some(slot) = Slot::acquire() else {
                        continue;
                    };
                    let c = Arc::clone(&c);
                    std::thread::spawn(move || handle(s, port, slot, &c));
                }
            }
        });
        Self {
            port,
            stop,
            counts,
            thread: Some(thread),
        }
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// `http://localhost:<port>`。navigate にだけ使い、記録・誤りに出さない。
    pub fn origin(&self) -> String {
        format!("http://localhost:{}", self.port)
    }

    pub fn counts(&self) -> &Counts {
        &self.counts
    }

    /// 状態を変える要求（passkey の操作の開始・終了と、未知の非 GET）の合計。
    pub fn state_changing(&self) -> usize {
        let c = &self.counts;
        get(&c.op_begin) + get(&c.op_finish) + get(&c.other_changing)
    }

    pub fn probe(&self) -> usize {
        get(&self.counts.probe)
    }

    pub fn barrier(&self) -> usize {
        get(&self.counts.barrier)
    }

    pub fn done(&self) -> usize {
        get(&self.counts.done)
    }

    pub fn op_begin(&self) -> usize {
        get(&self.counts.op_begin)
    }
}

impl Drop for NojsHost {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(SocketAddr::from((Ipv4Addr::LOCALHOST, self.port)));
        if let Some(t) = self.thread.take() {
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

fn page(body: &str) -> String {
    format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>e2e</title></head><body>{body}{GUIDE}{SCRIPT_TAG}</body></html>"
    )
}

/// passkey の操作を持つ画面（form の外に button を置く）。
pub fn screen_html() -> String {
    page("<button type=\"button\" id=\"passkey-op\">go</button>")
}

/// ログアウトと失効の画面（素の form の POST。`action` は固定）。
pub fn account_html() -> String {
    page(
        "<form method=\"post\" action=\"/logout\"><button type=\"submit\">logout</button></form>\
<form method=\"post\" action=\"/sessions/revoke-others\"><button type=\"submit\">revoke</button></form>",
    )
}

fn respond(s: &mut TcpStream, status: &str, ctype: &str, extra: &str, body: &str) {
    let headers = SAFETY_HEADERS.replace(
        "default-src 'none';",
        "default-src 'none'; connect-src 'self';",
    );
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nCache-Control: no-store\r\n{extra}{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = s.write_all(resp.as_bytes());
}

/// 要求の本文を解釈せずに読み捨てる（閉じるときの RST で応答が失われないように）。
fn drain(s: &mut TcpStream, buffered: usize, head: &str, deadline: Instant) {
    let want = match header(head, "content-length").as_slice() {
        [l] => l.parse::<usize>().unwrap_or(0).min(MAX_DRAIN_BYTES),
        _ => 0,
    };
    let mut got = buffered;
    let mut chunk = [0u8; 1024];
    while got < want {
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

fn handle(mut s: TcpStream, port: u16, _slot: Slot, c: &Counts) {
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
            return respond(&mut s, "400 Bad Request", "text/plain", "", "");
        }
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let head = String::from_utf8_lossy(&buf[..end]).into_owned();
    let mut parts = head.split("\r\n").next().unwrap_or("").split_whitespace();
    let (method, path) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let own_origin = format!("http://localhost:{port}");
    if !host_is_exact(&head, &format!("localhost:{port}")) {
        return respond(&mut s, "400 Bad Request", "text/plain", "", "");
    }
    let html = "text/html; charset=utf-8";
    if method == "GET" {
        match path {
            "/login" | "/reauth" | "/passkey/add" => {
                bump(&c.shown);
                return respond(&mut s, "200 OK", html, "", &screen_html());
            }
            "/account" => {
                bump(&c.shown);
                return respond(&mut s, "200 OK", html, "", &account_html());
            }
            "/static/page.js" => {
                bump(&c.page_js);
                return respond(&mut s, "200 OK", "text/javascript", "", PAGE_JS);
            }
            "/probe" => {
                bump(&c.probe);
                return respond(&mut s, "204 No Content", "text/plain", "", "");
            }
            "/done" => {
                bump(&c.done);
                return respond(&mut s, "200 OK", html, "", &page("done"));
            }
            "/barrier" => {
                bump(&c.barrier);
                return respond(&mut s, "200 OK", html, "", &page("barrier"));
            }
            "/logout" => {
                bump(&c.get_logout);
                return respond(&mut s, "405 Method Not Allowed", "text/plain", "", "");
            }
            "/sessions/revoke-others" => {
                bump(&c.get_revoke);
                return respond(&mut s, "405 Method Not Allowed", "text/plain", "", "");
            }
            _ => return respond(&mut s, "404 Not Found", "text/plain", "", ""),
        }
    }
    // 非 GET。本文は読み捨てる。
    drain(&mut s, buf.len() - (end + 4), &head, deadline);
    match (method, path) {
        ("POST", "/op/begin") => {
            bump(&c.op_begin);
            respond(&mut s, "204 No Content", "text/plain", "", "")
        }
        ("POST", "/op/finish") => {
            bump(&c.op_finish);
            respond(&mut s, "204 No Content", "text/plain", "", "")
        }
        ("POST", "/logout") | ("POST", "/sessions/revoke-others") => {
            bump(if path == "/logout" {
                &c.post_logout
            } else {
                &c.post_revoke
            });
            // CSRF の判定はしない。分類して数えるだけ。
            bump(match header(&head, "origin").as_slice() {
                [] => &c.origin_none,
                [o] if *o == own_origin => &c.origin_own,
                ["null"] => &c.origin_null,
                _ => &c.origin_other,
            });
            respond(
                &mut s,
                "303 See Other",
                "text/plain",
                "Location: /done\r\n",
                "",
            )
        }
        _ => {
            bump(&c.other_changing);
            respond(&mut s, "404 Not Found", "text/plain", "", "")
        }
    }
}

fn opts() -> VirtualAuthenticatorOptions {
    // 試験の値。PoC の値（QP-1）であり要件の値ではない。
    VirtualAuthenticatorOptions {
        protocol: Protocol::Ctap2,
        transport: Transport::Internal,
        has_resident_key: true,
        has_user_verification: true,
        is_user_verified: true,
    }
}

fn wait_until(deadline: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + deadline;
    while Instant::now() < end {
        if cond() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    cond()
}

fn button(h: &DriverHandle, selector: &str) {
    let els = h.find_elements_css(selector).expect("find");
    assert_eq!(
        els.len(),
        1,
        "expected exactly one element for a fixed selector"
    );
    h.click(&els[0]).expect("click");
}

/// JavaScript 無効のセッション `js_off` と、陽性対照の有効のセッション `js_on` を流す（`UISF-35`。〔仮想〕）。
pub fn run(js_off: &DriverHandle, js_on: &DriverHandle, browser: Browser) {
    let version = js_off
        .browser_version()
        .unwrap_or(fandhe_auth_e2e_harness::BrowserVersion::Unknown);
    let mut rec = NojsRecord::new(browser, version);

    // JavaScript 無効。
    let host = NojsHost::start();
    let aid = js_off
        .add_virtual_authenticator(&opts())
        .expect("authenticator");
    let mut p1_ok = true;
    let mut off_clean = true;
    for path in SCREENS {
        let (probe0, changing0) = (host.probe(), host.state_changing());
        js_off
            .navigate(&format!("{}{path}", host.origin()))
            .expect("navigate");
        let guide = js_off
            .find_elements_css("#js-required")
            .expect("find")
            .len();
        button(js_off, "#passkey-op");
        std::thread::sleep(SETTLE);
        let b0 = host.barrier();
        js_off
            .navigate(&format!("{}/barrier", host.origin()))
            .expect("navigate barrier");
        let barrier_seen = wait_until(POLL_DEADLINE, || host.barrier() > b0);
        let creds = js_off.credentials(&aid).expect("credentials").len();
        let row = ScreenRow {
            name: path,
            guide,
            state_changing: host.state_changing() - changing0,
            credentials: creds,
            probe: host.probe() - probe0,
        };
        p1_ok &= row.probe == 0 && row.guide == 1 && barrier_seen;
        off_clean &= row.state_changing == 0 && row.credentials == 0;
        rec.js_off_screen(row);
    }
    let mut forms_ok = true;
    for (selector, post, get_n) in [
        (
            "form[action=\"/logout\"] button",
            &host.counts().post_logout,
            &host.counts().get_logout,
        ),
        (
            "form[action=\"/sessions/revoke-others\"] button",
            &host.counts().post_revoke,
            &host.counts().get_revoke,
        ),
    ] {
        js_off
            .navigate(&format!("{}/account", host.origin()))
            .expect("navigate account");
        let before = js_off.current_url().expect("url");
        let done0 = host.done();
        button(js_off, selector);
        let reached = wait_until(POLL_DEADLINE, || host.done() > done0);
        let moved = js_off.current_url().expect("url") != before;
        let (p, g) = (get(post), get(get_n));
        forms_ok &= p == 1 && g == 0 && reached && moved;
        rec.form_row(selector_name(selector), p, g, moved, host.done());
    }
    let c = host.counts();
    rec.origin_classes(
        get(&c.origin_own),
        get(&c.origin_null),
        get(&c.origin_none),
        get(&c.origin_other),
    );
    let probe_total = host.probe();
    rec.set_p1(p1_ok && probe_total == 0);
    drop(host);

    // JavaScript 有効の陽性対照（P2）。
    let host = NojsHost::start();
    let aid = js_on
        .add_virtual_authenticator(&opts())
        .expect("authenticator");
    let mut p2_ok = true;
    for (i, path) in SCREENS.into_iter().enumerate() {
        js_on
            .navigate(&format!("{}{path}", host.origin()))
            .expect("navigate");
        let guide = js_on.find_elements_css("#js-required").expect("find").len();
        button(js_on, "#passkey-op");
        wait_until(POLL_DEADLINE, || {
            host.op_begin() > i && js_on.credentials(&aid).map_or(0, |v| v.len()) > i
        });
        let creds = js_on.credentials(&aid).expect("credentials").len();
        rec.js_on_screen(ScreenRow {
            name: path,
            guide,
            state_changing: host.state_changing(),
            credentials: creds,
            probe: host.probe(),
        });
        p2_ok &= guide == 0 && host.op_begin() == i + 1 && creds == i + 1;
    }
    p2_ok &= host.probe() >= 1;
    rec.set_p2(p2_ok);
    drop(host);

    let valid = rec.p1() && rec.p2();
    rec.set_comparison_valid(valid);
    let (p1, p2) = (rec.p1(), rec.p2());
    // 失敗の文言には数だけを入れる（URL・ポート・ID は入れない）。
    assert!(
        p1,
        "P1 failed: JavaScript-off session was not shown to be inert (see record)"
    );
    assert!(
        p2,
        "P2 failed: JavaScript-on control did not act (see record)"
    );
    assert!(
        off_clean,
        "state-changing request or credential with JavaScript off (see record)"
    );
    assert!(
        forms_ok,
        "plain form flow did not work with JavaScript off (see record)"
    );
    rec.finish();
}

fn selector_name(selector: &str) -> &'static str {
    if selector.contains("revoke") {
        "revoke_others"
    } else {
        "logout"
    }
}

pub fn browser_label(b: Browser) -> String {
    format!("{b:?}")
}

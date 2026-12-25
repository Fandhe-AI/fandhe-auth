//! 招待の開始（`POST /invite/start`）を受ける試験用の受付（TASK-246 6/6。試験コードの中だけ。crate の公開 API にしない）。
//! 台帳を渡して起動したときだけ、登録の options と完了の 2 経路も受ける（判定は `invite_finish.rs`）。
//!
//! 本番の受付ではない。loopback にだけ bind し、判定は引数で差し込む（段階 A は固定の応答、本体の判定は後続）。
//! 招待の登録の画面は passkey の wasm を読む画面（`CSRF-29`）に当たるという読みで `connect-src 'self'` だけを足す。
//! wasm は読まないので `'wasm-unsafe-eval'` は足さない。`Set-Cookie` は出さない（`__Host-reg` は組込み先）。
//! 本文の上限・期限は試験の安全上の値で、要件の値ではない。
#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::JoinHandle;
use std::time::Instant;

use fandhe_auth_secret::SecretString;

use super::invite_finish::Ledger;
use super::{HEADER_DEADLINE, MAX_HEADER_BYTES, SAFETY_HEADERS, Slot, host_is_exact};

/// 本文の上限。試験の安全上の値。
const MAX_BODY_BYTES: usize = 4 * 1024;

/// 招待の値を受け、受理なら true を返す判定。
pub type Decide = Arc<dyn Fn(&SecretString) -> bool + Send + Sync>;

#[derive(Default)]
struct Counts {
    decided: AtomicUsize,
    accepted: AtomicUsize,
    rejected: AtomicUsize,
}

pub struct InviteHost {
    port: u16,
    stop: Arc<AtomicBool>,
    counts: Arc<Counts>,
    thread: Option<JoinHandle<()>>,
}

impl InviteHost {
    /// 開始だけを受ける。登録の 2 経路は 404。
    pub fn start(decide: Decide) -> Self {
        Self::serve(decide, None)
    }

    /// 開始の受理の後に、台帳の登録の options と完了も受ける。
    pub fn start_with_registration(decide: Decide, ledger: Arc<Ledger>) -> Self {
        Self::serve(decide, Some(ledger))
    }

    fn serve(decide: Decide, ledger: Option<Arc<Ledger>>) -> Self {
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
                    let (d, c) = (Arc::clone(&decide), Arc::clone(&c));
                    let l = ledger.clone();
                    std::thread::spawn(move || handle(s, port, slot, &*d, &c, l.as_deref()));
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

    pub fn origin(&self) -> String {
        format!("http://localhost:{}", self.port)
    }

    /// 判定まで届いた回数。
    pub fn decided(&self) -> usize {
        self.counts.decided.load(Ordering::SeqCst)
    }

    pub fn accepted(&self) -> usize {
        self.counts.accepted.load(Ordering::SeqCst)
    }

    pub fn rejected(&self) -> usize {
        self.counts.rejected.load(Ordering::SeqCst)
    }
}

impl Drop for InviteHost {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(SocketAddr::from((Ipv4Addr::LOCALHOST, self.port)));
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// 試験用の招待の値。実行時に OS の乱数源（Linux の `/dev/urandom`。この試験は Linux のみが対象）から作る（固定の値をコミットしない）。
/// 読めないときは、経路を示す固定の文言で失敗する（値は出さない）。
pub fn fresh_invite() -> SecretString {
    let mut b = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .expect("OS random source /dev/urandom is not readable (e2e invite tests need Linux)");
    SecretString::new(b.iter().map(|x| format!("{x:02x}")).collect::<String>())
}

enum Route<'a> {
    Start,
    Options(&'a Ledger),
    Finish(&'a Ledger),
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

fn respond(s: &mut TcpStream, status: &str, ctype: &str, body: &str) {
    // CSP は既存の値に connect-src 'self' だけを足す（fetch を同一 origin に限って通す）。
    let headers = SAFETY_HEADERS.replace(
        "default-src 'none';",
        "default-src 'none'; connect-src 'self';",
    );
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nCache-Control: no-store\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = s.write_all(resp.as_bytes());
}

fn handle(
    mut s: TcpStream,
    port: u16,
    _slot: Slot,
    decide: &(dyn Fn(&SecretString) -> bool + Send + Sync),
    counts: &Counts,
    ledger: Option<&Ledger>,
) {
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
            respond(&mut s, "400 Bad Request", "text/plain", "");
            return;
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
        return respond(&mut s, "400 Bad Request", "text/plain", "");
    }
    if path == "/" && method == "GET" {
        return respond(
            &mut s,
            "200 OK",
            "text/html; charset=utf-8",
            "<!doctype html><html><head><meta charset=\"utf-8\"><title>e2e</title></head><body>e2e</body></html>",
        );
    }
    let route = match (path, ledger) {
        ("/invite/start", _) => Route::Start,
        ("/invite/register/options", Some(l)) => Route::Options(l),
        ("/invite/register/finish", Some(l)) => Route::Finish(l),
        _ => return respond(&mut s, "404 Not Found", "text/plain", ""),
    };
    if method != "POST" {
        return respond(&mut s, "405 Method Not Allowed", "text/plain", "");
    }
    // Origin は 1 件で自分の origin と完全一致。違えば 403・本文なし（CSRF-1）。
    if !matches!(header(&head, "origin").as_slice(), [o] if *o == own_origin) {
        return respond(&mut s, "403 Forbidden", "text/plain", "");
    }
    let len = match header(&head, "content-length").as_slice() {
        [l] => l.parse::<usize>().ok().filter(|n| *n <= MAX_BODY_BYTES),
        _ => None,
    };
    let Some(len) = len else {
        return respond(&mut s, "400 Bad Request", "text/plain", "");
    };
    let mut body = buf[end + 4..].to_vec();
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
    let json = serde_json::from_slice::<serde_json::Value>(&body).ok();
    match route {
        Route::Start => start_route(&mut s, json, decide, counts, ledger),
        Route::Options(l) => match json.map(|_| l.issue()) {
            None => respond(&mut s, "400 Bad Request", "text/plain", ""),
            Some(None) => register_failed(&mut s),
            Some(Some(options)) => respond(&mut s, "200 OK", "application/json", &options),
        },
        Route::Finish(l) => match json.map(|v| l.finish(&v, &own_origin)) {
            None => respond(&mut s, "400 Bad Request", "text/plain", ""),
            Some(false) => register_failed(&mut s),
            Some(true) => respond(&mut s, "200 OK", "application/json", "{}"),
        },
    }
}

/// `THRT-25`: 登録の失敗は 1 種類で、理由を返さない（状態コードは試験用の仮の値）。
fn register_failed(s: &mut TcpStream) {
    respond(
        s,
        "401 Unauthorized",
        "application/json",
        "{\"error\":\"register_failed\"}",
    );
}

fn start_route(
    s: &mut TcpStream,
    json: Option<serde_json::Value>,
    decide: &(dyn Fn(&SecretString) -> bool + Send + Sync),
    counts: &Counts,
    ledger: Option<&Ledger>,
) {
    // 招待の値は本文だけで受け、読んだ直後に SecretString へ入れる。
    let invite = json.and_then(|v| {
        v.get("invite")
            .and_then(|i| i.as_str().map(SecretString::new))
    });
    let Some(invite) = invite else {
        return respond(s, "400 Bad Request", "text/plain", "");
    };
    counts.decided.fetch_add(1, Ordering::SeqCst);
    if decide(&invite) {
        counts.accepted.fetch_add(1, Ordering::SeqCst);
        if let Some(l) = ledger {
            l.arm();
        }
        respond(s, "200 OK", "application/json", "{}");
    } else {
        counts.rejected.fetch_add(1, Ordering::SeqCst);
        // THRT-25: 外へ出す失敗は 1 種類で、理由を返さない。
        respond(
            s,
            "401 Unauthorized",
            "application/json",
            "{\"error\":\"invite_invalid\"}",
        );
    }
}

/// 2 つのセッションから招待の開始が届くことの確認（固定の応答。段階 A。招待の再使用の拒否を示す試験ではない）。
/// A は受理される値、B は別の値（固定の応答では拒否）を送る。
pub mod two_sessions {
    use std::sync::Arc;

    use fandhe_auth_e2e_harness::{
        Browser, DriverHandle, InviteStartObservation, post_invite_start_once,
    };

    use super::{InviteHost, fresh_invite};
    use crate::support::invite_record::{DecisionSource, InviteRecord};

    pub fn run(a: &DriverHandle, b: &DriverHandle, browser: Browser) {
        let known = fresh_invite();
        let other = fresh_invite();
        let known_for_decide = known.clone();
        let host = InviteHost::start(Arc::new(move |v| v.expose() == known_for_decide.expose()));
        let mut rec = InviteRecord::new(
            browser,
            a.browser_version()
                .unwrap_or(fandhe_auth_e2e_harness::BrowserVersion::Unknown),
            DecisionSource::FixedAnswer,
        );
        for h in [a, b] {
            h.navigate(&host.origin()).expect("navigate");
        }
        let first = post_invite_start_once(a, &host.origin(), Some(&known)).expect("post a");
        let second = post_invite_start_once(b, &host.origin(), Some(&other)).expect("post b");
        rec.trial(first, second);
        assert_eq!(first, InviteStartObservation::Accepted);
        assert!(second.is_rejection(), "second was not a rejection");
        // サーバーの判定まで 2 件が届いたこと（空振りの排除）。
        assert_eq!(host.decided(), 2);
        assert_eq!(host.accepted(), 1);
        assert_eq!(host.rejected(), 1);
        rec.finish();
    }
}

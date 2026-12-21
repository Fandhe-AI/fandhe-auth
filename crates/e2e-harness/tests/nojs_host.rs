//! JavaScript 無効の試験用の受付（`support::nojs_host`）の試験。ブラウザなしで流せる（TASK-771 7/8）。
//!
//! 結果は受付の振る舞いの確認で、E2E の合格に数えない（ACPT-7）。
#![cfg(unix)]

mod support;

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpStream};
use std::sync::atomic::Ordering;
use std::time::Duration;

use support::nojs_host::NojsHost;

/// 生の要求を送り、応答の全文を返す。`host` が None なら正しい Host を付ける。
fn send(h: &NojsHost, method: &str, path: &str, host: Option<&str>) -> String {
    let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, h.port())).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    let host = host
        .map(str::to_owned)
        .unwrap_or_else(|| format!("localhost:{}", h.port()));
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nOrigin: null\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    s.write_all(req.as_bytes()).expect("write");
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

fn status(resp: &str) -> &str {
    resp.lines().next().unwrap_or("")
}

#[test]
fn screens_and_static_routes_respond_with_fixed_pages() {
    let h = NojsHost::start();
    for p in ["/login", "/reauth", "/passkey/add", "/account"] {
        let r = send(&h, "GET", p, None);
        assert!(status(&r).contains("200"), "{p}");
        assert!(r.contains("id=\"js-required\""));
        assert!(r.contains("src=\"/static/page.js\""));
    }
    assert!(status(&send(&h, "GET", "/static/page.js", None)).contains("200"));
    assert!(status(&send(&h, "GET", "/nope", None)).contains("404"));
    assert_eq!(h.counts().shown.load(Ordering::SeqCst), 4);
}

#[test]
fn get_on_state_changing_routes_is_405_and_counted_as_get() {
    let h = NojsHost::start();
    assert!(status(&send(&h, "GET", "/logout", None)).contains("405"));
    assert!(status(&send(&h, "GET", "/sessions/revoke-others", None)).contains("405"));
    let c = h.counts();
    assert_eq!(c.get_logout.load(Ordering::SeqCst), 1);
    assert_eq!(c.get_revoke.load(Ordering::SeqCst), 1);
    assert_eq!(c.post_logout.load(Ordering::SeqCst), 0);
    assert_eq!(c.post_revoke.load(Ordering::SeqCst), 0);
}

#[test]
fn form_posts_redirect_and_classify_origin_without_deciding() {
    let h = NojsHost::start();
    let r = send(&h, "POST", "/logout", None);
    assert!(status(&r).contains("303"));
    assert!(r.contains("Location: /done"));
    assert!(status(&send(&h, "POST", "/sessions/revoke-others", None)).contains("303"));
    let c = h.counts();
    assert_eq!(c.post_logout.load(Ordering::SeqCst), 1);
    assert_eq!(c.post_revoke.load(Ordering::SeqCst), 1);
    assert_eq!(c.origin_null.load(Ordering::SeqCst), 2);
    assert_eq!(c.origin_own.load(Ordering::SeqCst), 0);
}

#[test]
fn unknown_non_get_is_404_and_counted_as_state_changing() {
    let h = NojsHost::start();
    assert!(status(&send(&h, "POST", "/unknown", None)).contains("404"));
    assert!(status(&send(&h, "PUT", "/login", None)).contains("404"));
    assert_eq!(h.counts().other_changing.load(Ordering::SeqCst), 2);
    assert_eq!(h.state_changing(), 2);
    assert!(status(&send(&h, "POST", "/op/begin", None)).contains("204"));
    assert!(status(&send(&h, "POST", "/op/finish", None)).contains("204"));
    assert_eq!(h.state_changing(), 4);
}

#[test]
fn host_mismatch_is_400_and_counts_nothing() {
    let h = NojsHost::start();
    let r = send(&h, "GET", "/login", Some("evil.example"));
    assert!(status(&r).contains("400"));
    assert_eq!(h.counts().shown.load(Ordering::SeqCst), 0);
}

#[test]
fn csp_allows_only_same_origin_scripts_and_connections() {
    let h = NojsHost::start();
    let r = send(&h, "GET", "/login", None);
    assert!(r.contains("connect-src 'self'"));
    assert!(r.contains("script-src 'self'"));
    assert!(!r.contains("unsafe-"));
    assert!(!r.to_ascii_lowercase().contains("set-cookie"));
}

#[test]
fn pages_have_no_inline_script_or_event_attributes() {
    for html in [
        support::nojs_host::screen_html(),
        support::nojs_host::account_html(),
    ] {
        let lower = html.to_ascii_lowercase();
        assert_eq!(lower.matches("<script").count(), 1);
        assert!(lower.contains("<script src=\"/static/page.js\"></script>"));
        assert!(
            !lower.contains(" onclick")
                && !lower.contains(" onload")
                && !lower.contains(" onsubmit")
        );
    }
}

//! 招待の開始の受付（試験用）と記録の試験。ブラウザ不要（TASK-246 6/6 段階 A）。
//!
//! 受付は試験コードの中の模擬で、本体の判定ではない。ここが通っても `LIFE-4`・`LIFE-9` の合格に数えない（ACPT-7）。
#![cfg(unix)]

mod support;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;

use fandhe_auth_e2e_harness::{Browser, BrowserVersion};
use fandhe_auth_secret::SecretString;
use support::invite_host::{InviteHost, fresh_invite};
use support::invite_record::{DecisionSource, InviteRecord};

/// 受理する招待を実行時に作り、受付と一緒に返す（SECR-23: 固定の値を置かない）。
fn host_accepting() -> (InviteHost, SecretString) {
    let known = fresh_invite();
    let k = known.clone();
    (
        InviteHost::start(Arc::new(move |s| s.expose() == k.expose())),
        known,
    )
}

/// 要求本文（招待の値を実行時の値から組み立てる）。
fn body_of(invite: &SecretString) -> String {
    format!(r#"{{"invite":"{}"}}"#, invite.expose())
}

/// 生の要求を送り、応答全体を返す。
fn send(host: &InviteHost, raw: &str) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", host.port())).expect("connect");
    s.write_all(raw.as_bytes()).expect("write");
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

fn post(host: &InviteHost, host_hdr: &str, origin: Option<&str>, body: &str) -> String {
    let o = origin
        .map(|o| format!("Origin: {o}\r\n"))
        .unwrap_or_default();
    send(
        host,
        &format!(
            "POST /invite/start HTTP/1.1\r\nHost: {host_hdr}\r\n{o}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    )
}

fn good(host: &InviteHost, body: &str) -> String {
    post(
        host,
        &format!("localhost:{}", host.port()),
        Some(&host.origin()),
        body,
    )
}

#[test]
fn a_correct_request_reaches_the_decision_once() {
    let (host, known) = host_accepting();
    let r = good(&host, &body_of(&known));
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    assert_eq!(
        (host.decided(), host.accepted(), host.rejected()),
        (1, 1, 0)
    );
}

#[test]
fn a_rejected_decision_returns_401_with_one_error_kind() {
    let (host, _known) = host_accepting();
    let r = good(&host, &body_of(&fresh_invite()));
    assert!(r.starts_with("HTTP/1.1 401"), "{r}");
    assert!(r.ends_with(r#"{"error":"invite_invalid"}"#), "{r}");
    assert_eq!((host.decided(), host.rejected()), (1, 1));
}

#[test]
fn malformed_requests_never_reach_the_decision() {
    let (host, known) = host_accepting();
    let valid = body_of(&known);
    let p = host.port();
    let own = host.origin();
    let r = post(&host, "evil.example", Some(&own), &valid);
    assert!(r.starts_with("HTTP/1.1 400"), "{r}");
    let r = post(
        &host,
        &format!("localhost:{p}"),
        Some("http://evil.example"),
        &valid,
    );
    assert!(r.starts_with("HTTP/1.1 403"), "{r}");
    let r = post(&host, &format!("localhost:{p}"), None, &valid);
    assert!(r.starts_with("HTTP/1.1 403"), "{r}");
    let r = send(
        &host,
        &format!("GET /invite/start HTTP/1.1\r\nHost: localhost:{p}\r\nConnection: close\r\n\r\n"),
    );
    assert!(r.starts_with("HTTP/1.1 405"), "{r}");
    let r = send(
        &host,
        &format!("GET /other HTTP/1.1\r\nHost: localhost:{p}\r\nConnection: close\r\n\r\n"),
    );
    assert!(r.starts_with("HTTP/1.1 404"), "{r}");
    let big = format!(r#"{{"invite":"{}"}}"#, "a".repeat(5000));
    assert!(good(&host, &big).starts_with("HTTP/1.1 400"));
    assert!(good(&host, "not json").starts_with("HTTP/1.1 400"));
    assert!(good(&host, r#"{"other":1}"#).starts_with("HTTP/1.1 400"));
    assert_eq!(host.decided(), 0);
}

#[test]
fn responses_carry_safety_headers_and_no_cookie() {
    let (host, known) = host_accepting();
    for r in [
        good(&host, &body_of(&known)),
        good(&host, &body_of(&fresh_invite())),
    ] {
        let lower = r.to_ascii_lowercase();
        assert!(lower.contains("cache-control: no-store"), "{r}");
        assert!(lower.contains("connect-src 'self'"), "{r}");
        assert!(!lower.contains("wasm-unsafe-eval"), "{r}");
        assert!(lower.contains("x-frame-options: deny"), "{r}");
        assert!(!lower.contains("set-cookie"), "{r}");
    }
}

#[test]
fn fresh_invites_differ_and_do_not_leak_through_debug_or_the_record() {
    let (a, b) = (fresh_invite(), fresh_invite());
    // 不一致の検査は bool だけを渡す（失敗時の診断に値を出さない。SECR-23）。
    assert!(a.expose() != b.expose(), "fresh invites collided");
    assert!(!format!("{a:?}").contains(a.expose()));
    let rec = InviteRecord::new(
        Browser::Chrome,
        BrowserVersion::Unknown,
        DecisionSource::FixedAnswer,
    );
    let text = rec.render();
    assert!(!text.contains(a.expose()));
    assert!(text.contains("evidence: Virtual"));
    assert!(text.contains("counts_as_real_device: false"));
    assert!(text.contains("counts_as_safari: false"));
    assert!(text.contains("completed: false"));
    assert!(text.contains("decision_source: fixed_answer"));
    assert!(!text.contains("http"));
    std::mem::forget(rec);
}

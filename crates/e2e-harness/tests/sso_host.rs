//! SSO の試験用の受付そのものの試験（ブラウザなし。生の TCP。`make test` で流れる。TASK-330 6/8 段階 A）。
//!
//! 受付が `redirect_uri`・`state`・コードの 1 回限り・Host を守ることと、件数の観測が違反を数えられること（陰性対照）を確かめる。
#![cfg(unix)]

mod support;

use std::io::{Read, Write};
use std::net::TcpStream;

use fandhe_auth_secret::SecretString;
use support::sso_host::{Role, SsoHost, client_blind_supply, pct_encode, per_client_supply};

fn http(port: u16, host: &str, method: &str, target: &str, extra: &[String], body: &str) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    let mut req = format!("{method} {target} HTTP/1.1\r\nHost: {host}\r\n");
    for e in extra {
        req.push_str(e);
        req.push_str("\r\n");
    }
    if method == "POST" {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("Connection: close\r\n\r\n");
    req.push_str(body);
    s.write_all(req.as_bytes()).expect("write");
    let mut out = String::new();
    s.read_to_string(&mut out).expect("read");
    out
}

fn get(port: u16, target: &str, extra: &[String]) -> String {
    http(port, &format!("localhost:{port}"), "GET", target, extra, "")
}

fn status(r: &str) -> &str {
    r.split("\r\n").next().unwrap_or("")
}

fn location(r: &str) -> Option<String> {
    r.split("\r\n")
        .find_map(|l| l.strip_prefix("Location: "))
        .map(str::to_string)
}

/// `http://localhost:<port><path?query>` の `path?query` 部分。
fn target_of(url: &str) -> String {
    let rest = url.strip_prefix("http://localhost:").expect("loopback url");
    rest[rest.find('/').expect("path")..].to_string()
}

fn port_of(url: &str) -> u16 {
    let rest = url.strip_prefix("http://localhost:").expect("loopback url");
    rest[..rest.find('/').expect("path")].parse().expect("port")
}

/// meta refresh の遷移先（`&amp;` を戻す）。
fn refresh_url(r: &str) -> String {
    let t = r.split_once("content=\"0;url=").expect("refresh").1;
    t.split('"').next().expect("url").replace("&amp;", "&")
}

/// 1 つのサービスの開始から OP の応答までを辿る。ログインが要れば form を送る（`session` は Cookie の値）。
fn drive(host: &SsoHost, role: Role, session: &mut Option<SecretString>) {
    let start = get(host.service_port(role), "/start", &[]);
    assert_eq!(status(&start), "HTTP/1.1 302 Found");
    let authorize = location(&start).expect("location");
    let cookie: Vec<String> = session
        .iter()
        .map(|s| format!("Cookie: __Host-op_sid={}", s.expose()))
        .collect();
    let r = get(host.op_port(), &target_of(&authorize), &cookie);
    let back = if status(&r) == "HTTP/1.1 200 OK" {
        assert!(r.contains("<form"));
        let q = target_of(&authorize);
        let body = q.split_once('?').expect("query").1.to_string();
        let op = host.op_origin();
        let r = http(
            host.op_port(),
            &format!("localhost:{}", host.op_port()),
            "POST",
            "/login",
            &[format!("Origin: {op}")],
            &body,
        );
        assert_eq!(status(&r), "HTTP/1.1 200 OK");
        assert!(r.contains("Set-Cookie: __Host-op_sid=") && r.contains("; Secure;"));
        if let Some(c) = r
            .split("\r\n")
            .find_map(|l| l.strip_prefix("Set-Cookie: __Host-op_sid="))
        {
            *session = c.split(';').next().map(SecretString::new);
        }
        refresh_url(&r)
    } else {
        location(&r).expect("location")
    };
    let cb = get(port_of(&back), &target_of(&back), &[]);
    assert_eq!(status(&cb), "HTTP/1.1 200 OK");
}

#[test]
fn per_client_values_with_one_op_session_give_zero_matches() {
    let host = SsoHost::start(per_client_supply());
    let mut session = None;
    drive(&host, Role::A, &mut session);
    drive(&host, Role::B, &mut session);
    let o = host.observe();
    assert_eq!((o.login_pages, o.login_posts), (1, 1));
    assert!(o.a_delivered && o.b_delivered && o.same_op_session);
    assert_eq!((o.sub_equal, o.sid_equal), (0, 0));
    assert_eq!(o.state_mismatch, 0);
}

/// 陰性対照: クライアントを無視する供給なら、一致を 1 と数えられる。
#[test]
fn counter_detects_client_blind_values() {
    let host = SsoHost::start(client_blind_supply());
    let mut session = None;
    drive(&host, Role::A, &mut session);
    drive(&host, Role::B, &mut session);
    let o = host.observe();
    assert_eq!((o.sub_equal, o.sid_equal), (1, 1));
}

/// 陰性対照: B の入りで OP の Cookie を送らなければ、追加のログインを数えられる。
#[test]
fn counter_detects_additional_login_without_op_session() {
    let host = SsoHost::start(per_client_supply());
    drive(&host, Role::A, &mut None);
    drive(&host, Role::B, &mut None);
    let o = host.observe();
    assert_eq!((o.login_pages, o.login_posts), (2, 2));
    assert!(!o.same_op_session);
}

#[test]
fn unregistered_redirect_uri_and_bad_state_are_refused() {
    let host = SsoHost::start(per_client_supply());
    let cb = format!("{}/callback", host.service_origin(Role::A));
    let state = "00112233445566778899aabbccddeeff";
    let q = |cid: &str, uri: &str, st: &str| {
        format!(
            "/authorize?client_id={cid}&redirect_uri={}&state={st}",
            pct_encode(uri)
        )
    };
    let port = host.op_port();
    // 登録した callback 以外・他のクライアントの callback・形の悪い state は 400。
    for t in [
        q("e2e-client-a", "http://localhost:1/callback", state),
        q("e2e-client-a", &format!("{cb}/x"), state),
        q("e2e-client-b", &cb, state),
        q("e2e-client-a", &cb, "zz\"><"),
        q("unknown", &cb, state),
    ] {
        assert_eq!(status(&get(port, &t, &[])), "HTTP/1.1 400 Bad Request");
    }
    assert_eq!(host.observe().login_pages, 0);
    // 開始を経ない callback（state が無い）は 400 で、不一致を数える。
    let r = get(
        host.service_port(Role::A),
        "/callback?code=aa&state=bb",
        &[],
    );
    assert_eq!(status(&r), "HTTP/1.1 400 Bad Request");
    assert_eq!(host.observe().state_mismatch, 1);
}

#[test]
fn code_is_single_use_and_bound_to_its_client() {
    let host = SsoHost::start(per_client_supply());
    let mut session = None;
    drive(&host, Role::A, &mut session);
    // 引き換え済みのコードは作れないので、OP から新しいコードを取り、2 回目と別クライアントを拒否する。
    let start = get(host.service_port(Role::B), "/start", &[]);
    let authorize = location(&start).expect("location");
    let cookie = [format!(
        "Cookie: __Host-op_sid={}",
        session.expect("session").expose()
    )];
    let r = get(host.op_port(), &target_of(&authorize), &cookie);
    let back = location(&r).expect("location");
    let code = SecretString::new(
        back.split_once("code=")
            .and_then(|(_, t)| t.split('&').next())
            .expect("code"),
    );
    assert!(!host.redeem(Role::A, &code), "wrong client was accepted");
    assert!(host.redeem(Role::B, &code));
    assert!(!host.redeem(Role::B, &code), "code was reused");
    assert_eq!(host.observe().code_reuse_rejected, 1);
}

#[test]
fn host_header_mismatch_is_400() {
    let host = SsoHost::start(per_client_supply());
    for p in [
        host.op_port(),
        host.service_port(Role::A),
        host.service_port(Role::B),
    ] {
        let r = http(p, "evil.example:80", "GET", "/start", &[], "");
        assert_eq!(status(&r), "HTTP/1.1 400 Bad Request");
    }
}

#[test]
fn login_post_needs_own_origin() {
    let host = SsoHost::start(per_client_supply());
    let p = host.op_port();
    let r = http(p, &format!("localhost:{p}"), "POST", "/login", &[], "x=1");
    assert_eq!(status(&r), "HTTP/1.1 403 Forbidden");
    assert_eq!(host.observe().login_posts, 0);
}

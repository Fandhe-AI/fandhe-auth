//! WebDriver クライアントの試験。偽のドライバ（loopback の定型応答）に対して流す。chromedriver の構成要素の試験は
//! `chrome_component.rs`（unix 限定）。
//!
//! 偽のドライバは通信の形を確かめるためのもので、E2E の合格に数えない（ACPT-7）。

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use fandhe_auth_e2e_harness::{
    AuthenticatorId, BrowserVersion, E2eErrorKind, Protocol, Transport,
    VirtualAuthenticatorOptions, WebDriverClient, WindowHandle,
};
use serde_json::{Value, json};

/// `POST /session` の本文の代わり（偽のドライバは中身を見ない）。
fn caps() -> Value {
    json!({ "capabilities": {} })
}

/// 1 接続だけ受け、受けた要求（先頭行と本文）を返し、`response` をそのまま書く。
fn fake_driver(response: Vec<u8>) -> (u16, JoinHandle<()>, mpsc::Receiver<String>) {
    fake_driver_seq(vec![response])
}

/// 接続ごとに `responses` を順に返す（接続数は応答の数）。
fn fake_driver_seq(responses: Vec<Vec<u8>>) -> (u16, JoinHandle<()>, mpsc::Receiver<String>) {
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();
    let h = std::thread::spawn(move || {
        for response in responses {
            let (mut s, _) = l.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let n = s.read(&mut chunk).unwrap_or(0);
                buf.extend_from_slice(&chunk[..n]);
                if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&buf[..p]).to_ascii_lowercase();
                    let cl = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .and_then(|v| v.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    if buf.len() >= p + 4 + cl || n == 0 {
                        break;
                    }
                } else if n == 0 {
                    break;
                }
            }
            let _ = tx.send(String::from_utf8_lossy(&buf).into_owned());
            let _ = s.write_all(&response);
        }
    });
    (port, h, rx)
}

fn http(status: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn client(port: u16) -> WebDriverClient {
    WebDriverClient::new(port, Duration::from_secs(5))
}

#[test]
fn huge_content_length_is_rejected_without_panic() {
    // 上限超過・usize::MAX の Content-Length は overflow せず CommandFailed にする（fail-closed）。
    for cl in ["18446744073709551615", "99999999"] {
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {cl}\r\nConnection: close\r\n\r\n{{\"value\":{{}}}}"
        )
        .into_bytes();
        let (port, h, _rx) = fake_driver(resp);
        let err = client(port).status().unwrap_err();
        assert_eq!(err.kind(), E2eErrorKind::CommandFailed);
        h.join().unwrap();
    }
}

#[test]
fn request_returns_value_on_success() {
    let (port, h, rx) = fake_driver(http("200 OK", r#"{"value":{"ready":true}}"#));
    let v = client(port).status().unwrap();
    assert_eq!(v["ready"], true);
    let req = rx.recv().unwrap();
    assert!(req.starts_with("GET /status HTTP/1.1"));
    assert!(req.contains("Connection: close"));
    h.join().unwrap();
}

#[test]
fn webdriver_error_response_is_command_failed() {
    let (port, h, _) = fake_driver(http(
        "404 Not Found",
        r#"{"value":{"error":"no such window","message":"x"}}"#,
    ));
    let e = client(port).status().unwrap_err();
    assert_eq!(e.kind(), E2eErrorKind::CommandFailed);
    h.join().unwrap();
}

#[test]
fn error_value_with_2xx_status_is_command_failed() {
    let (port, h, _) = fake_driver(http("200 OK", r#"{"value":{"error":"e"}}"#));
    assert!(client(port).status().is_err());
    h.join().unwrap();
}

#[test]
fn chunked_response_is_rejected() {
    let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\n{}\r\n0\r\n\r\n".to_vec();
    let (port, h, _) = fake_driver(raw);
    assert!(client(port).status().is_err());
    h.join().unwrap();
}

#[test]
fn oversize_response_is_rejected() {
    let big = "a".repeat(1024 * 1024 + 10);
    let (port, h, _) = fake_driver(http("200 OK", &format!(r#"{{"value":"{big}"}}"#)));
    assert!(client(port).status().is_err());
    let _ = h.join();
}

#[test]
fn broken_json_is_rejected() {
    let (port, h, _) = fake_driver(http("200 OK", "{not json"));
    assert!(client(port).status().is_err());
    h.join().unwrap();
}

#[test]
fn error_display_has_no_url_port_or_path() {
    let (port, h, _) = fake_driver(http(
        "500 Internal Server Error",
        r#"{"value":{"error":"e"}}"#,
    ));
    let e = client(port).status().unwrap_err();
    let shown = format!("{e} {e:?}");
    assert!(!shown.contains(&port.to_string()));
    assert!(!shown.contains("/status"));
    assert!(!shown.contains("127.0.0.1"));
    h.join().unwrap();
}

#[test]
fn session_commands_send_the_five_keys_and_parse_credentials() {
    // 順に: new_session・add_virtual_authenticator・credentials。
    let (port, h, rx) = fake_driver_seq(vec![
        http(
            "200 OK",
            r#"{"value":{"sessionId":"sid-1","capabilities":{"browserName":"chrome","browserVersion":"1.2.3"}}}"#,
        ),
        http("200 OK", r#"{"value":"abc-123"}"#),
        http(
            "200 OK",
            r#"{"value":[{"credentialId":"x","isResidentCredential":false,"rpId":"localhost","privateKey":"p","signCount":0}]}"#,
        ),
    ]);
    let (sess, ver) = client(port).new_session(&caps(), "chrome").unwrap();
    assert_eq!(ver.to_string(), "1");
    let aid = sess.add_virtual_authenticator(&opts()).unwrap();
    let creds = sess.credentials(&aid).unwrap();
    assert_eq!(creds.len(), 1);
    assert_eq!(creds[0].rp_id, "localhost");
    assert!(!creds[0].is_resident);
    let reqs: Vec<String> = rx.iter().take(3).collect();
    assert!(reqs[0].starts_with("POST /session HTTP/1.1"));
    assert!(reqs[1].starts_with("POST /session/sid-1/webauthn/authenticator HTTP/1.1"));
    for k in [
        "\"protocol\":\"ctap2\"",
        "\"transport\":\"internal\"",
        "\"hasResidentKey\":true",
        "\"hasUserVerification\":true",
        "\"isUserVerified\":true",
    ] {
        assert!(reqs[1].contains(k), "{k}");
    }
    assert!(
        reqs[2]
            .starts_with("GET /session/sid-1/webauthn/authenticator/abc-123/credentials HTTP/1.1")
    );
    h.join().unwrap();
}

#[test]
fn session_id_with_path_characters_is_rejected() {
    let (port, h, _) = fake_driver(http(
        "200 OK",
        r#"{"value":{"sessionId":"a/../b","capabilities":{"browserName":"chrome"}}}"#,
    ));
    assert!(client(port).new_session(&caps(), "chrome").is_err());
    h.join().unwrap();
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

#[test]
fn ids_with_path_characters_are_rejected() {
    for bad in ["", "a/b", "a b", "../x", "a?b", "a\r\nb"] {
        assert!(AuthenticatorId::new(bad).is_err(), "{bad:?}");
    }
    assert!(AuthenticatorId::new("ok-1").is_ok());
}

#[test]
fn slow_driver_is_cut_off_by_the_whole_command_deadline() {
    // 前提: 偽のドライバが応答を 1 バイトずつ 100ms 間隔で返し続ける。
    // 操作: 期限 500ms で 1 命令を送る。期待: read ごとの timeout ではなく命令全体の期限で CommandFailed になる。
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = l.local_addr().unwrap().port();
    let h = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let head = b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n";
        let _ = s.write_all(head);
        for _ in 0..50 {
            if s.write_all(b" ").is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    });
    let started = Instant::now();
    let e = WebDriverClient::new(port, Duration::from_millis(500))
        .status()
        .unwrap_err();
    assert_eq!(e.kind(), E2eErrorKind::CommandFailed);
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
    let _ = h.join();
}

#[test]
fn unrepresentable_timeout_is_an_error_not_a_panic() {
    // 期限を表せない timeout は panic せず CommandFailed にする。
    let e = WebDriverClient::new(1, Duration::MAX).status().unwrap_err();
    assert_eq!(e.kind(), E2eErrorKind::CommandFailed);
}

#[test]
fn debug_output_has_no_session_id_authenticator_id_or_port() {
    // SECR-11: Debug にセッション ID・authenticator の ID・ポートを出さない。
    let (port, h, _) = fake_driver_seq(vec![
        http(
            "200 OK",
            r#"{"value":{"sessionId":"sid-visible-1","capabilities":{"browserName":"chrome","browserVersion":"1"}}}"#,
        ),
        http("200 OK", r#"{"value":"aid-visible-2"}"#),
    ]);
    let c = client(port);
    let (sess, _) = c.new_session(&caps(), "chrome").unwrap();
    let aid = sess.add_virtual_authenticator(&opts()).unwrap();
    for shown in [
        format!("{sess:?}"),
        format!("{sess:#?}"),
        format!("{c:?}"),
        format!("{aid:?}"),
    ] {
        assert!(!shown.contains("sid-visible-1"), "{shown}");
        assert!(!shown.contains("aid-visible-2"), "{shown}");
        assert!(!shown.contains(&port.to_string()), "{shown}");
        assert!(shown.contains("<redacted>"), "{shown}");
    }
    h.join().unwrap();
}

#[test]
fn browser_version_equal_to_session_id_is_dropped() {
    // SECR-23: 数字だけのセッション ID が版の欄に返っても、版として持ち出さない。
    let (port, h, _) = fake_driver(http(
        "200 OK",
        r#"{"value":{"sessionId":"1234567890","capabilities":{"browserName":"chrome","browserVersion":"1234567890"}}}"#,
    ));
    let (_sess, version) = client(port).new_session(&caps(), "chrome").unwrap();
    assert_eq!(version, BrowserVersion::Unknown);
    h.join().unwrap();
}

#[test]
fn ipv4_like_browser_version_shows_only_the_major() {
    let (port, h, _) = fake_driver(http(
        "200 OK",
        r#"{"value":{"sessionId":"sid-9","capabilities":{"browserName":"chrome","browserVersion":"10.0.0.5"}}}"#,
    ));
    let (_sess, version) = client(port).new_session(&caps(), "chrome").unwrap();
    assert_eq!(version.to_string(), "10");
    h.join().unwrap();
}

/// 応答の先頭行・ヘッダを指定して返す偽のドライバの応答。本文は `{"value":{}}`（12 バイト）。
fn raw(status_line: &str, headers: &[&str]) -> Vec<u8> {
    let body = r#"{"value":{}}"#;
    let mut s = format!("{status_line}\r\n");
    for h in headers {
        s.push_str(h);
        s.push_str("\r\n");
    }
    s.push_str("Connection: close\r\n\r\n");
    s.push_str(body);
    s.into_bytes()
}

#[test]
fn malformed_status_line_is_rejected() {
    // 前提: ステータス行が `HTTP/1.1 NNN` の形でない応答。期待: fail-closed で CommandFailed。
    for line in [
        "HTTP/1.0 200 OK",
        "FOO 200 OK",
        "200 OK",
        "HTTP/1.1 abc OK",
        "HTTP/1.1 20 OK",
        "HTTP/1.1 2000 OK",
        "HTTP/1.1 +200 OK",
        "HTTP/1.1",
        "HTTP/1.1  200 OK",
    ] {
        let (port, h, _) = fake_driver(raw(line, &["Content-Length: 12"]));
        let e = client(port).status().unwrap_err();
        assert_eq!(e.kind(), E2eErrorKind::CommandFailed, "{line:?}");
        h.join().unwrap();
    }
}

#[test]
fn well_formed_status_line_is_accepted() {
    for line in ["HTTP/1.1 200 OK", "HTTP/1.1 200"] {
        let (port, h, _) = fake_driver(raw(line, &["Content-Length: 12"]));
        assert!(client(port).status().is_ok(), "{line:?}");
        h.join().unwrap();
    }
}

#[test]
fn conflicting_content_lengths_are_rejected() {
    // 前提: Content-Length が 2 つあり値が食い違う（先頭は本文の長さと合う）。期待: 拒否。
    for second in ["Content-Length: 13", "content-length: 5"] {
        let (port, h, _) = fake_driver(raw("HTTP/1.1 200 OK", &["Content-Length: 12", second]));
        let e = client(port).status().unwrap_err();
        assert_eq!(e.kind(), E2eErrorKind::CommandFailed, "{second:?}");
        h.join().unwrap();
    }
    // 順序を逆にしても拒否する。
    let (port, h, _) = fake_driver(raw(
        "HTTP/1.1 200 OK",
        &["Content-Length: 13", "Content-Length: 12"],
    ));
    assert!(client(port).status().is_err());
    h.join().unwrap();
}

#[test]
fn identical_duplicate_content_lengths_are_accepted() {
    let (port, h, _) = fake_driver(raw(
        "HTTP/1.1 200 OK",
        &["Content-Length: 12", "Content-Length: 12"],
    ));
    assert!(client(port).status().is_ok());
    h.join().unwrap();
}

#[test]
fn non_digit_content_length_is_rejected() {
    for v in ["+12", "-1", "0x0c", "1_2"] {
        let (port, h, _) = fake_driver(raw("HTTP/1.1 200 OK", &[&format!("Content-Length: {v}")]));
        assert!(client(port).status().is_err(), "{v:?}");
        let _ = h.join();
    }
}

#[test]
fn malformed_header_lines_are_rejected() {
    // 前提: 改行形式の混在・コロンの無い行・空の名前のヘッダー行を含む応答（長さ指定は見落とされ得る形）。
    // 期待: ヘッダーの構文を検証し、EOF まで読んだ JSON を成功にせず CommandFailed。
    for headers in [
        "Content-Type: x\nContent-Length: 12",
        "not-a-header",
        ": empty-name",
        "Content-Length: 12\nX: y",
        "Content-Length : 12",
        "Bad Name: x",
        "Na(me: x",
        "X-Tab\t: x",
        "X-Ctl: a\x01b",
        "X-Nul: a\0b",
        "X-Del: a\x7fb",
        "Content-Length: \x0b12",
        "Content-Length: 12\x0c",
    ] {
        let resp =
            format!("HTTP/1.1 200 OK\r\n{headers}\r\nConnection: close\r\n\r\n{{\"value\":{{}}}}")
                .into_bytes();
        let (port, h, _) = fake_driver(resp);
        let e = client(port).status().unwrap_err();
        assert_eq!(e.kind(), E2eErrorKind::CommandFailed, "{headers:?}");
        h.join().unwrap();
    }
}

#[test]
fn numeric_authenticator_id_is_used_in_the_credentials_path() {
    let (port, h, rx) = fake_driver_seq(vec![
        http(
            "200 OK",
            r#"{"value":{"sessionId":"sid-1","capabilities":{"browserName":"chrome"}}}"#,
        ),
        http("200 OK", r#"{"value":42}"#),
        http("200 OK", r#"{"value":[]}"#),
    ]);
    let (sess, _) = client(port).new_session(&caps(), "chrome").unwrap();
    let aid = sess.add_virtual_authenticator(&opts()).unwrap();
    assert!(sess.credentials(&aid).unwrap().is_empty());
    let reqs: Vec<String> = rx.iter().take(3).collect();
    assert!(
        reqs[2].starts_with("GET /session/sid-1/webauthn/authenticator/42/credentials HTTP/1.1")
    );
    h.join().unwrap();
}

#[test]
fn negative_or_fractional_authenticator_id_is_rejected() {
    for body in [r#"{"value":-1}"#, r#"{"value":1.5}"#] {
        let (port, h, _) = fake_driver_seq(vec![
            http(
                "200 OK",
                r#"{"value":{"sessionId":"sid-1","capabilities":{"browserName":"chrome"}}}"#,
            ),
            http("200 OK", body),
        ]);
        let (sess, _) = client(port).new_session(&caps(), "chrome").unwrap();
        assert!(sess.add_virtual_authenticator(&opts()).is_err(), "{body}");
        h.join().unwrap();
    }
}

#[test]
fn browser_name_mismatch_or_absence_closes_the_session_and_fails() {
    // P2-a: 応答の browserName が要求と違う・欠けるときは、セッションを閉じて CommandFailed にする。
    for body in [
        r#"{"value":{"sessionId":"sid-1","capabilities":{"browserName":"firefox"}}}"#,
        r#"{"value":{"sessionId":"sid-1","capabilities":{}}}"#,
        r#"{"value":{"sessionId":"sid-1","capabilities":{"browserName":7}}}"#,
    ] {
        let (port, h, rx) = fake_driver_seq(vec![
            http("200 OK", body),
            http("200 OK", r#"{"value":null}"#),
        ]);
        let e = client(port).new_session(&caps(), "chrome").unwrap_err();
        assert_eq!(e.kind(), E2eErrorKind::CommandFailed, "{body}");
        let reqs: Vec<String> = rx.iter().take(2).collect();
        assert!(
            reqs[1].starts_with("DELETE /session/sid-1 HTTP/1.1"),
            "{body}"
        );
        h.join().unwrap();
    }
}

#[test]
fn set_user_verified_sends_the_uv_command() {
    let (port, h, rx) = fake_driver_seq(vec![
        http(
            "200 OK",
            r#"{"value":{"sessionId":"sid-1","capabilities":{"browserName":"chrome"}}}"#,
        ),
        http("200 OK", r#"{"value":"abc-123"}"#),
        http("200 OK", r#"{"value":null}"#),
    ]);
    let (sess, _) = client(port).new_session(&caps(), "chrome").unwrap();
    let aid = sess.add_virtual_authenticator(&opts()).unwrap();
    sess.set_user_verified(&aid, false).unwrap();
    let reqs: Vec<String> = rx.iter().take(3).collect();
    assert!(reqs[2].starts_with("POST /session/sid-1/webauthn/authenticator/abc-123/uv HTTP/1.1"));
    assert!(reqs[2].contains("\"isUserVerified\":false"));
    h.join().unwrap();
}

fn session_reply() -> Vec<u8> {
    http(
        "200 OK",
        r#"{"value":{"sessionId":"sid-1","capabilities":{"browserName":"chrome"}}}"#,
    )
}

#[test]
fn window_commands_send_the_w3c_requests() {
    let (port, h, rx) = fake_driver_seq(vec![
        session_reply(),
        http("200 OK", r#"{"value":"win-a"}"#),
        http("200 OK", r#"{"value":{"handle":"win-b","type":"tab"}}"#),
        http("200 OK", r#"{"value":null}"#),
    ]);
    let (sess, _) = client(port).new_session(&caps(), "chrome").unwrap();
    let a = sess.current_window().unwrap();
    let b = sess.new_tab().unwrap();
    assert!(a == WindowHandle::new("win-a").unwrap());
    assert!(a != b);
    sess.switch_to_window(&b).unwrap();
    let reqs: Vec<String> = rx.iter().take(4).collect();
    assert!(reqs[1].starts_with("GET /session/sid-1/window HTTP/1.1"));
    assert!(reqs[2].starts_with("POST /session/sid-1/window/new HTTP/1.1"));
    assert!(reqs[2].ends_with(r#"{"type":"tab"}"#));
    assert!(reqs[3].starts_with("POST /session/sid-1/window HTTP/1.1"));
    assert!(reqs[3].ends_with(r#"{"handle":"win-b"}"#));
    h.join().unwrap();
}

#[test]
fn new_tab_rejects_another_window_type_and_bad_handles() {
    for body in [
        r#"{"value":{"handle":"win-b","type":"window"}}"#,
        r#"{"value":{"handle":"win-b"}}"#,
        r#"{"value":{"handle":"../x","type":"tab"}}"#,
        r#"{"value":{"handle":"","type":"tab"}}"#,
        r#"{"value":{"type":"tab"}}"#,
    ] {
        let (port, h, _) = fake_driver_seq(vec![session_reply(), http("200 OK", body)]);
        let (sess, _) = client(port).new_session(&caps(), "chrome").unwrap();
        let e = sess.new_tab().unwrap_err();
        assert_eq!(e.kind(), E2eErrorKind::CommandFailed, "{body}");
        h.join().unwrap();
    }
}

#[test]
fn window_handle_is_validated_and_not_shown_by_debug() {
    for bad in ["", "a b", "a/b", "a.b", &"a".repeat(129)] {
        assert!(WindowHandle::new(bad).is_err(), "{bad:?}");
    }
    let w = WindowHandle::new("win-secret-1").unwrap();
    assert!(!format!("{w:?}").contains("win-secret-1"));
}

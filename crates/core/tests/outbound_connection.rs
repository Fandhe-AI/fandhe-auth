//! 接続に絞った外向き通信の口の試験（`HOST-8`・`HOST-9`・`PLG-20`・`PLG-22`。TASK-723）。公開 API だけを使う。
//! 模擬の口の合格は、実物の通信の証拠ではない（`ACPT-7`）。

use std::future::Future;
use std::net::IpAddr;
use std::pin::pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::external_login::ConnectionId;
use fandhe_auth_core::outbound_http::{
    ConnectionOutbound, OutboundAllowlist, OutboundError, OutboundHttp, OutboundMethod,
    OutboundRequest, OutboundResponse, check_plugin_resolution,
};
use fandhe_auth_secret::SecretString;

const TOKEN_A: &str = "https://a.idp.example/token";
const TOKEN_B: &str = "https://b.idp.example/token";

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

// ヘッダの値と本文は記録せず、期待した固定の値と一致したかだけを持つ（`SECR-30`）。
struct Sent {
    method: OutboundMethod,
    url: String,
    header_ok: bool,
    body_ok: bool,
}

const OUTSIDE: &str = "https://evil.example/token";

/// 送信を記録する模擬の口。`error` があれば返し、なければ `status`（既定 200）と `location` を返す。
struct Recorder {
    sent: Mutex<Vec<Sent>>,
    error: Option<OutboundError>,
    status: u16,
    location: &'static str,
}

impl Default for Recorder {
    fn default() -> Self {
        Self {
            sent: Mutex::default(),
            error: None,
            status: 200,
            location: OUTSIDE,
        }
    }
}

impl Recorder {
    fn replying(status: u16, location: &'static str) -> Self {
        Self {
            status,
            location,
            ..Self::default()
        }
    }

    fn count(&self) -> usize {
        self.sent.lock().unwrap().len()
    }
}

impl OutboundHttp for Recorder {
    async fn send(&self, req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        self.sent.lock().unwrap().push(Sent {
            method: req.method(),
            url: req.url().to_owned(),
            header_ok: matches!(req.headers(), [(n, v)] if n == "x-test" && v.expose() == "h"),
            body_ok: req.body().is_some_and(|b| b.expose() == "b"),
        });
        if let Some(error) = self.error {
            return Err(error);
        }
        let headers = vec![("location".to_owned(), SecretString::new(self.location))];
        Ok(OutboundResponse::new(
            self.status,
            headers,
            SecretString::new(""),
        ))
    }
}

fn allowlist(id: &str, url: &str) -> OutboundAllowlist {
    OutboundAllowlist::new(ConnectionId::new(id).unwrap(), [url]).unwrap()
}

fn get(url: &str) -> OutboundRequest {
    OutboundRequest::new(OutboundMethod::Get, url)
}

fn send<H: OutboundHttp>(http: &H, url: &str) -> Result<OutboundResponse, OutboundError> {
    block_on(http.send(get(url)))
}

#[test]
fn host_9_passes_the_allowed_request_through_once() {
    let (list, http) = (allowlist("a", TOKEN_A), Recorder::default());
    let scoped = ConnectionOutbound::new(&list, &http);
    assert_eq!(scoped.connection_id().as_str(), "a");
    let req = OutboundRequest::new(OutboundMethod::Post, TOKEN_A)
        .with_header("x-test", SecretString::new("h"))
        .with_body(SecretString::new("b"));
    assert_eq!(block_on(scoped.send(req)).unwrap().status(), 200);
    let sent = http.sent.lock().unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].method, OutboundMethod::Post);
    assert_eq!(sent[0].url, TOKEN_A);
    assert!(sent[0].header_ok);
    assert!(sent[0].body_ok);
}

#[test]
fn host_8_denies_everything_else_without_sending() {
    let (list, http) = (allowlist("a", TOKEN_A), Recorder::default());
    let scoped = ConnectionOutbound::new(&list, &http);
    for url in [
        TOKEN_B,
        "https://a.idp.example:8443/token",
        "https://a.idp.example/userinfo",
        "https://a.idp.example/token/x",
        "http://a.idp.example/token",
        "https://a.idp.example/token?x=1",
        "https://u@a.idp.example/token",
        "https://127.0.0.1/token",
        "https://[::1]/token",
        "https://localhost/token",
        "not a url",
        "",
    ] {
        assert_eq!(
            send(&scoped, url).unwrap_err(),
            OutboundError::Denied,
            "{url}"
        );
    }
    assert_eq!(http.count(), 0);
}

#[test]
fn host_8_response_does_not_widen_the_allowlist() {
    let (list, http) = (allowlist("a", TOKEN_A), Recorder::default());
    let scoped = ConnectionOutbound::new(&list, &http);
    let response = send(&scoped, TOKEN_A).unwrap();
    let next = response.headers()[0].1.expose().to_owned();
    assert_eq!(send(&scoped, &next).unwrap_err(), OutboundError::Denied);
    assert_eq!(http.count(), 1);
}

#[test]
fn host_9_connections_sharing_one_client_do_not_mix() {
    let (a, b) = (allowlist("a", TOKEN_A), allowlist("b", TOKEN_B));
    let http = Recorder::default();
    let (sa, sb) = (
        ConnectionOutbound::new(&a, &http),
        ConnectionOutbound::new(&b, &http),
    );
    assert_eq!(send(&sa, TOKEN_B).unwrap_err(), OutboundError::Denied);
    assert_eq!(send(&sb, TOKEN_A).unwrap_err(), OutboundError::Denied);
    assert_eq!(http.count(), 0);
    send(&sa, TOKEN_A).unwrap();
    send(&sb, TOKEN_B).unwrap();
    assert_eq!(http.count(), 2);
}

#[test]
fn host_9_returns_inner_errors_as_is() {
    let list = allowlist("a", TOKEN_A);
    for error in [
        OutboundError::Denied,
        OutboundError::Tls,
        OutboundError::Timeout,
        OutboundError::Unavailable,
        OutboundError::InvalidResponse,
        OutboundError::Redirected,
    ] {
        let http = Recorder {
            error: Some(error),
            ..Recorder::default()
        };
        let scoped = ConnectionOutbound::new(&list, &http);
        assert_eq!(send(&scoped, TOKEN_A).unwrap_err(), error);
        assert_eq!(http.count(), 1);
    }
}

#[test]
fn host_7_does_not_follow_redirect() {
    let (list, http) = (allowlist("a", TOKEN_A), Recorder::replying(302, OUTSIDE));
    let scoped = ConnectionOutbound::new(&list, &http);
    assert_eq!(
        send(&scoped, TOKEN_A).unwrap_err(),
        OutboundError::Redirected
    );
    let sent = http.sent.lock().unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].url, TOKEN_A);
}

#[test]
fn host_7_does_not_follow_redirect_into_the_allowlist() {
    let id = ConnectionId::new("a").unwrap();
    let list = OutboundAllowlist::new(id, [TOKEN_A, TOKEN_B]).unwrap();
    let http = Recorder::replying(302, TOKEN_B);
    let scoped = ConnectionOutbound::new(&list, &http);
    assert_eq!(
        send(&scoped, TOKEN_A).unwrap_err(),
        OutboundError::Redirected
    );
    assert_eq!(http.count(), 1);
}

#[test]
fn host_7_rejects_exactly_the_3xx_range() {
    let list = allowlist("a", TOKEN_A);
    for (status, redirected) in [(299, false), (300, true), (399, true), (400, false)] {
        let http = Recorder::replying(status, OUTSIDE);
        let result = send(&ConnectionOutbound::new(&list, &http), TOKEN_A);
        if redirected {
            assert_eq!(result.unwrap_err(), OutboundError::Redirected, "{status}");
        } else {
            assert_eq!(result.unwrap().status(), status);
        }
        assert_eq!(http.count(), 1);
    }
}

#[test]
fn host_9_future_is_send_and_debug_hides_urls() {
    fn assert_send<T: Send>(_: &T) {}
    let (list, http) = (allowlist("a", TOKEN_A), Recorder::default());
    let scoped = ConnectionOutbound::new(&list, &http);
    let future = scoped.send(get(TOKEN_A));
    assert_send(&future);
    block_on(future).unwrap();
    let debug = format!("{scoped:?}");
    assert!(debug.contains("ConnectionOutbound"), "{debug}");
    assert!(!debug.contains("idp.example"), "{debug}");
}

/// 固定の解決結果を持ち、検査を通ったときだけ送信を数える模擬の口。
struct Resolving {
    addrs: Vec<IpAddr>,
    sent: Mutex<u32>,
}

impl OutboundHttp for Resolving {
    async fn send(&self, _req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        check_plugin_resolution(&self.addrs)?;
        *self.sent.lock().unwrap() += 1;
        Ok(OutboundResponse::new(200, vec![], SecretString::new("ok")))
    }
}

#[test]
fn host_8_allowlisted_name_resolving_inside_is_not_sent() {
    let allowlist = OutboundAllowlist::new(ConnectionId::new("a").unwrap(), [TOKEN_A]).unwrap();
    // 公開の範囲の任意の値を外向きの代表に使う（特定の宛先を指す意図は無い。接続はしない）。
    let outside = IpAddr::from([11, 0, 0, 1]);
    let metadata = IpAddr::from([169, 254, 169, 254]);
    for (addrs, expected, sent) in [
        (
            vec![IpAddr::from([10, 0, 0, 1])],
            Err(OutboundError::Denied),
            0,
        ),
        (vec![outside, metadata], Err(OutboundError::Denied), 0),
        (vec![outside], Ok(200), 1),
    ] {
        let http = Resolving {
            addrs,
            sent: Mutex::new(0),
        };
        let scoped = ConnectionOutbound::new(&allowlist, &http);
        let got = block_on(scoped.send(OutboundRequest::new(OutboundMethod::Post, TOKEN_A)));
        assert_eq!(got.map(|r| r.status()), expected);
        assert_eq!(*http.sent.lock().unwrap(), sent);
    }
}

//! 接続に絞った口を通したリダイレクトの負の試験（`HOST-7`・`HOST-8`。TASK-723）。公開 API だけを使う。
//! 模擬の口の合格は、実物の通信の証拠ではない（`ACPT-7`）。
//! 3xx の範囲の境界値は `outbound_connection.rs` が持つ。

use std::error::Error;
use std::future::Future;
use std::pin::pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::external_login::ConnectionId;
use fandhe_auth_core::outbound_http::{
    ConnectionOutbound, OutboundAllowlist, OutboundError, OutboundHttp, OutboundMethod,
    OutboundRequest, OutboundResponse,
};
use fandhe_auth_secret::SecretString;

const TOKEN: &str = "https://idp.example/token";
/// 同じ許可リストに載せる 2 件目の宛先。
const JWKS: &str = "https://idp.example/jwks";
const OUTSIDE: &str = "https://evil.example/token";
const BODY_MARK: &str = "marker-body-7q";
const HEADER_MARK: &str = "marker-header-7q";

/// 模擬の口は待たないので、1 回の poll で終わらなければ失敗にする。
fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("mock future is pending"),
    }
}

/// 固定の応答を返し、方法と URL だけを記録する模擬の口（`SECR-30`）。
struct Redirecting {
    status: u16,
    headers: Vec<(&'static str, &'static str)>,
    sent: Mutex<Vec<(OutboundMethod, String)>>,
}

impl Redirecting {
    fn new(status: u16, headers: &[(&'static str, &'static str)]) -> Self {
        Self {
            status,
            headers: headers.to_vec(),
            sent: Mutex::default(),
        }
    }

    fn to(status: u16, location: &'static str) -> Self {
        Self::new(status, &[("location", location)])
    }

    fn sent(&self) -> Vec<(OutboundMethod, String)> {
        self.sent.lock().unwrap().clone()
    }
}

impl OutboundHttp for Redirecting {
    async fn send(&self, req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        self.sent
            .lock()
            .unwrap()
            .push((req.method(), req.url().to_owned()));
        let headers = self
            .headers
            .iter()
            .map(|(n, v)| ((*n).to_owned(), SecretString::new(*v)))
            .collect();
        Ok(OutboundResponse::new(
            self.status,
            headers,
            SecretString::new(BODY_MARK),
        ))
    }
}

fn allowlist() -> OutboundAllowlist {
    OutboundAllowlist::new(ConnectionId::new("a").unwrap(), [TOKEN, JWKS]).unwrap()
}

/// POST には認可ヘッダと本文を付ける（再送されてはならないもの）。
fn request(method: OutboundMethod, url: &str) -> OutboundRequest {
    let req = OutboundRequest::new(method, url);
    if method == OutboundMethod::Post {
        req.with_header("authorization", SecretString::new("dummy-credential"))
            .with_body(SecretString::new("dummy-body"))
    } else {
        req
    }
}

fn send<H: OutboundHttp>(
    http: &H,
    method: OutboundMethod,
    url: &str,
) -> Result<OutboundResponse, OutboundError> {
    block_on(http.send(request(method, url)))
}

/// 絞った口で 1 回送って誤りを返す。内側へは元の要求が 1 回だけ届く。
fn rejected(inner: &Redirecting, method: OutboundMethod, case: &str) -> OutboundError {
    let list = allowlist();
    let error = send(&ConnectionOutbound::new(&list, inner), method, TOKEN).expect_err(case);
    assert_eq!(inner.sent(), [(method, TOKEN.to_owned())], "{case}");
    error
}

/// `Location` の形（名前と応答ヘッダ）。
fn location_forms() -> Vec<(&'static str, Vec<(&'static str, &'static str)>)> {
    let values = [
        ("outside host", OUTSIDE),
        ("other path", "https://idp.example/userinfo"),
        ("other port", "https://idp.example:8443/token"),
        ("downgrade to http", "http://idp.example/token"),
        ("loopback v4", "https://127.0.0.1/token"),
        ("loopback v6", "https://[::1]/token"),
        ("metadata", "http://169.254.169.254/latest"),
        ("localhost", "https://localhost/token"),
        ("relative path", "/other"),
        ("scheme relative", "//evil.example/token"),
        ("userinfo", "https://u@evil.example/token"),
        ("file scheme", "file:///etc/hosts"),
        ("empty", ""),
        ("unparsable", "http://[not a url"),
    ];
    let mut forms: Vec<_> = values
        .into_iter()
        .map(|(name, v)| (name, vec![("location", v)]))
        .collect();
    forms.push(("no location", vec![]));
    forms.push((
        "multiple locations",
        vec![("location", JWKS), ("location", OUTSIDE)],
    ));
    forms.push(("capitalized name", vec![("Location", OUTSIDE)]));
    forms.push(("upper case name", vec![("LOCATION", OUTSIDE)]));
    forms
}

#[test]
fn host_7_redirect_control_200_with_location_is_returned() {
    let (list, http) = (allowlist(), Redirecting::to(200, OUTSIDE));
    let response = send(
        &ConnectionOutbound::new(&list, &http),
        OutboundMethod::Get,
        TOKEN,
    )
    .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(http.sent().len(), 1);
}

/// 307・308 でも、POST の本文と資格情報を再送しない。
#[test]
fn host_7_redirect_denies_every_status_for_get_and_post() {
    for status in 300..=308 {
        for method in [OutboundMethod::Get, OutboundMethod::Post] {
            let case = format!("{status} {method:?}");
            let http = Redirecting::to(status, OUTSIDE);
            assert_eq!(
                rejected(&http, method, &case),
                OutboundError::Redirected,
                "{case}"
            );
        }
    }
}

#[test]
fn host_7_redirect_denies_every_location_form() {
    for (name, headers) in location_forms() {
        for method in [OutboundMethod::Get, OutboundMethod::Post] {
            let http = Redirecting::new(302, &headers);
            assert_eq!(
                rejected(&http, method, name),
                OutboundError::Redirected,
                "{name}"
            );
        }
    }
}

/// 許可リストに載った宛先でも追わない。
#[test]
fn host_7_redirect_denies_allowlisted_and_self_targets() {
    for status in [307, 308] {
        for target in [JWKS, TOKEN] {
            let (list, http) = (allowlist(), Redirecting::to(status, target));
            let scoped = ConnectionOutbound::new(&list, &http);
            for sends in 1..=2 {
                assert_eq!(
                    send(&scoped, OutboundMethod::Post, TOKEN).unwrap_err(),
                    OutboundError::Redirected,
                    "{status} {target}"
                );
                assert_eq!(
                    http.sent(),
                    vec![(OutboundMethod::Post, TOKEN.to_owned()); sends],
                    "{status} {target}"
                );
            }
        }
    }
}

#[test]
fn host_8_redirect_does_not_widen_the_allowlist() {
    for target in [
        OUTSIDE,
        "https://idp.example/userinfo",
        "https://idp.example:8443/token",
    ] {
        let (list, http) = (allowlist(), Redirecting::to(302, target));
        let scoped = ConnectionOutbound::new(&list, &http);
        assert_eq!(
            send(&scoped, OutboundMethod::Get, TOKEN).unwrap_err(),
            OutboundError::Redirected,
            "{target}"
        );
        assert_eq!(
            send(&scoped, OutboundMethod::Get, target).unwrap_err(),
            OutboundError::Denied,
            "{target}"
        );
        assert_eq!(http.sent().len(), 1, "{target}");
    }
}

#[test]
fn host_8_redirect_outside_request_never_reaches_inner() {
    let (list, http) = (allowlist(), Redirecting::to(302, TOKEN));
    let scoped = ConnectionOutbound::new(&list, &http);
    for method in [OutboundMethod::Get, OutboundMethod::Post] {
        assert_eq!(
            send(&scoped, method, OUTSIDE).unwrap_err(),
            OutboundError::Denied
        );
    }
    assert!(http.sent().is_empty());
}

/// 誤りから宛先・応答の中身・`Location` の形を探れないこと（`SECR-23`）。
#[test]
fn host_7_redirect_error_is_uniform_and_hides_the_target() {
    let mut errors = Vec::new();
    for status in [300, 301, 302, 303, 304, 307, 308] {
        for (name, mut headers) in location_forms() {
            headers.push(("x-mark", HEADER_MARK));
            let http = Redirecting::new(status, &headers);
            errors.push(rejected(&http, OutboundMethod::Get, name));
        }
    }
    let (debug, display) = (format!("{:?}", errors[0]), errors[0].to_string());
    for error in &errors {
        assert_eq!(*error, OutboundError::Redirected);
        assert_eq!(format!("{error:?}"), debug);
        assert_eq!(error.to_string(), display);
        assert!(error.source().is_none());
    }
    for needle in [
        "idp.example",
        "evil.example",
        "127.0.0.1",
        "::1",
        "169.254.169.254",
        "localhost",
        "/etc/hosts",
        "/other",
        BODY_MARK,
        HEADER_MARK,
    ] {
        assert!(
            !debug.contains(needle) && !display.contains(needle),
            "{needle}"
        );
    }
}

//! 試験専用クライアントに固有の試験（送らずに拒む形・構築の拒否・応答の形・検証の失敗）。〔モック〕。

use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};
use std::time::Duration;

use fandhe_auth_core::outbound_http::{
    OutboundError, OutboundHttp, OutboundMethod, OutboundRequest, OutboundResponse,
};
use fandhe_auth_secret::SecretString;

use super::cert::TestCa;
use super::peer::{Behavior, OK_RESPONSE, Peer};
use super::wire::{self, MAX_BODY, MAX_HEAD};
use super::{OutboundClientError, OutboundSettings, TestOutboundClient};

const HOST: &str = "peer.test";

struct Unpark(Thread);

impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

fn block_on<T>(future: impl Future<Output = T>) -> T {
    let mut future = pin!(future);
    let waker = Waker::from(Arc::new(Unpark(thread::current())));
    loop {
        if let Poll::Ready(value) = future.as_mut().poll(&mut Context::from_waker(&waker)) {
            return value;
        }
        thread::park();
    }
}

fn setup(behavior: Behavior) -> (TestCa, Peer, OutboundSettings) {
    let ca = TestCa::generate("client test ca").expect("ca");
    let peer = Peer::start(&ca, HOST, behavior).expect("peer");
    let settings = OutboundSettings::new(vec![ca.der().to_vec()])
        .with_address(HOST, peer.address())
        .with_time_limit(Duration::from_secs(5));
    (ca, peer, settings)
}

fn url(peer: &Peer) -> String {
    format!("https://{HOST}:{}/p?q=1", peer.address().port())
}

fn send(
    settings: &OutboundSettings,
    request: OutboundRequest,
) -> Result<OutboundResponse, OutboundError> {
    let client = TestOutboundClient::new(settings).expect("client");
    block_on(client.send(request))
}

fn answer(response: &[u8]) -> Result<OutboundResponse, OutboundError> {
    let (_ca, peer, settings) = setup(Behavior::Answer(response.to_vec()));
    let request = OutboundRequest::new(OutboundMethod::Get, url(&peer));
    send(&settings, request)
}

#[test]
fn post_with_headers_and_body_is_accepted_by_the_peer() {
    let (_ca, peer, settings) = setup(Behavior::Answer(OK_RESPONSE.to_vec()));
    let request = OutboundRequest::new(OutboundMethod::Post, url(&peer))
        .with_header("x-test", SecretString::new("v"))
        .with_body(SecretString::new("a=1"));
    assert_eq!(send(&settings, request).map(|r| r.status()), Ok(200));
    assert_eq!((peer.handshakes(), peer.requests()), (1, 1));
}

#[test]
fn encoded_message_matches_the_expected_bytes() {
    let cases = [
        (
            OutboundRequest::new(OutboundMethod::Post, "https://peer.test:8443/p?q=1")
                .with_header("x-test", SecretString::new("v"))
                .with_header("x-other", SecretString::new("w"))
                .with_body(SecretString::new("a=1")),
            "POST /p?q=1 HTTP/1.1\r\nHost: peer.test:8443\r\nConnection: close\r\n\
            x-test: v\r\nx-other: w\r\nContent-Length: 3\r\n\r\na=1",
        ),
        (
            OutboundRequest::new(OutboundMethod::Post, "https://peer.test"),
            "POST / HTTP/1.1\r\nHost: peer.test\r\nConnection: close\r\n\
            Content-Length: 0\r\n\r\n",
        ),
        (
            OutboundRequest::new(OutboundMethod::Get, "https://peer.test?q=1"),
            "GET /?q=1 HTTP/1.1\r\nHost: peer.test\r\nConnection: close\r\n\r\n",
        ),
    ];
    for (request, expected) in cases {
        let encoded = wire::encode(&request).expect("encode");
        assert_eq!(encoded.host, "peer.test");
        assert_eq!(encoded.message.expose(), expected);
    }
}

#[test]
fn refused_requests_open_no_connection() {
    let (_ca, peer, settings) = setup(Behavior::Answer(OK_RESPONSE.to_vec()));
    let good = url(&peer);
    let port = peer.address().port();
    let bad_urls = [
        format!("http://{HOST}:{port}/"),
        format!("https://user@{HOST}:{port}/"),
        format!("https://{HOST}:{port}/#f"),
        format!("https://{HOST}:{port}/a b"),
        format!("https://{HOST}:{port}/\r\nx: y"),
        "https://".to_owned(),
    ];
    for bad in bad_urls {
        let request = OutboundRequest::new(OutboundMethod::Get, bad);
        assert_eq!(send(&settings, request).err(), Some(OutboundError::Denied));
    }
    let bad_headers = [
        ("x-test", "a\r\nb: c"),
        ("x-test", "a\0"),
        ("x test", "a"),
        ("x-test\r\n", "a"),
        ("Host", "other.test"),
        ("content-length", "0"),
        ("Transfer-Encoding", "chunked"),
        ("Connection", "keep-alive"),
    ];
    for (name, value) in bad_headers {
        let request = OutboundRequest::new(OutboundMethod::Get, good.clone())
            .with_header(name, SecretString::new(value));
        assert_eq!(send(&settings, request).err(), Some(OutboundError::Denied));
    }
    // 表に無い名前は DNS で引かない。
    let request = OutboundRequest::new(OutboundMethod::Get, "https://unlisted.test/");
    assert_eq!(
        send(&settings, request).err(),
        Some(OutboundError::Unavailable)
    );
    assert_eq!(peer.connections(), 0);
}

#[test]
fn untrusted_ca_and_name_mismatch_fail_without_a_request() {
    let (_ca, peer, _) = setup(Behavior::Answer(OK_RESPONSE.to_vec()));
    let other = TestCa::generate("client test ca").expect("ca");
    let distrusting =
        OutboundSettings::new(vec![other.der().to_vec()]).with_address(HOST, peer.address());
    let request = OutboundRequest::new(OutboundMethod::Get, url(&peer));
    assert_eq!(send(&distrusting, request).err(), Some(OutboundError::Tls));
    assert_eq!(peer.requests(), 0);

    let (_ca, peer, settings) = setup(Behavior::Answer(OK_RESPONSE.to_vec()));
    let settings = settings.with_address("other.test", peer.address());
    let request = OutboundRequest::new(OutboundMethod::Get, "https://other.test/");
    assert_eq!(send(&settings, request).err(), Some(OutboundError::Tls));
    assert_eq!(peer.requests(), 0);
}

#[test]
fn redirect_is_returned_once_and_not_followed() {
    let (_ca, peer, settings) = setup(Behavior::Answer(
        b"HTTP/1.1 302 Found\r\nLocation: https://peer.test/next\r\nContent-Length: 0\r\n\r\n"
            .to_vec(),
    ));
    let request = OutboundRequest::new(OutboundMethod::Get, url(&peer));
    assert_eq!(send(&settings, request).map(|r| r.status()), Ok(302));
    assert_eq!((peer.connections(), peer.requests()), (1, 1));
}

#[test]
fn response_without_length_is_read_until_close() {
    assert_eq!(
        answer(b"HTTP/1.1 200 OK\r\n\r\nok").map(|r| r.status()),
        Ok(200)
    );
}

#[test]
fn response_without_length_cut_without_close_notify_is_not_a_success() {
    let (_ca, peer, settings) = setup(Behavior::CutWithoutCloseNotify(
        b"HTTP/1.1 200 OK\r\n\r\nok".to_vec(),
    ));
    let request = OutboundRequest::new(OutboundMethod::Get, url(&peer));
    assert_eq!(
        send(&settings, request).err(),
        Some(OutboundError::Unavailable)
    );
    assert_eq!(peer.requests(), 1);
}

#[test]
fn no_content_status_is_read_without_waiting_for_a_body() {
    // 長さの指定が無く `close_notify` も無いので、本文を待つ実装は成功にできない。
    let (_ca, peer, settings) = setup(Behavior::CutWithoutCloseNotify(
        b"HTTP/1.1 204 No Content\r\n\r\n".to_vec(),
    ));
    let request = OutboundRequest::new(OutboundMethod::Get, url(&peer));
    assert_eq!(send(&settings, request).map(|r| r.status()), Ok(204));
}

#[test]
fn not_modified_status_ignores_the_content_length() {
    assert_eq!(
        answer(b"HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\n\r\n").map(|r| r.status()),
        Ok(304)
    );
}

#[test]
fn malformed_or_oversized_responses_are_rejected() {
    let mut oversized = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
    oversized.resize(oversized.len() + MAX_BODY + 1, b'a');
    let mut long_head = b"HTTP/1.1 200 OK\r\nx: ".to_vec();
    long_head.resize(long_head.len() + MAX_HEAD, b'a');
    long_head.extend_from_slice(b"\r\n\r\n");
    let cases: [&[u8]; 8] = [
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n\xff\xfe",
        b"HTTP/2 200\r\n\r\n",
        b"HTTP/1.1 20x OK\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\na",
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nab",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        &oversized,
        &long_head,
    ];
    for response in cases {
        assert_eq!(answer(response).err(), Some(OutboundError::InvalidResponse));
    }
}

#[test]
fn truncated_body_is_not_a_success() {
    assert_eq!(
        answer(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nok").err(),
        Some(OutboundError::Unavailable)
    );
}

#[test]
fn construction_rejects_missing_ca_broken_ca_and_zero_limit() {
    let ca = TestCa::generate("client test ca").expect("ca");
    let make = |s: OutboundSettings| TestOutboundClient::new(&s).map(|_| ());
    assert_eq!(
        make(OutboundSettings::new(Vec::new())),
        Err(OutboundClientError::NoTrustedCa)
    );
    assert_eq!(
        make(OutboundSettings::new(vec![vec![1, 2, 3]])),
        Err(OutboundClientError::InvalidCa)
    );
    let zero = OutboundSettings::new(vec![ca.der().to_vec()]).with_time_limit(Duration::ZERO);
    assert_eq!(make(zero), Err(OutboundClientError::ZeroTimeLimit));
}

#[test]
fn debug_of_the_client_shows_no_settings() {
    let ca = TestCa::generate("client test ca").expect("ca");
    let settings = OutboundSettings::new(vec![ca.der().to_vec()]);
    let client = TestOutboundClient::new(&settings).expect("client");
    assert_eq!(format!("{client:?}"), "TestOutboundClient");
}

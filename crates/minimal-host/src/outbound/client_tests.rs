//! 試験専用クライアントに固有の試験（送らずに拒む形・構築の拒否・応答の形・検証の失敗）。〔モック〕。

use std::future::Future;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};
use std::time::Duration;

use fandhe_auth_core::external_login::ConnectionId;
use fandhe_auth_core::outbound_http::{
    ConnectionOutbound, OutboundAllowlist, OutboundError, OutboundHttp, OutboundMethod,
    OutboundRequest, OutboundResponse,
};
use fandhe_auth_secret::SecretString;

use super::cert::TestCa;
use super::peer::{Behavior, Counts, OK_RESPONSE, Peer};
use super::wire::{self, MAX_BODY, MAX_HEAD, MAX_HEADERS, MAX_REQUEST, Persistence};
use super::{OutboundClientError, OutboundSettings, TestOutboundClient};

const HOST: &str = "peer.test";
const NEXT_HOST: &str = "next.test";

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

/// `ConnectionOutbound` の扱いを見るためだけに、試験の中で `OutboundHttp` の形にする。
struct Port(TestOutboundClient);

impl OutboundHttp for Port {
    async fn send(&self, req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        self.0.send(req).await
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
        let encoded = wire::encode(&request, Persistence::Close).expect("encode");
        assert_eq!(encoded.host, "peer.test");
        let port = if request.url().contains(":8443") {
            8443
        } else {
            443
        };
        assert_eq!(encoded.port, port);
        assert_eq!(encoded.message.expose(), expected);
    }
}

/// IPv6 リテラルは、接続先の値は角かっこを外し、`Host` には付けたまま書く。
#[test]
fn an_ipv6_literal_keeps_brackets_only_in_the_host_header() {
    let request = OutboundRequest::new(OutboundMethod::Get, "https://[2a00:1::1]:8443/p");
    let encoded = wire::encode(&request, Persistence::Close).expect("encode");
    assert_eq!((encoded.host.as_str(), encoded.port), ("2a00:1::1", 8443));
    assert_eq!(
        encoded.message.expose(),
        "GET /p HTTP/1.1\r\nHost: [2a00:1::1]:8443\r\nConnection: close\r\n\r\n"
    );
    for url in [
        "https://[2a00:1::1/p",
        "https://[2a00:1::1]x/p",
        "https://[2a00:1::1]:/p",
        "https://user@[2a00:1::1]/p",
    ] {
        let request = OutboundRequest::new(OutboundMethod::Get, url);
        assert_eq!(
            wire::encode(&request, Persistence::Close).err(),
            Some(OutboundError::Denied),
            "{url}"
        );
    }
}

#[test]
fn an_ipv6_literal_without_a_fixed_address_is_not_contacted() {
    let (_ca, peer, settings) = setup(Behavior::Answer(OK_RESPONSE.to_vec()));
    let url = format!("https://[::1]:{}/", peer.address().port());
    let request = OutboundRequest::new(OutboundMethod::Get, url);
    assert_eq!(
        send(&settings, request).err(),
        Some(OutboundError::Unavailable)
    );
    assert_eq!(peer.settled_connections(), Some(0));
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
        // #1270 の仕上げ。`HOST-7` の期待ではない: CR だけ・LF だけも送らない。
        ("x-test", "a\rb"),
        ("x-test", "a\nb"),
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
    // #1270 の仕上げ。`HOST-7` の期待ではない: URL の port が固定の接続先と違う（省略は 443）。
    let other_port = if port == 1 { 2 } else { 1 };
    for other in [
        format!("https://{HOST}:{other_port}/"),
        format!("https://{HOST}/"),
    ] {
        let request = OutboundRequest::new(OutboundMethod::Get, other);
        assert_eq!(
            send(&settings, request).err(),
            Some(OutboundError::Unavailable)
        );
    }
    // 表に無い名前は DNS で引かない。
    let request = OutboundRequest::new(OutboundMethod::Get, "https://unlisted.test/");
    assert_eq!(
        send(&settings, request).err(),
        Some(OutboundError::Unavailable)
    );
    assert_eq!(peer.connections(), 0);
}

/// `HOST-7` の (1)・`RVPG-50`（TASK-401 7/8）: 正しい証明書は 20 件とも届き、信頼しない CA と
/// 名前の不一致は 20 件とも `Tls` で、握手を終えず要求も届かない。
#[test]
fn each_tls_case_is_tried_twenty_times() {
    #[derive(Clone, Copy)]
    enum Case {
        Correct,
        UntrustedCa,
        NameMismatch,
    }

    let tried = |case: Case| {
        let (_ca, peer, settings) = setup(Behavior::Answer(OK_RESPONSE.to_vec()));
        let (settings, url) = match case {
            Case::Correct => (settings, url(&peer)),
            Case::UntrustedCa => {
                let other = TestCa::generate("client test ca").expect("ca");
                let settings = OutboundSettings::new(vec![other.der().to_vec()])
                    .with_address(HOST, peer.address())
                    .with_time_limit(Duration::from_secs(5));
                (settings, url(&peer))
            }
            Case::NameMismatch => (
                settings.with_address("other.test", peer.address()),
                format!("https://other.test:{}/", peer.address().port()),
            ),
        };
        let client = TestOutboundClient::new(&settings).expect("client");
        let (mut succeeded, mut refused) = (0, 0);
        for _ in 0..20 {
            let request = OutboundRequest::new(OutboundMethod::Get, url.clone());
            match block_on(client.send(request)).map(|r| r.status()) {
                Ok(200) => succeeded += 1,
                Err(OutboundError::Tls) => refused += 1,
                _ => {}
            }
        }
        (succeeded, refused, peer.settled_counts().expect("counts"))
    };
    let counts = |connections, handshakes, requests| Counts {
        connections,
        handshakes,
        requests,
    };

    assert_eq!(tried(Case::Correct), (20, 0, counts(20, 20, 20)));
    assert_eq!(tried(Case::UntrustedCa), (0, 20, counts(20, 0, 0)));
    assert_eq!(tried(Case::NameMismatch), (0, 20, counts(20, 0, 0)));
}

/// `HOST-7` の (1)・`RVPG-50`（TASK-401 2/8）: 渡した CA は全て使い、渡していない CA は信頼しない。
#[test]
fn exactly_the_configured_cas_are_trusted() {
    let peers: Vec<(TestCa, Peer, OutboundSettings)> = (0..3)
        .map(|_| setup(Behavior::Answer(OK_RESPONSE.to_vec())))
        .collect();
    let trusted = vec![peers[0].0.der().to_vec(), peers[1].0.der().to_vec()];
    let outcomes: Vec<_> = peers
        .iter()
        .map(|(_, peer, _)| {
            let settings = OutboundSettings::new(trusted.clone())
                .with_address(HOST, peer.address())
                .with_time_limit(Duration::from_secs(5));
            let request = OutboundRequest::new(OutboundMethod::Get, url(peer));
            let status = send(&settings, request).map(|r| r.status());
            (status, peer.handshakes(), peer.requests())
        })
        .collect();
    assert_eq!(
        outcomes,
        [
            (Ok(200), 1, 1),
            (Ok(200), 1, 1),
            (Err(OutboundError::Tls), 0, 0)
        ]
    );
}

/// `HOST-7` の (1)・`RVPG-50`（TASK-401 2/8）: 先に作ったクライアントの信頼を引き継がない。
#[test]
fn an_earlier_client_does_not_widen_the_trust_of_a_later_one() {
    let (_ca, peer, settings) = setup(Behavior::Answer(OK_RESPONSE.to_vec()));
    let trusting = TestOutboundClient::new(&settings).expect("client");
    let request = || OutboundRequest::new(OutboundMethod::Get, url(&peer));
    assert_eq!(
        block_on(trusting.send(request())).map(|r| r.status()),
        Ok(200)
    );

    let other = TestCa::generate("client test ca").expect("ca");
    let distrusting = OutboundSettings::new(vec![other.der().to_vec()])
        .with_address(HOST, peer.address())
        .with_time_limit(Duration::from_secs(5));
    assert_eq!(
        send(&distrusting, request()).err(),
        Some(OutboundError::Tls)
    );
    assert_eq!((peer.handshakes(), peer.requests()), (1, 1));
}

/// 3xx の受け口（`HOST`）と移動先（`NEXT_HOST`・200）。設定は両方の接続先を持つ。
fn redirecting(status: u16) -> (Peer, Peer, OutboundSettings, String) {
    let ca = TestCa::generate("client test ca").expect("ca");
    let next =
        Peer::start(&ca, NEXT_HOST, Behavior::Answer(OK_RESPONSE.to_vec())).expect("next peer");
    let location = format!("https://{NEXT_HOST}:{}/next", next.address().port());
    let response =
        format!("HTTP/1.1 {status} Redirect\r\nLocation: {location}\r\nContent-Length: 0\r\n\r\n");
    let origin =
        Peer::start(&ca, HOST, Behavior::Answer(response.into_bytes())).expect("origin peer");
    let settings = OutboundSettings::new(vec![ca.der().to_vec()])
        .with_address(HOST, origin.address())
        .with_address(NEXT_HOST, next.address())
        .with_time_limit(Duration::from_secs(5));
    (origin, next, settings, location)
}

/// `HOST-7` の (2)・`RVPG-51`（TASK-401 3/8）: 3xx と `Location` をそのまま返し、移動先へ接続しない。
#[test]
fn redirect_is_returned_once_and_not_followed() {
    for status in [302, 307, 308] {
        let (origin, next, settings, location) = redirecting(status);
        let request = OutboundRequest::new(OutboundMethod::Get, url(&origin));
        let response = send(&settings, request).expect("response");
        let locations: Vec<&str> = response
            .headers()
            .iter()
            .filter(|(name, _)| name == "Location")
            .map(|(_, value)| value.expose())
            .collect();
        assert_eq!(
            (response.status(), locations),
            (status, vec![location.as_str()])
        );
        assert_eq!((origin.connections(), origin.requests()), (1, 1));
        assert_eq!(next.settled_connections(), Some(0));
    }
}

/// `HOST-7` の (2)・`RVPG-51`（TASK-401 3/8）: 絞った口は実通信の 3xx を `Redirected` にし、再送しない。
///
/// 移動先も許可リストに載せ、止めたのが許可リストでないことを直接の送信で示す。
#[test]
fn scoped_client_rejects_a_redirect_without_resending() {
    for (status, method) in [(302, OutboundMethod::Get), (308, OutboundMethod::Post)] {
        let (origin, next, settings, location) = redirecting(status);
        let from = format!("https://{HOST}:{}/p", origin.address().port());
        let allowlist = OutboundAllowlist::new(
            ConnectionId::new("redirect-test").expect("id"),
            [from.as_str(), location.as_str()],
        )
        .expect("allowlist");
        let client = Port(TestOutboundClient::new(&settings).expect("client"));
        let scoped = ConnectionOutbound::new(&allowlist, &client);

        let mut request = OutboundRequest::new(method, from);
        if method == OutboundMethod::Post {
            request = request.with_body(SecretString::new("a=1"));
        }
        assert_eq!(
            block_on(scoped.send(request)).err(),
            Some(OutboundError::Redirected)
        );
        assert_eq!(
            (origin.requests(), next.settled_connections()),
            (1, Some(0))
        );

        let direct = OutboundRequest::new(OutboundMethod::Get, location);
        assert_eq!(block_on(scoped.send(direct)).map(|r| r.status()), Ok(200));
        assert_eq!(next.requests(), 1);
    }
}

/// 接続先の固定がループバックでなければ、接続せずに `Denied`。
#[test]
fn a_non_loopback_address_is_denied() {
    let ca = TestCa::generate("client test ca").expect("ca");
    for address in [
        "192.0.2.1:443",
        "10.0.0.1:443",
        "0.0.0.0:443",
        "169.254.169.254:443",
        "[2001:db8::1]:443",
        "[::]:443",
    ] {
        let address: SocketAddr = address.parse().expect("address");
        let settings = OutboundSettings::new(vec![ca.der().to_vec()])
            .with_address(HOST, address)
            .with_time_limit(Duration::from_millis(200));
        let request = OutboundRequest::new(OutboundMethod::Get, format!("https://{HOST}/"));
        assert_eq!(
            send(&settings, request).err(),
            Some(OutboundError::Denied),
            "{address}"
        );
    }
}

#[test]
fn response_without_length_is_read_until_close() {
    assert_eq!(
        answer(b"HTTP/1.1 200 OK\r\n\r\nok").map(|r| r.status()),
        Ok(200)
    );
}

/// `HOST-7`（TASK-401）: 応答の本文とヘッダを丸ごと照合する。名前は受けた綴りのまま、順序と同名の重複を保ち、
/// 値は前後の空白とタブだけを除く（後ろの 3 点は型の契約に定めが無く、この実装の挙動）。
///
/// 本文は位置で字が変わり、読み取り 1 回の大きさ（4096 バイト）を超える。
fn assert_headers_and_body_arrive(with_length: bool) {
    let body: String = (0..1000).map(|i| format!("{i:04};")).collect();
    let mut response = "HTTP/1.1 200 OK\r\n\
        x-lead:   lead\r\n\
        X-Test-Dup: first\r\n\
        x-trail:trail\t\t\r\n\
        x-inner: \t a \t b \t \r\n\
        X-Test-Dup: second\r\n"
        .to_owned();
    let mut expected = vec![
        ("x-lead", "lead"),
        ("X-Test-Dup", "first"),
        ("x-trail", "trail"),
        ("x-inner", "a \t b"),
        ("X-Test-Dup", "second"),
    ];
    let length = body.len().to_string();
    if with_length {
        response.push_str(&format!("Content-Length: {length}\r\n"));
        expected.push(("Content-Length", &length));
    }
    response.push_str("\r\n");
    response.push_str(&body);

    let received = answer(response.as_bytes()).expect("response");
    let headers: Vec<(&str, &str)> = received
        .headers()
        .iter()
        .map(|(name, value)| (name.as_str(), value.expose()))
        .collect();
    assert_eq!(received.status(), 200);
    assert_eq!(headers, expected);
    assert_eq!(received.body().expose(), body);
}

#[test]
fn headers_and_body_arrive_unchanged_with_a_content_length() {
    assert_headers_and_body_arrive(true);
}

#[test]
fn headers_and_body_arrive_unchanged_when_read_until_close() {
    assert_headers_and_body_arrive(false);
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

/// #1270 の仕上げ。`HOST-7` の期待ではない: このクライアントの件数の上限（試験の固定値で、要件の値ではない）。
#[test]
fn response_header_count_is_limited() {
    let response = |count: usize| {
        let headers = "a:\r\n".repeat(count - 1);
        let text = format!("HTTP/1.1 200 OK\r\n{headers}Content-Length: 0\r\n\r\n");
        // 大きさの上限より先に件数の上限が効くことを確かめる形にする。
        assert!(text.len() < MAX_HEAD);
        text
    };
    assert_eq!(
        answer(response(MAX_HEADERS).as_bytes()).map(|r| r.headers().len()),
        Ok(MAX_HEADERS)
    );
    assert_eq!(
        answer(response(MAX_HEADERS + 1).as_bytes()).err(),
        Some(OutboundError::InvalidResponse)
    );
}

/// #1270 の仕上げ。`HOST-7` の期待ではない: このクライアントの要求の上限（試験の固定値で、要件の値ではない）。
#[test]
fn request_size_is_limited() {
    let (_ca, peer, settings) = setup(Behavior::Answer(OK_RESPONSE.to_vec()));
    let request = |length: usize| {
        OutboundRequest::new(OutboundMethod::Post, url(&peer))
            .with_body(SecretString::new("a".repeat(length)))
    };
    // 本文の長さが 5 桁の間は、本文のほかの大きさは変わらない。
    let probe = wire::encode(&request(10_000), Persistence::Close).expect("encode");
    let overhead = probe.message.expose().len() - 10_000;
    let largest = MAX_REQUEST - overhead;
    assert_eq!(
        send(&settings, request(largest + 1)).err(),
        Some(OutboundError::Denied)
    );
    assert_eq!(peer.connections(), 0);
    assert_eq!(
        send(&settings, request(largest)).map(|r| r.status()),
        Ok(200)
    );
    assert_eq!(peer.requests(), 1);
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
    // 読める CA があっても、壊れた CA を黙って捨てない（`HOST-7` の (1)）。
    for mixed in [
        vec![ca.der().to_vec(), vec![1, 2, 3]],
        vec![vec![1, 2, 3], ca.der().to_vec()],
    ] {
        assert_eq!(
            make(OutboundSettings::new(mixed)),
            Err(OutboundClientError::InvalidCa)
        );
    }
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

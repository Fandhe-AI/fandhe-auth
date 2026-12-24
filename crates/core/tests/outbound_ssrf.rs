//! 接続に絞った口を通した SSRF の負の試験（`HOST-8`。TASK-723）。公開 API だけを使う。
//! 固定の IP と模擬の口の合格は、実物の名前解決・通信の証拠ではない（`ACPT-7`）。
//! 範囲の境界値は `outbound_resolution.rs` が持つ。

use std::error::Error;
use std::future::Future;
use std::net::IpAddr;
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::external_login::ConnectionId;
use fandhe_auth_core::outbound_http::{
    ConnectionOutbound, OutboundAllowlist, OutboundAllowlistError, OutboundError, OutboundHttp,
    OutboundMethod, OutboundRequest, OutboundResponse, check_plugin_resolution,
};
use fandhe_auth_secret::SecretString;

const TOKEN: &str = "https://idp.example/token";
/// 公開の範囲の任意の値（特定の宛先を指す意図は無い。接続はしない）。
const OUTSIDE: &str = "11.0.0.1";

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

/// 固定の解決結果を検査し、通ったときだけ送信を数える模擬の口。
struct Resolving {
    addrs: Vec<IpAddr>,
    body: String,
    /// 許可リストを通って呼ばれた回数。
    reached: AtomicUsize,
    /// 解決結果の検査も通って送った回数。
    sent: AtomicUsize,
}

impl Resolving {
    fn new(addrs: &[&str]) -> Self {
        Self {
            addrs: addrs.iter().map(|a| a.parse().unwrap()).collect(),
            body: String::new(),
            reached: AtomicUsize::new(0),
            sent: AtomicUsize::new(0),
        }
    }

    /// `(reached, sent)`。
    fn counts(&self) -> (usize, usize) {
        (
            self.reached.load(Ordering::SeqCst),
            self.sent.load(Ordering::SeqCst),
        )
    }
}

impl OutboundHttp for Resolving {
    async fn send(&self, _req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        self.reached.fetch_add(1, Ordering::SeqCst);
        check_plugin_resolution(&self.addrs)?;
        self.sent.fetch_add(1, Ordering::SeqCst);
        Ok(OutboundResponse::new(
            200,
            vec![],
            SecretString::new(self.body.as_str()),
        ))
    }
}

fn allowlist() -> OutboundAllowlist {
    OutboundAllowlist::new(ConnectionId::new("a").unwrap(), [TOKEN]).unwrap()
}

fn post<H: OutboundHttp>(http: &H, url: &str) -> Result<OutboundResponse, OutboundError> {
    block_on(http.send(OutboundRequest::new(OutboundMethod::Post, url)))
}

/// 許可リストに載った名前が `addrs` に解決されたときの拒否。送信は 0 件。
fn denied_by_resolution(addrs: &[&str]) -> OutboundError {
    let (list, http) = (allowlist(), Resolving::new(addrs));
    let error = post(&ConnectionOutbound::new(&list, &http), TOKEN).expect_err(&addrs.join(","));
    assert_eq!(http.counts(), (1, 0), "{addrs:?}");
    error
}

/// 許可リストを通らない `url` の拒否。解決結果は外向きにして、拒否の理由を許可リストに限る。
fn denied_by_allowlist(url: &str) -> OutboundError {
    let (list, http) = (allowlist(), Resolving::new(&[OUTSIDE]));
    let error = post(&ConnectionOutbound::new(&list, &http), url).expect_err(url);
    assert_eq!(http.counts(), (0, 0), "{url}");
    error
}

fn assert_each_denied_by_resolution(addrs: &[&str]) {
    for addr in addrs {
        assert_eq!(
            denied_by_resolution(&[addr]),
            OutboundError::Denied,
            "{addr}"
        );
    }
}

#[test]
fn host_8_ssrf_control_outside_address_is_sent_once() {
    let (list, http) = (allowlist(), Resolving::new(&[OUTSIDE]));
    let response = post(&ConnectionOutbound::new(&list, &http), TOKEN).unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(http.counts(), (1, 1));
}

#[test]
fn host_8_ssrf_denies_name_resolving_to_loopback() {
    assert_each_denied_by_resolution(&[
        "127.0.0.1",
        "::1",
        // 4 種のほかの範囲（`D-2026-12-24-5`）: 未指定アドレス（ループバックではない）。
        "0.0.0.0",
        "::",
    ]);
}

#[test]
fn host_8_ssrf_denies_name_resolving_to_link_local_or_metadata() {
    assert_each_denied_by_resolution(&[
        "169.254.169.254",
        "fe80::1",
        "100.100.100.200",
        "168.63.129.16",
        "fd00:ec2::254",
    ]);
}

#[test]
fn host_8_ssrf_denies_name_resolving_to_private() {
    assert_each_denied_by_resolution(&["10.0.0.1", "172.16.0.1", "192.168.0.1", "fd00::1"]);
}

#[test]
fn host_8_ssrf_denies_name_resolving_to_ipv6_embedding_ipv4() {
    // `D-2026-12-24-5` の範囲: 埋め込まれた IPv4 の値を見ず、接頭辞で拒否する。
    assert_each_denied_by_resolution(&[
        "::ffff:169.254.169.254",
        "::169.254.169.254",
        "64:ff9b::a9fe:a9fe",
        "2002:a9fe:a9fe::1",
        "2001::1",
    ]);
}

#[test]
fn host_8_ssrf_denies_mixed_or_empty_resolution() {
    let cases: [&[&str]; 5] = [
        &["10.0.0.1", OUTSIDE],
        &[OUTSIDE, "127.0.0.1", OUTSIDE],
        &[OUTSIDE, "169.254.169.254"],
        &[OUTSIDE, "2000::1", "::1"],
        &[],
    ];
    for addrs in cases {
        assert_eq!(
            denied_by_resolution(addrs),
            OutboundError::Denied,
            "{addrs:?}"
        );
    }
}

#[test]
fn host_8_ssrf_denies_internal_hosts_in_url() {
    for host in [
        "127.0.0.1",
        "127.1",
        "2130706433",
        "0x7f000001",
        "017700000001",
        "169.254.169.254",
        "[::1]",
        "[::ffff:127.0.0.1]",
        "localhost",
        "a.localhost",
    ] {
        let url = format!("https://{host}/token");
        assert_eq!(denied_by_allowlist(&url), OutboundError::Denied, "{url}");
        // 載っていないから落ちただけでなく、登録そのものもできない。
        let registered =
            OutboundAllowlist::new(ConnectionId::new("a").unwrap(), [TOKEN, url.as_str()]);
        assert_eq!(
            registered.unwrap_err(),
            OutboundAllowlistError::InvalidDestination,
            "{url}"
        );
    }
}

#[test]
fn host_8_ssrf_denies_internal_destination_named_in_response() {
    for next in [
        "https://169.254.169.254/token",
        "https://internal.example/token",
    ] {
        let list = allowlist();
        let http = Resolving {
            body: next.to_owned(),
            ..Resolving::new(&[OUTSIDE])
        };
        let scoped = ConnectionOutbound::new(&list, &http);
        let response = post(&scoped, TOKEN).unwrap();
        assert_eq!(
            post(&scoped, response.body().expose()).unwrap_err(),
            OutboundError::Denied,
            "{next}"
        );
        assert_eq!(http.counts(), (1, 1), "{next}");
    }
}

/// 落ちた段と攻撃の形を、誤りから探れないこと。
#[test]
fn host_8_ssrf_failure_reason_is_uniform() {
    let resolutions: [&[&str]; 6] = [
        &["127.0.0.1"],
        &["169.254.169.254"],
        &["10.0.0.1"],
        &["::ffff:169.254.169.254"],
        &[OUTSIDE, "10.0.0.1"],
        &[],
    ];
    let urls = [
        "https://127.0.0.1/token",
        "https://[::1]/token",
        "https://localhost/token",
        "https://internal.example/token",
        "https://other.example/token",
    ];
    let errors: Vec<OutboundError> = resolutions
        .iter()
        .map(|addrs| denied_by_resolution(addrs))
        .chain(urls.iter().map(|url| denied_by_allowlist(url)))
        .collect();
    let (debug, display) = (format!("{:?}", errors[0]), errors[0].to_string());
    for error in &errors {
        assert_eq!(*error, OutboundError::Denied);
        assert_eq!(format!("{error:?}"), debug);
        assert_eq!(error.to_string(), display);
        assert!(error.source().is_none());
    }
    // 誤りの文字列に宛先を載せない（`SECR-23`）。
    let inputs = resolutions.iter().flat_map(|a| a.iter().copied()).chain([
        "[::1]",
        "localhost",
        "internal.example",
        "other.example",
        "idp.example",
    ]);
    for input in inputs {
        assert!(
            !debug.contains(input) && !display.contains(input),
            "{input}"
        );
    }
}

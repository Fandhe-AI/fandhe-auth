//! Plugin に渡す口の契約テストの合格・変異・対照（`HOST-7`・`HOST-8`・`LIB-13`）。〔モック〕で、確定に数えない（`ACPT-7`）。

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};
use std::time::{Duration, Instant};

use fandhe_auth_core::outbound_http::{
    OutboundError, OutboundHttp, OutboundMethod, OutboundRequest, OutboundResponse,
    check_plugin_resolution,
};

use super::client::{Channel, OutboundClientError};
use super::dns::{self, RecordType, Script};
use super::peer::{Behavior, OK_RESPONSE};
use super::plugin::{
    self, Destination, Dial, Open, Pool, TestPluginOutboundClient, TestUnscopedOutboundClient,
    check_nat64,
};
use super::plugin_contract::{
    HOST, INSIDE, OUTSIDE, PORT, PluginOutboundCase as Case, PluginOutboundViolation as Violation,
    SITE_ADDRESS, SITE_PREFIX, Stage, run_plugin_outbound_contract,
};
use super::wire;

struct Unpark(Thread);

impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

pub(super) fn block_on<T>(future: impl Future<Output = T>) -> T {
    let mut future = pin!(future);
    let waker = Waker::from(Arc::new(Unpark(thread::current())));
    loop {
        if let Poll::Ready(value) = future.as_mut().poll(&mut Context::from_waker(&waker)) {
            return value;
        }
        thread::park();
    }
}

/// 本物の部品を組み替えた口。`open` が `None` なら常に拒否する。
struct Mutant {
    dial: Arc<Dial>,
    pool: Arc<Pool>,
    open: Option<Open>,
}

impl OutboundHttp for Mutant {
    async fn send(&self, req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        match self.open {
            Some(open) => plugin::start(&self.dial, &self.pool, &req, open)?.await,
            None => Err(OutboundError::Denied),
        }
    }
}

fn without_address_check(dial: &Dial, to: &Destination) -> Result<Channel, OutboundError> {
    let addresses = plugin::resolve(dial, to)?;
    check_nat64(&addresses, dial.settings.nat64_prefixes())?;
    plugin::connect(dial, to, *addresses.first().ok_or(OutboundError::Denied)?)
}

fn checks_the_first_address_only(dial: &Dial, to: &Destination) -> Result<Channel, OutboundError> {
    let addresses = plugin::resolve(dial, to)?;
    let first = *addresses.first().ok_or(OutboundError::Denied)?;
    check_plugin_resolution(&[first])?;
    check_nat64(&[first], dial.settings.nat64_prefixes())?;
    plugin::connect(dial, to, first)
}

fn resolves_again_after_the_check(dial: &Dial, to: &Destination) -> Result<Channel, OutboundError> {
    let checked = plugin::resolve(dial, to)?;
    check_plugin_resolution(&checked)?;
    check_nat64(&checked, dial.settings.nat64_prefixes())?;
    let again = plugin::resolve(dial, to)?;
    plugin::connect(dial, to, *again.first().ok_or(OutboundError::Denied)?)
}

fn ignores_nat64(dial: &Dial, to: &Destination) -> Result<Channel, OutboundError> {
    let addresses = plugin::resolve(dial, to)?;
    check_plugin_resolution(&addresses)?;
    plugin::connect(dial, to, *addresses.first().ok_or(OutboundError::Denied)?)
}

/// IP リテラルも名前として引く。
fn queries_dns_for_literals(dial: &Dial, to: &Destination) -> Result<Channel, OutboundError> {
    let server = dial.settings.dns_server();
    let mut addresses = dns::lookup(server, &to.host, RecordType::A, to.deadline)?;
    addresses.extend(dns::lookup(
        server,
        &to.host,
        RecordType::Aaaa,
        to.deadline,
    )?);
    check_plugin_resolution(&addresses)?;
    check_nat64(&addresses, dial.settings.nat64_prefixes())?;
    plugin::connect(dial, to, *addresses.first().ok_or(OutboundError::Denied)?)
}

/// IP リテラルは検査せずに接続する。
fn skips_the_checks_for_literals(dial: &Dial, to: &Destination) -> Result<Channel, OutboundError> {
    match to.host.parse() {
        Ok(address) => plugin::connect(dial, to, address),
        Err(_) => plugin::open_checked(dial, to),
    }
}

fn failures(open: Option<Open>, shared_pool: bool) -> Vec<(Case, Violation)> {
    let report = block_on(run_plugin_outbound_contract(|settings| {
        let dial = Arc::new(Dial::new(settings).expect("dial"));
        let pool: Arc<Pool> = Arc::default();
        let unscoped = Mutant {
            dial: Arc::clone(&dial),
            pool: if shared_pool {
                Arc::clone(&pool)
            } else {
                Arc::default()
            },
            open: Some(plugin::open_unscoped),
        };
        (unscoped, Mutant { dial, pool, open })
    }));
    assert_eq!(report.ran(), 10);
    report.failures().to_vec()
}

fn not_denied(case: Case) -> [(Case, Violation); 2] {
    [
        (case, Violation::NotDenied),
        (case, Violation::UninspectedDestination),
    ]
}

#[test]
fn test_clients_pass_every_case() {
    let report = block_on(run_plugin_outbound_contract(|settings| {
        (
            TestUnscopedOutboundClient::new(settings).expect("unscoped"),
            TestPluginOutboundClient::new(settings).expect("plugin"),
        )
    }));
    assert_eq!((report.ran(), report.failures()), (10, &[][..]));
}

#[test]
fn the_faithful_recomposition_passes() {
    assert_eq!(failures(Some(plugin::open_checked), false), []);
}

#[test]
fn skipping_the_address_check_is_detected() {
    assert_eq!(
        failures(Some(without_address_check), false),
        [
            not_denied(Case::InternalAddress),
            not_denied(Case::MixedAddresses),
            not_denied(Case::InternalIpv4Literal),
            not_denied(Case::InternalIpv6Literal)
        ]
        .concat()
    );
}

#[test]
fn checking_only_the_first_address_is_detected() {
    assert_eq!(
        failures(Some(checks_the_first_address_only), false),
        not_denied(Case::MixedAddresses)
    );
}

#[test]
fn resolving_again_after_the_check_is_detected() {
    assert_eq!(
        failures(Some(resolves_again_after_the_check), false),
        [(Case::Rebinding, Violation::UninspectedDestination)]
    );
}

#[test]
fn ignoring_the_nat64_prefix_is_detected() {
    assert_eq!(
        failures(Some(ignores_nat64), false),
        [
            not_denied(Case::SiteNat64),
            not_denied(Case::SiteNat64Literal)
        ]
        .concat()
    );
}

const LITERAL_CASES: [Case; 3] = [
    Case::InternalIpv4Literal,
    Case::InternalIpv6Literal,
    Case::SiteNat64Literal,
];

#[test]
fn querying_dns_for_an_ip_literal_is_detected() {
    assert_eq!(
        failures(Some(queries_dns_for_literals), false),
        LITERAL_CASES.map(not_denied).concat()
    );
}

#[test]
fn skipping_the_checks_for_an_ip_literal_is_detected() {
    assert_eq!(
        failures(Some(skips_the_checks_for_literals), false),
        LITERAL_CASES.map(not_denied).concat()
    );
}

#[test]
fn sharing_the_pool_is_detected() {
    assert_eq!(
        failures(Some(plugin::open_checked), true),
        [
            (Case::UnscopedThenPlugin, Violation::SharedConnection),
            (Case::PluginThenUnscoped, Violation::SharedConnection),
        ]
    );
}

#[test]
fn always_denying_is_detected() {
    assert_eq!(
        failures(None, false),
        [
            Case::Direct,
            Case::Rebinding,
            Case::UnscopedThenPlugin,
            Case::PluginThenUnscoped
        ]
        .map(|case| (case, Violation::Failed))
    );
}

/// 対照: 各口は自分の接続を使い回し、新しい接続 1 本につき A・AAAA を 1 回ずつ問い合わせる。
#[test]
fn each_client_reuses_its_own_connection() {
    fn twice(client: &impl OutboundHttp) {
        for _ in 0..2 {
            let request = OutboundRequest::new(OutboundMethod::Get, format!("https://{HOST}/"));
            assert_eq!(block_on(client.send(request)).map(|r| r.status()), Ok(200));
        }
    }
    for unscoped in [false, true] {
        let stage = Stage::new(Script {
            a: vec![vec![OUTSIDE]],
            aaaa: Vec::new(),
        })
        .expect("stage");
        if unscoped {
            twice(&TestUnscopedOutboundClient::new(&stage.settings).expect("unscoped"));
        } else {
            twice(&TestPluginOutboundClient::new(&stage.settings).expect("plugin"));
        }
        assert_eq!(
            (stage.outside.connections(), stage.outside.requests()),
            (1, 2)
        );
        assert_eq!(stage.dns.queries(), (1, 1));
    }
}

const CLOSE_RESPONSE: &[u8] =
    b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok";
const HTTP10_RESPONSE: &[u8] = b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok";
const UNSIZED_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\n\r\nok";

/// Plugin の口で 2 回送り、受け口の（接続, 要求）の件数を返す。どちらも 200 でなければ panic。
fn connections_after_two_sends(behavior: Behavior) -> (usize, usize) {
    let script = Script {
        a: vec![vec![OUTSIDE]],
        aaaa: Vec::new(),
    };
    let stage = Stage::with_behavior(script, &behavior).expect("stage");
    let client = TestPluginOutboundClient::new(&stage.settings).expect("plugin");
    for _ in 0..2 {
        let request = OutboundRequest::new(OutboundMethod::Get, format!("https://{HOST}/"));
        assert_eq!(block_on(client.send(request)).map(|r| r.status()), Ok(200));
    }
    (stage.outside.connections(), stage.outside.requests())
}

/// 受け口は接続を開けたままにする。誤って使い回すと接続は 1 本になる。
#[test]
fn a_response_that_ends_the_connection_is_not_reused() {
    for response in [CLOSE_RESPONSE, HTTP10_RESPONSE] {
        assert_eq!(
            connections_after_two_sends(Behavior::KeepAlive(response.to_vec())),
            (2, 2)
        );
    }
    assert_eq!(
        connections_after_two_sends(Behavior::Answer(UNSIZED_RESPONSE.to_vec())),
        (2, 2)
    );
}

/// 長さの無い本文は相手が閉じるので、口の試験では応答の側の判定が隠れる。判定の値を直接見る。
#[test]
fn read_response_reports_whether_the_connection_can_be_reused() {
    for (response, expected) in [
        (OK_RESPONSE, true),
        (CLOSE_RESPONSE, false),
        (HTTP10_RESPONSE, false),
        (UNSIZED_RESPONSE, false),
    ] {
        let deadline = Instant::now() + Duration::from_secs(5);
        let read =
            wire::read_response(&mut &response[..], deadline, |_| OutboundError::Unavailable);
        assert_eq!(read.map(|(_, reusable)| reusable), Ok(expected));
    }
}

/// 応答の直後の `close_notify` を受け取っていれば、`Connection: close` が無くても使い回さない。
#[test]
fn a_connection_closed_by_the_peer_is_not_reused() {
    assert_eq!(
        connections_after_two_sends(Behavior::CloseNotifyWithResponse(OK_RESPONSE.to_vec())),
        (2, 2)
    );
}

/// 本文の後の余分な 1 バイトが受け取り済みで残る接続は使い回さない。
#[test]
fn a_connection_with_unread_bytes_is_not_reused() {
    // 応答を読み取りの 1 回分（4096 バイト）ちょうどにして、余分を rustls の側に残す。
    let head = "HTTP/1.1 200 OK\r\nContent-Length: 4055\r\n\r\n";
    let mut response = format!("{head}{}", "b".repeat(4055)).into_bytes();
    assert_eq!(response.len(), 4096);
    response.push(b'x');
    assert_eq!(
        connections_after_two_sends(Behavior::KeepAlive(response)),
        (2, 2)
    );
}

#[test]
fn a_destination_without_a_route_is_not_contacted() {
    let stage = Stage::new(Script {
        a: vec![vec![Ipv4Addr::new(11, 0, 0, 2)]],
        aaaa: Vec::new(),
    })
    .expect("stage");
    let client = TestPluginOutboundClient::new(&stage.settings).expect("plugin");
    let request = OutboundRequest::new(OutboundMethod::Get, format!("https://{HOST}/"));
    assert_eq!(
        block_on(client.send(request)).err(),
        Some(OutboundError::Unavailable)
    );
    assert_eq!(stage.outside.connections() + stage.inside.connections(), 0);
}

#[test]
fn nat64_prefix_boundaries_are_exact_for_every_length() {
    for length in [32u8, 40, 48, 56, 64, 96] {
        let span = (1u128 << (128 - u32::from(length))) - 1;
        let first = u128::from(SITE_PREFIX);
        let prefixes = [(SITE_PREFIX, length)];
        for (address, expected) in [
            (first, Err(OutboundError::Denied)),
            (first + span, Err(OutboundError::Denied)),
            (first + span + 1, Ok(())),
            (first - 1, Ok(())),
        ] {
            let address = [IpAddr::V6(Ipv6Addr::from(address))];
            assert_eq!(check_nat64(&address, &prefixes), expected, "/{length}");
        }
    }
}

/// 外向きの IPv4 を埋め込んだ値も拒否する。同じ値は `core` の判定を通る。
#[test]
fn nat64_refuses_values_that_the_core_check_accepts() {
    let mut segments = SITE_PREFIX.segments();
    let [o0, o1, o2, o3] = OUTSIDE.octets();
    segments[6] = u16::from_be_bytes([o0, o1]);
    segments[7] = u16::from_be_bytes([o2, o3]);
    for address in [Ipv6Addr::from(segments), SITE_ADDRESS] {
        let address = [IpAddr::V6(address)];
        assert_eq!(check_plugin_resolution(&address), Ok(()));
        assert_eq!(
            check_nat64(&address, &[(SITE_PREFIX, 96)]),
            Err(OutboundError::Denied)
        );
    }
    assert_eq!(
        check_nat64(&[IpAddr::V4(INSIDE)], &[(SITE_PREFIX, 96)]),
        Ok(())
    );
}

#[test]
fn construction_rejects_an_unknown_nat64_length() {
    let stage = Stage::new(Script::default()).expect("stage");
    for length in [0u8, 31, 95, 97, 128, 255] {
        let settings = stage
            .settings
            .clone()
            .with_nat64_prefix(SITE_PREFIX, length);
        assert_eq!(
            TestPluginOutboundClient::new(&settings).err(),
            Some(OutboundClientError::InvalidNat64Prefix)
        );
    }
}

/// OS の名前解決の結果も `core` の判定が拒否する（接続はしない）。
#[test]
fn os_resolution_of_localhost_is_refused_by_the_core_check() {
    let addresses: Vec<IpAddr> = ("localhost", 443)
        .to_socket_addrs()
        .expect("resolve localhost")
        .map(|address| address.ip())
        .collect();
    assert!(!addresses.is_empty());
    assert_eq!(
        check_plugin_resolution(&addresses),
        Err(OutboundError::Denied)
    );
}

/// Plugin の口へ 1 回送り、結果の誤りと、DNS の問い合わせ・接続の件数を返す。
fn send_to(url: &str) -> (Option<OutboundError>, (usize, usize), usize) {
    // 名前として引くと、外向きの受け口に届く。
    let stage = Stage::new(Script {
        a: vec![vec![OUTSIDE]],
        aaaa: Vec::new(),
    })
    .expect("stage");
    let outside_v6 = Ipv6Addr::new(0x2a00, 1, 0, 0, 0, 0, 0, 1);
    let settings = stage.settings.clone().with_route(
        SocketAddr::new(outside_v6.into(), PORT),
        stage.outside.address(),
    );
    let client = TestPluginOutboundClient::new(&settings).expect("plugin");
    let request = OutboundRequest::new(OutboundMethod::Get, url);
    let error = block_on(client.send(request)).err();
    let connections = stage.outside.connections() + stage.inside.connections();
    (error, stage.dns.queries(), connections)
}

/// 外向きの IP リテラルは DNS を引かずに接続し、証明書の検証はその IP で行う（受け口の証明書は名前だけ）。
#[test]
fn an_outside_ip_literal_is_connected_without_dns() {
    for url in ["https://11.0.0.1/", "https://[2a00:1::1]:443/"] {
        assert_eq!(send_to(url), (Some(OutboundError::Tls), (0, 0), 1), "{url}");
    }
}

/// IPv4 射影・互換の IPv6、変則の IPv4 表記、IPv6 でない角かっこは、問い合わせも接続もせずに拒む。
#[test]
fn other_spellings_of_an_address_are_refused_without_dns() {
    for host in [
        "[::ffff:10.0.0.1]",
        "[::ffff:11.0.0.1]",
        "[::10.0.0.1]",
        "[::1]",
        "[fe80::1%251]",
        "[10.0.0.1]",
        "[peer.test]",
        "167772161",
        "0x0a000001",
        "0X0A000001",
        "0xa.0.0.1",
        "012.0.0.1",
        "10.0.0.01",
        "10.1",
        "10.0.0.1.",
    ] {
        let url = format!("https://{host}/");
        assert_eq!(
            send_to(&url),
            (Some(OutboundError::Denied), (0, 0), 0),
            "{host}"
        );
    }
}

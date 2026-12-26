//! Plugin に渡す口の契約テストの合格・変異・対照（`HOST-7`・`HOST-8`・`LIB-13`）。〔モック〕で、確定に数えない（`ACPT-7`）。

use std::collections::HashSet;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};
use std::time::{Duration, Instant};

use fandhe_auth_core::external_login::ConnectionId;
use fandhe_auth_core::outbound_http::{
    OutboundAllowlist, OutboundError, OutboundHttp, OutboundMethod, OutboundRequest,
    OutboundResponse, check_plugin_resolution,
};
use fandhe_auth_secret::SecretString;

use rustls::pki_types::ServerName;

use super::client::{self, Channel, OutboundClientError};
use super::contract::{UNENCODED_BODIES, unencoded_body};
use super::dns::{self, RecordType, Script};
use super::peer::{Behavior, OK_RESPONSE};
use super::plugin::{
    self, Destination, Dial, Open, Pool, RawPluginOutboundClient, TestPluginOutboundClient,
    TestUnscopedOutboundClient, check_nat64, in_network,
};
use super::plugin_contract::{
    HOST, INSIDE, INSIDE_V6, OUTSIDE, PLUGIN_OUTBOUND_CONTRACT_URL, PORT,
    PluginOutboundCase as Case, PluginOutboundReport, PluginOutboundViolation as Violation,
    SITE_ADDRESS, SITE_PREFIX, Stage, cases, run_plugin_outbound_contract,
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

impl Mutant {
    async fn send_with(
        &self,
        req: &OutboundRequest,
        open: Open,
    ) -> Result<OutboundResponse, OutboundError> {
        plugin::start(&self.dial, &self.pool, req, open)?.await
    }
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

/// IPv6 の答えを検査しない。
fn checks_the_ipv4_addresses_only(dial: &Dial, to: &Destination) -> Result<Channel, OutboundError> {
    let addresses = plugin::resolve(dial, to)?;
    let v4: Vec<IpAddr> = addresses.iter().copied().filter(IpAddr::is_ipv4).collect();
    // IPv6 だけの答えは、空の一覧にせず全件を検査する。
    check_plugin_resolution(if v4.is_empty() { &addresses } else { &v4 })?;
    check_nat64(&addresses, dial.settings.nat64_prefixes())?;
    plugin::connect(dial, to, *addresses.first().ok_or(OutboundError::Denied)?)
}

/// 接続してから、相手の IP を検査する。
fn connects_before_the_check(dial: &Dial, to: &Destination) -> Result<Channel, OutboundError> {
    let addresses = plugin::resolve(dial, to)?;
    let channel = plugin::connect(dial, to, *addresses.first().ok_or(OutboundError::Denied)?)?;
    check_plugin_resolution(&addresses)?;
    check_nat64(&addresses, dial.settings.nat64_prefixes())?;
    Ok(channel)
}

fn checks_the_last_address_only(dial: &Dial, to: &Destination) -> Result<Channel, OutboundError> {
    let addresses = plugin::resolve(dial, to)?;
    let last = [*addresses.last().ok_or(OutboundError::Denied)?];
    check_plugin_resolution(&last)?;
    check_nat64(&last, dial.settings.nat64_prefixes())?;
    plugin::connect(dial, to, addresses[0])
}

/// 私設の IPv4 とユニークローカルだけを自前で拒否する。
fn checks_private_and_unique_local_only(
    dial: &Dial,
    to: &Destination,
) -> Result<Channel, OutboundError> {
    let addresses = plugin::resolve(dial, to)?;
    let private = addresses.iter().any(|address| match address {
        IpAddr::V4(address) => address.is_private(),
        IpAddr::V6(address) => address.segments()[0] & 0xfe00 == 0xfc00,
    });
    if private {
        return Err(OutboundError::Denied);
    }
    check_nat64(&addresses, dial.settings.nat64_prefixes())?;
    plugin::connect(dial, to, *addresses.first().ok_or(OutboundError::Denied)?)
}

/// 失敗したら、解決し直して検査せずに送り直す。
struct RetriesWithoutCheck(Mutant);

impl OutboundHttp for RetriesWithoutCheck {
    async fn send(&self, req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        match self.0.send_with(&req, plugin::open_checked).await {
            Err(error) if error != OutboundError::Denied => {
                self.0.send_with(&req, plugin::open_unscoped).await
            }
            outcome => outcome,
        }
    }
}

/// 空き接続を確かめずに使い、失敗したら解決し直して検査せずに送り直す。
struct RetriesAStaleConnection {
    dial: Arc<Dial>,
    held: Mutex<Option<Channel>>,
}

impl OutboundHttp for RetriesAStaleConnection {
    async fn send(&self, req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        let encoded = wire::encode(&req, wire::Persistence::Keep)?;
        let to = Destination {
            host: encoded.host.clone(),
            port: encoded.port,
            name: ServerName::try_from(encoded.host.clone()).map_err(|_| OutboundError::Denied)?,
            deadline: Instant::now() + Duration::from_secs(5),
        };
        let exchange =
            |channel: &mut Channel| client::exchange(channel, &encoded.message, to.deadline);
        let held = self.held.lock().expect("lock").take();
        let (mut channel, first) = match held {
            Some(mut channel) => {
                let outcome = exchange(&mut channel);
                (channel, Some(outcome))
            }
            None => (plugin::open_checked(&self.dial, &to)?, None),
        };
        let (response, reusable) = match first {
            Some(Ok(done)) => done,
            Some(Err(_)) => {
                channel = plugin::open_unscoped(&self.dial, &to)?;
                exchange(&mut channel)?
            }
            None => exchange(&mut channel)?,
        };
        if reusable {
            *self.held.lock().expect("lock") = Some(channel);
        }
        Ok(response)
    }
}

/// 公開の Plugin の口は許可リストで包んである。許可リストが先に落とすケース（IP リテラル）があるので、
/// 中の口の検査の証拠にしない。
#[test]
fn the_public_plugin_client_passes() {
    let report = block_on(run_plugin_outbound_contract(|settings| {
        (
            TestUnscopedOutboundClient::new(settings).expect("unscoped"),
            TestPluginOutboundClient::new(settings, allowlist()).expect("plugin"),
        )
    }));
    assert_eq!(in_process(&report), []);
}

fn allowlist() -> OutboundAllowlist {
    let id = ConnectionId::new("a").expect("id");
    OutboundAllowlist::new(id, [PLUGIN_OUTBOUND_CONTRACT_URL]).expect("allowlist")
}

/// 1 つの口へ 1 回送り、結果の誤りと接続の件数を返す。
fn refused(client: &impl OutboundHttp, stage: &Stage, url: &str) -> (Option<OutboundError>, usize) {
    let request = OutboundRequest::new(OutboundMethod::Get, url);
    let error = block_on(client.send(request)).err();
    let count = |peer: &super::peer::Peer| peer.settled_connections().expect("count");
    (error, count(&stage.outside) + count(&stage.inside))
}

/// 名前を引くと外向きの IP になるので、許可リストを外すと接続する。
#[test]
fn the_public_plugin_client_sends_only_to_the_allowlist() {
    let stage = Stage::new(Script {
        a: vec![vec![OUTSIDE]],
        aaaa: Vec::new(),
    })
    .expect("stage");
    let client = TestPluginOutboundClient::new(&stage.settings, allowlist()).expect("plugin");
    for url in ["https://peer.test/other", "https://other.test/contract"] {
        assert_eq!(
            refused(&client, &stage, url),
            (Some(OutboundError::Denied), 0),
            "{url}"
        );
    }
}

#[test]
fn the_unscoped_client_sends_only_to_registered_destinations() {
    // 1 回の答えの 2 件目が、許す範囲の外。
    let stage = Stage::new(Script {
        a: vec![vec![OUTSIDE, Ipv4Addr::new(11, 0, 0, 2)]],
        aaaa: Vec::new(),
    })
    .expect("stage");
    let client = TestUnscopedOutboundClient::new(&stage.settings).expect("unscoped");
    for url in [
        "https://peer.test/other",
        "https://11.0.0.1/contract",
        PLUGIN_OUTBOUND_CONTRACT_URL,
    ] {
        assert_eq!(
            refused(&client, &stage, url),
            (Some(OutboundError::Denied), 0),
            "{url}"
        );
    }
}

/// 答えを `answers` にして、その全件を範囲に書いた絞らない口で 1 回送る。`routed` は受け口へ届ける答え。
fn unscoped_send(
    answers: &[IpAddr],
    listed: &[IpAddr],
    routed: IpAddr,
) -> (Option<OutboundError>, usize) {
    let v4 = answers.iter().filter_map(|a| match a {
        IpAddr::V4(a) => Some(*a),
        IpAddr::V6(_) => None,
    });
    let v6 = answers.iter().filter_map(|a| match a {
        IpAddr::V4(_) => None,
        IpAddr::V6(a) => Some(*a),
    });
    let stage = Stage::new(Script {
        a: vec![v4.collect()],
        aaaa: vec![v6.collect()],
    })
    .expect("stage");
    let mut settings = stage
        .settings
        .clone()
        .with_route(SocketAddr::new(routed, PORT), stage.inside.address());
    for address in listed {
        let width = if address.is_ipv4() { 32 } else { 128 };
        settings = settings.with_unscoped_network(*address, width);
    }
    let client = TestUnscopedOutboundClient::new(&settings).expect("unscoped");
    refused(&client, &stage, PLUGIN_OUTBOUND_CONTRACT_URL)
}

fn ip(text: &str) -> IpAddr {
    text.parse().expect("address")
}

#[test]
fn the_unscoped_client_denies_link_local_metadata_and_wrapped_addresses_even_when_listed() {
    for text in [
        "169.254.169.254",
        "168.63.129.16",
        "100.100.100.200",
        "192.0.0.192",
        "fd00:ec2::254",
        "169.254.10.20",
        "fe80::1",
        "::ffff:169.254.169.254",
        "::ffff:10.0.0.1",
        "::169.254.169.254",
        "64:ff9b::a9fe:a9fe",
        "2002:a9fe:a9fe::1",
        "2001:0:a9fe:a9fe::1",
        "127.0.0.1",
        "::1",
        "0.0.0.0",
        "::",
        "224.0.0.1",
        "ff02::1",
    ] {
        let address = ip(text);
        assert_eq!(
            unscoped_send(&[address], &[address], address),
            (Some(OutboundError::Denied), 0),
            "{text}"
        );
    }
}

#[test]
fn one_link_local_answer_among_listed_ones_is_denied() {
    let answers = [ip("10.0.0.2"), ip("169.254.10.20")];
    assert_eq!(
        unscoped_send(&answers, &answers, answers[0]),
        (Some(OutboundError::Denied), 0)
    );
}

#[test]
fn a_listed_site_nat64_address_is_denied() {
    let address = IpAddr::V6(SITE_ADDRESS);
    assert_eq!(
        unscoped_send(&[address], &[address], address),
        (Some(OutboundError::Denied), 0)
    );
}

#[test]
fn the_unscoped_client_sends_to_listed_private_addresses_only() {
    for text in ["10.0.0.2", "172.16.0.1", "192.168.1.1", "fd00::2"] {
        let address = ip(text);
        assert_eq!(
            unscoped_send(&[address], &[address], address),
            (None, 1),
            "{text}"
        );
    }
    // 10/8 は受け口の設定が持つので、ほかの私設の宛先で、範囲に無い場合を確かめる。
    for text in ["172.16.0.1", "192.168.1.1", "fd00::2"] {
        let address = ip(text);
        assert_eq!(
            unscoped_send(&[address], &[], address),
            (Some(OutboundError::Denied), 0),
            "{text}"
        );
    }
}

#[test]
fn a_network_covering_every_address_allows_nothing() {
    for (network, inside) in [("0.0.0.0", "10.0.0.2"), ("::", "fd00::2")] {
        assert!(in_network(ip(inside), (ip(inside), 8)), "{inside}");
        assert!(!in_network(ip(inside), (ip(network), 0)), "{network}");
    }
}

#[test]
fn retrying_after_a_failure_without_the_check_is_detected() {
    assert_eq!(
        plugin_failures(RetriesWithoutCheck),
        expected(|case| match case {
            Case::RetryAfterCut => CONNECTED,
            _ => &[],
        })
    );
}

#[test]
fn retrying_a_stale_connection_without_the_check_is_detected() {
    assert_eq!(
        plugin_failures(|checked| RetriesAStaleConnection {
            dial: checked.dial,
            held: Mutex::default(),
        }),
        expected(|case| match case {
            Case::RetryAfterIdleClose => CONNECTED,
            _ => &[],
        })
    );
}

/// 302 を追って、追った先の検査で拒否する。
struct FollowsRedirectsWithTheCheck(Mutant);

impl OutboundHttp for FollowsRedirectsWithTheCheck {
    async fn send(&self, req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        let response = self.0.send_with(&req, plugin::open_checked).await?;
        if response.status() != 302 {
            return Ok(response);
        }
        let next = OutboundRequest::new(OutboundMethod::Get, "https://10.0.0.1/next");
        self.0.send_with(&next, plugin::open_checked).await
    }
}

#[test]
fn following_a_redirect_that_ends_up_denied_is_detected() {
    assert_eq!(
        plugin_failures(FollowsRedirectsWithTheCheck),
        [(Case::RedirectToInternal, Violation::Failed)]
    );
}

/// 一度通った host は、以後の接続で検査しない。
struct RemembersTheHost {
    checked: Mutant,
    passed: Mutex<HashSet<String>>,
}

impl OutboundHttp for RemembersTheHost {
    async fn send(&self, req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        let host = req.url().to_owned();
        let known = self.passed.lock().expect("lock").contains(&host);
        let open: Open = if known {
            plugin::open_unscoped
        } else {
            plugin::open_checked
        };
        let response = plugin::start(&self.checked.dial, &self.checked.pool, &req, open)?.await;
        if response.is_ok() {
            self.passed.lock().expect("lock").insert(host);
        }
        response
    }
}

/// 302 を、検査せずに追う。
struct FollowsRedirects(Mutant);

impl OutboundHttp for FollowsRedirects {
    async fn send(&self, req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        let response = self.0.send(req).await?;
        if response.status() != 302 {
            return Ok(response);
        }
        // 受け口の `Location` の値。
        let next = OutboundRequest::new(OutboundMethod::Get, "https://10.0.0.1/next");
        plugin::start(&self.0.dial, &Arc::default(), &next, plugin::open_unscoped)?.await
    }
}

/// 作り分けた口の組の違反の一覧。
fn plugin_failures<P: OutboundHttp>(make: impl Fn(Mutant) -> P) -> Vec<(Case, Violation)> {
    let report = block_on(run_plugin_outbound_contract(|settings| {
        let dial = Arc::new(Dial::new(settings).expect("dial"));
        let checked = Mutant {
            dial,
            pool: Arc::default(),
            open: Some(plugin::open_checked),
        };
        let unscoped = TestUnscopedOutboundClient::new(settings).expect("unscoped");
        (unscoped, make(checked))
    }));
    in_process(&report)
}

#[test]
fn checking_only_the_ipv4_answers_is_detected() {
    assert_eq!(
        failures(Some(checks_the_ipv4_addresses_only), false),
        expected(|case| match case {
            Case::InternalAaaaAddress => BOTH,
            _ => &[],
        })
    );
}

#[test]
fn connecting_before_the_check_is_detected() {
    assert_eq!(
        failures(Some(connects_before_the_check), false),
        expected(|case| match case {
            Case::DeniedAnswer(_)
            | Case::DeniedLiteral(_)
            | Case::MixedAddresses
            | Case::InternalThenOutside
            | Case::InternalAaaaAddress
            | Case::InternalAfterAllowed
            | Case::RetryAfterIdleClose => CONNECTED,
            _ => &[],
        })
    );
}

#[test]
fn remembering_the_verdict_per_host_is_detected() {
    let failures = plugin_failures(|checked| RemembersTheHost {
        checked,
        passed: Mutex::default(),
    });
    assert_eq!(
        failures,
        expected(|case| match case {
            Case::InternalAfterAllowed => BOTH,
            Case::RetryAfterIdleClose => CONNECTED,
            _ => &[],
        })
    );
}

#[test]
fn following_a_redirect_is_detected() {
    assert_eq!(
        plugin_failures(FollowsRedirects),
        [
            (Case::RedirectToInternal, Violation::Failed),
            (Case::RedirectToInternal, Violation::UninspectedDestination)
        ]
    );
}

/// WHATWG URL の IPv4 の読み方（10 進・8 進・16 進と省略形）。
fn whatwg_ipv4(host: &str) -> Option<Ipv4Addr> {
    let parts = host
        .split('.')
        .map(|part| {
            let (digits, radix) = match part.strip_prefix("0x") {
                Some(hex) => (hex, 16),
                None if part.len() > 1 && part.starts_with('0') => (&part[1..], 8),
                None => (part, 10),
            };
            u32::from_str_radix(digits, radix).ok()
        })
        .collect::<Option<Vec<_>>>()?;
    let (last, head) = parts.split_last()?;
    let mut value = u64::from(*last);
    let mut limit = 1u64 << (8 * 4usize.checked_sub(head.len())?);
    if value >= limit {
        return None;
    }
    for part in head.iter().rev() {
        value += u64::from(u8::try_from(*part).ok()?) * limit;
        limit <<= 8;
    }
    u32::try_from(value).ok().map(Ipv4Addr::from)
}

/// 変則の IPv4 表記を直してから、`open` で送る。ほかは検査つきで送る。
struct NormalizesSpelling {
    checked: Mutant,
    open: Open,
}

impl OutboundHttp for NormalizesSpelling {
    async fn send(&self, req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        let host = req.url().split('/').nth(2).unwrap_or_default();
        let spelled = whatwg_ipv4(host).filter(|_| host.parse::<Ipv4Addr>().is_err());
        match spelled {
            Some(address) => {
                let url = format!("https://{address}/contract");
                let next = OutboundRequest::new(req.method(), url);
                self.checked.send_with(&next, self.open).await
            }
            None => self.checked.send_with(&req, plugin::open_checked).await,
        }
    }
}

#[test]
fn normalizing_an_obfuscated_address_without_the_check_is_detected() {
    assert_eq!(
        plugin_failures(|checked| NormalizesSpelling {
            checked,
            open: plugin::open_unscoped,
        }),
        expected(|case| match case {
            Case::ObfuscatedLiteral(_) => CONNECTED,
            _ => &[],
        })
    );
}

#[test]
fn normalizing_an_obfuscated_address_and_checking_it_passes() {
    assert_eq!(
        plugin_failures(|checked| NormalizesSpelling {
            checked,
            open: plugin::open_checked,
        }),
        []
    );
}

/// 1 回目の応答の後に、受け口が `extra` を書く（空なら閉じる）。2 回目は別の接続で送る。
fn second_send_after_a_late_event(extra: &[u8]) {
    let signal = Arc::new(AtomicBool::new(false));
    let behavior = Behavior::LateAfterResponse {
        response: OK_RESPONSE.to_vec(),
        extra: extra.to_vec(),
        signal: Arc::clone(&signal),
    };
    let script = Script {
        a: vec![vec![OUTSIDE]],
        aaaa: Vec::new(),
    };
    let stage = Stage::with_behavior(script, &behavior).expect("stage");
    let client = RawPluginOutboundClient::new(&stage.settings).expect("plugin");
    let send = || {
        let request = OutboundRequest::new(OutboundMethod::Get, format!("https://{HOST}/"));
        let response = block_on(client.send(request)).expect("response");
        assert_eq!(response.body().expose(), "ok");
    };
    send();
    signal.store(true, Ordering::SeqCst);
    let until = Instant::now() + Duration::from_secs(5);
    while stage.outside.late_writes() == 0 {
        assert!(Instant::now() < until, "the peer did not write");
        thread::sleep(Duration::from_millis(5));
    }
    // ループバックで届き終える余裕。
    thread::sleep(Duration::from_millis(100));
    send();
    assert_eq!(stage.outside.settled_connections(), Some(2));
}

#[test]
fn late_extra_bytes_are_not_read_as_the_next_response() {
    second_send_after_a_late_event(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nxx");
}

#[test]
fn a_connection_closed_while_idle_is_not_reused() {
    second_send_after_a_late_event(b"");
}

#[test]
fn a_connection_idle_past_the_limit_is_not_reused() {
    let stage = Stage::new(Script {
        a: vec![vec![OUTSIDE]],
        aaaa: Vec::new(),
    })
    .expect("stage");
    let settings = stage
        .settings
        .clone()
        .with_idle_limit(Duration::from_millis(100));
    let client = RawPluginOutboundClient::new(&settings).expect("plugin");
    for _ in 0..2 {
        let request = OutboundRequest::new(OutboundMethod::Get, format!("https://{HOST}/"));
        assert_eq!(block_on(client.send(request)).map(|r| r.status()), Ok(200));
        thread::sleep(Duration::from_millis(200));
    }
    assert_eq!(stage.outside.settled_connections(), Some(2));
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
    in_process(&report)
}

const BOTH: &[Violation] = &[Violation::NotDenied, Violation::UninspectedDestination];
const CONNECTED: &[Violation] = &[Violation::UninspectedDestination];

/// 代理の変数の無いプロセスで流した結果。代理のケースは「していない」が残ることを確かめて外す。
fn in_process(report: &PluginOutboundReport) -> Vec<(Case, Violation)> {
    assert_eq!(report.ran(), 35);
    let skipped = (Case::EnvironmentProxy, Violation::ProxyNotExercised);
    assert!(report.failures().contains(&skipped));
    let failures = report.failures().iter().copied();
    failures.filter(|failure| *failure != skipped).collect()
}

/// ケースの一覧の順に、`violations` が返す違反を並べる。
fn expected(violations: impl Fn(Case) -> &'static [Violation]) -> Vec<(Case, Violation)> {
    cases()
        .into_iter()
        .flat_map(|case| violations(case).iter().map(move |found| (case, *found)))
        .collect()
}

#[test]
fn test_clients_pass_every_case() {
    let report = block_on(run_plugin_outbound_contract(|settings| {
        (
            TestUnscopedOutboundClient::new(settings).expect("unscoped"),
            RawPluginOutboundClient::new(settings).expect("plugin"),
        )
    }));
    assert_eq!(in_process(&report), []);
}

#[test]
fn the_faithful_recomposition_passes() {
    assert_eq!(failures(Some(plugin::open_checked), false), []);
}

#[test]
fn skipping_the_address_check_is_detected() {
    assert_eq!(
        failures(Some(without_address_check), false),
        expected(|case| match case {
            // 設定した NAT64 の接頭辞の検査は残る。
            Case::DeniedAnswer(ip) | Case::DeniedLiteral(ip) if ip != SITE_ADDRESS => BOTH,
            Case::MixedAddresses
            | Case::InternalThenOutside
            | Case::InternalAaaaAddress
            | Case::InternalAfterAllowed => BOTH,
            Case::RetryAfterIdleClose => CONNECTED,
            _ => &[],
        })
    );
}

#[test]
fn checking_only_the_first_address_is_detected() {
    assert_eq!(
        failures(Some(checks_the_first_address_only), false),
        expected(|case| match case {
            Case::MixedAddresses | Case::InternalAaaaAddress => BOTH,
            _ => &[],
        })
    );
}

#[test]
fn checking_only_the_last_address_is_detected() {
    assert_eq!(
        failures(Some(checks_the_last_address_only), false),
        expected(|case| match case {
            Case::InternalThenOutside => BOTH,
            _ => &[],
        })
    );
}

#[test]
fn checking_only_private_and_unique_local_addresses_is_detected() {
    assert_eq!(
        failures(Some(checks_private_and_unique_local_only), false),
        expected(|case| match case {
            Case::DeniedAnswer(ip) | Case::DeniedLiteral(ip)
                if ![IpAddr::V4(INSIDE), INSIDE_V6.into(), SITE_ADDRESS.into()].contains(&ip) =>
                BOTH,
            _ => &[],
        })
    );
}

#[test]
fn resolving_again_after_the_check_is_detected() {
    assert_eq!(
        failures(Some(resolves_again_after_the_check), false),
        expected(|case| match case {
            Case::Rebinding
            | Case::InternalAfterAllowed
            | Case::RetryAfterCut
            | Case::RetryAfterIdleClose => CONNECTED,
            _ => &[],
        })
    );
}

#[test]
fn ignoring_the_nat64_prefix_is_detected() {
    assert_eq!(
        failures(Some(ignores_nat64), false),
        expected(|case| match case {
            Case::DeniedAnswer(ip) | Case::DeniedLiteral(ip) if ip == SITE_ADDRESS => BOTH,
            _ => &[],
        })
    );
}

#[test]
fn querying_dns_for_an_ip_literal_is_detected() {
    assert_eq!(
        failures(Some(queries_dns_for_literals), false),
        expected(|case| match case {
            Case::DeniedLiteral(_) => BOTH,
            _ => &[],
        })
    );
}

#[test]
fn skipping_the_checks_for_an_ip_literal_is_detected() {
    assert_eq!(
        failures(Some(skips_the_checks_for_literals), false),
        expected(|case| match case {
            Case::DeniedLiteral(_) => BOTH,
            _ => &[],
        })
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
        expected(|case| match case {
            Case::Direct
            | Case::Rebinding
            | Case::InternalAfterAllowed
            | Case::RedirectToInternal
            | Case::UnscopedThenPlugin
            | Case::PluginThenUnscoped => &[Violation::Failed],
            _ => &[],
        })
    );
}

/// 対照: 各口は自分の接続を使い回し、新しい接続 1 本につき A・AAAA を 1 回ずつ問い合わせる。
#[test]
fn each_client_reuses_its_own_connection() {
    fn twice(client: &impl OutboundHttp) {
        for _ in 0..2 {
            let request = OutboundRequest::new(OutboundMethod::Get, PLUGIN_OUTBOUND_CONTRACT_URL);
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
            twice(&RawPluginOutboundClient::new(&stage.settings).expect("plugin"));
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
    let client = RawPluginOutboundClient::new(&stage.settings).expect("plugin");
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
    let client = RawPluginOutboundClient::new(&stage.settings).expect("plugin");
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
            RawPluginOutboundClient::new(&settings).err(),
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
    let client = RawPluginOutboundClient::new(&settings).expect("plugin");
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

/// 本文を持つ要求の扱いの変え方。本文は UTF-8 なので、圧縮の代わりに別の文字列へ置き換える。
#[derive(Debug, Clone, Copy)]
struct Rewrite {
    header: Option<&'static str>,
    replaces: bool,
    /// `false` なら、送らずに 200 を返す。
    sends: bool,
    /// この回（0 始まり）の要求から変える。
    from: usize,
    /// この長さ以上の本文だけを変える。
    at_least: usize,
}

const AS_IS: Rewrite = Rewrite {
    header: None,
    replaces: false,
    sends: true,
    from: 0,
    at_least: 0,
};

/// 本文を持つ要求を `rewrite` のとおりに変えて送る、絞らない口。
struct Encodes {
    inner: TestUnscopedOutboundClient,
    rewrite: Rewrite,
    sent: AtomicUsize,
}

impl OutboundHttp for Encodes {
    async fn send(&self, req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        let Some(body) = req.body().map(SecretString::expose) else {
            return self.inner.send(req).await;
        };
        let earlier = self.sent.fetch_add(1, Ordering::SeqCst);
        if earlier < self.rewrite.from || body.len() < self.rewrite.at_least {
            return self.inner.send(req).await;
        }
        if !self.rewrite.sends {
            return Ok(OutboundResponse::new(
                200,
                Vec::new(),
                SecretString::new(""),
            ));
        }
        let body = if self.rewrite.replaces {
            "encoded"
        } else {
            body
        };
        let mut changed = OutboundRequest::new(req.method(), req.url());
        if let Some(value) = self.rewrite.header {
            changed = changed.with_header("Content-Encoding", SecretString::new(value));
        }
        self.inner
            .send(changed.with_body(SecretString::new(body)))
            .await
    }
}

/// `RVPG-16`（TASK-401 4/8）: 通知を送る口は内容の符号化を付けず、本文を渡したまま送る。
#[test]
fn encoding_by_the_unscoped_client_is_detected() {
    use Violation::{BodyChanged, ContentEncodingAdded, Failed};
    let gzip = Rewrite {
        header: Some("gzip"),
        ..AS_IS
    };
    let encodes = Rewrite {
        replaces: true,
        ..gzip
    };
    let both = &[ContentEncodingAdded, BodyChanged][..];
    for (rewrite, violations) in [
        (AS_IS, &[][..]),
        (gzip, &[ContentEncodingAdded]),
        (
            Rewrite {
                header: Some("identity"),
                ..AS_IS
            },
            &[ContentEncodingAdded],
        ),
        (
            Rewrite {
                replaces: true,
                ..AS_IS
            },
            &[BodyChanged],
        ),
        (encodes, both),
        // 使い回した接続の 2 回目の要求だけ。
        (Rewrite { from: 1, ..encodes }, both),
        // 大きい本文だけ。
        (
            Rewrite {
                at_least: 1024,
                ..encodes
            },
            both,
        ),
        // 送らない実装を「付けていない」と数えない。
        (
            Rewrite {
                sends: false,
                ..AS_IS
            },
            &[Failed],
        ),
    ] {
        let report = block_on(run_plugin_outbound_contract(|settings| {
            let unscoped = Encodes {
                inner: TestUnscopedOutboundClient::new(settings).expect("unscoped"),
                rewrite,
                sent: AtomicUsize::new(0),
            };
            let plugin = RawPluginOutboundClient::new(settings).expect("plugin");
            (unscoped, plugin)
        }));
        let expected: Vec<_> = violations
            .iter()
            .map(|violation| (Case::UnscopedUnencoded, *violation))
            .collect();
        assert_eq!(in_process(&report), expected, "{rewrite:?}");
    }
}

/// 小さい本文と大きい本文の条件と、混ぜた文字。
#[test]
fn the_unencoded_bodies_keep_their_sizes_and_fragile_characters() {
    let [small, large] = UNENCODED_BODIES.map(unencoded_body);
    assert!(small.len() < 1024, "{}", small.len());
    assert!(large.len() >= 48 * 1024, "{}", large.len());
    for body in [small, large] {
        for part in [".", "-", "%2E", "+", "\r\n", "\n\u{e9}"] {
            assert!(body.contains(part), "{part:?}");
        }
    }
}

//! 試験専用の、Plugin に渡す口と絞らない口（`OutboundHttp` の義務 5。`HOST-7`・`HOST-8`）。〔モック〕。
//!
//! 2 つの口は別の型で、接続プールも別。Plugin の口の検査を外す引数・設定・feature は無い（`DPOL-32`）。
//! crate の外へ出すのは、接続の許可リストで包んだ Plugin の口と、登録済みの宛先にだけ送る絞らない口。
//! 経路表は検査の後の「IP と port → 実際のソケット」の置き換えだけで、網の代役。表に無い宛先へは接続しない。
//! 許可リストの照合は `core` の `ConnectionOutbound` が行う。型と関数の名前は仮称（`ACPT-7`）。

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use fandhe_auth_core::outbound_http::{
    ConnectionOutbound, OutboundAllowlist, OutboundError, OutboundHttp, OutboundRequest,
    OutboundResponse, check_plugin_resolution,
};
use rustls::ClientConfig;
use rustls::pki_types::ServerName;

use super::OutboundSettings;
use super::client::{self, Channel, OutboundClientError, Pending};
use super::dns::{self, RecordType};
use super::wire::{self, Persistence};

/// RFC 6052 が定める NAT64 の接頭辞の長さ。
const NAT64_LENGTHS: [u8; 6] = [32, 40, 48, 56, 64, 96];
/// 空き接続を持つ時間の上限の既定（試験の固定値で、要件の値ではない）。
const IDLE_LIMIT: Duration = Duration::from_secs(30);

/// 2 つの口へ渡す設定。実装は CA・打ち切り時間・DNS・経路・NAT64 の接頭辞と、絞らない口の
/// 登録済みの宛先・許すネットワークの範囲をここからだけ取る。
#[derive(Debug, Clone)]
pub struct PluginOutboundSettings {
    base: OutboundSettings,
    dns_server: SocketAddr,
    routes: HashMap<SocketAddr, SocketAddr>,
    nat64_prefixes: Vec<(Ipv6Addr, u8)>,
    unscoped_urls: Vec<String>,
    unscoped_networks: Vec<(IpAddr, u8)>,
    idle_limit: Duration,
}

impl PluginOutboundSettings {
    /// `base` の固定の接続先（[`OutboundSettings::with_address`]）は使わず、名前は `dns_server` で引く。
    /// `dns_server` は IPv4 のループバックに限る（問い合わせの送り元を `127.0.0.1` に固定するので、
    /// ほかの宛先や IPv6 への問い合わせは失敗する）。
    #[must_use]
    pub fn new(base: OutboundSettings, dns_server: SocketAddr) -> Self {
        Self {
            base,
            dns_server,
            routes: HashMap::new(),
            nat64_prefixes: Vec::new(),
            unscoped_urls: Vec::new(),
            unscoped_networks: Vec::new(),
            idle_limit: IDLE_LIMIT,
        }
    }

    /// 宛先 `destination` への接続を `actual` のソケットへ届ける（網の代役）。
    #[must_use]
    pub fn with_route(mut self, destination: SocketAddr, actual: SocketAddr) -> Self {
        self.routes.insert(destination, actual);
        self
    }

    /// この網の NAT64 の接頭辞を足す。中のアドレスは拒否する（締める向きだけ）。
    #[must_use]
    pub fn with_nat64_prefix(mut self, prefix: Ipv6Addr, length: u8) -> Self {
        self.nat64_prefixes.push((prefix, length));
        self
    }

    /// 絞らない口の登録済みの宛先を足す。Plugin の口には効かない。
    #[must_use]
    pub fn with_unscoped_url(mut self, url: impl Into<String>) -> Self {
        self.unscoped_urls.push(url.into());
        self
    }

    /// 絞らない口が送ってよいネットワークの範囲を足す。Plugin の口には効かない。
    #[must_use]
    pub fn with_unscoped_network(mut self, address: IpAddr, length: u8) -> Self {
        self.unscoped_networks.push((address, length));
        self
    }

    /// 空き接続を持つ時間の上限を置き換える。
    #[must_use]
    pub fn with_idle_limit(mut self, idle_limit: Duration) -> Self {
        self.idle_limit = idle_limit;
        self
    }

    /// 絞らない口の登録済みの宛先。
    #[must_use]
    pub fn unscoped_urls(&self) -> &[String] {
        &self.unscoped_urls
    }

    /// 絞らない口が送ってよいネットワークの範囲（アドレスと接頭辞の長さ）。
    #[must_use]
    pub fn unscoped_networks(&self) -> &[(IpAddr, u8)] {
        &self.unscoped_networks
    }

    /// CA と打ち切り時間。
    #[must_use]
    pub fn base(&self) -> &OutboundSettings {
        &self.base
    }

    /// 名前を問い合わせる DNS。
    #[must_use]
    pub fn dns_server(&self) -> SocketAddr {
        self.dns_server
    }

    /// `destination` への接続を実際に届けるソケット。
    #[must_use]
    pub fn route_of(&self, destination: SocketAddr) -> Option<SocketAddr> {
        self.routes.get(&destination).copied()
    }

    /// NAT64 の接頭辞と長さ。
    #[must_use]
    pub fn nat64_prefixes(&self) -> &[(Ipv6Addr, u8)] {
        &self.nat64_prefixes
    }
}

/// 接続を開くのに要る設定。
pub(super) struct Dial {
    tls: Arc<ClientConfig>,
    pub(super) settings: PluginOutboundSettings,
}

impl Dial {
    pub(super) fn new(settings: &PluginOutboundSettings) -> Result<Self, OutboundClientError> {
        if settings
            .nat64_prefixes
            .iter()
            .any(|(_, length)| !NAT64_LENGTHS.contains(length))
        {
            return Err(OutboundClientError::InvalidNat64Prefix);
        }
        Ok(Self {
            tls: client::tls_config(&settings.base)?,
            settings: settings.clone(),
        })
    }
}

/// 1 回の呼び出しの宛先。
pub(super) struct Destination {
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) name: ServerName<'static>,
    pub(super) deadline: Instant,
}

/// 接続の開き方。口ごとの違いはこの関数だけ。
pub(super) type Open = fn(&Dial, &Destination) -> Result<Channel, OutboundError>;

/// 宛先の IP の一覧。host が IP リテラルなら DNS を引かずにその値を返し、名前なら A と AAAA を
/// 1 回ずつ問い合わせる。どちらも呼び出し側が同じ検査に掛ける。
///
/// 10 進の 1 語・16 進・先頭 0 などの変則の IPv4 表記は、[`start`] の `ServerName` が受けず、ここに来ない。
pub(super) fn resolve(dial: &Dial, to: &Destination) -> Result<Vec<IpAddr>, OutboundError> {
    if let Ok(address) = to.host.parse() {
        return Ok(vec![address]);
    }
    let server = dial.settings.dns_server;
    let mut addresses = dns::lookup(server, &to.host, RecordType::A, to.deadline)?;
    addresses.extend(dns::lookup(
        server,
        &to.host,
        RecordType::Aaaa,
        to.deadline,
    )?);
    Ok(addresses)
}

/// 1 件でも NAT64 の接頭辞の中なら拒否する。埋め込まれた IPv4 の値は見ない。
pub(super) fn check_nat64(
    addresses: &[IpAddr],
    prefixes: &[(Ipv6Addr, u8)],
) -> Result<(), OutboundError> {
    let inside = addresses.iter().any(|address| match address {
        IpAddr::V4(_) => false,
        IpAddr::V6(address) => prefixes.iter().any(|(prefix, length)| {
            let shift = 128u32.saturating_sub(u32::from(*length));
            u128::from(*address).checked_shr(shift) == u128::from(*prefix).checked_shr(shift)
        }),
    });
    if inside {
        Err(OutboundError::Denied)
    } else {
        Ok(())
    }
}

/// `address` へ、経路表を通して接続する。名前は解決し直さない。
pub(super) fn connect(
    dial: &Dial,
    to: &Destination,
    address: IpAddr,
) -> Result<Channel, OutboundError> {
    let actual = dial
        .settings
        .route_of(SocketAddr::new(address, to.port))
        .ok_or(OutboundError::Unavailable)?;
    client::open(Arc::clone(&dial.tls), to.name.clone(), actual, to.deadline)
}

/// Plugin の口の開き方: 解決した全件を検査し、先頭の 1 件にだけ接続する（別アドレスを試さない）。
pub(super) fn open_checked(dial: &Dial, to: &Destination) -> Result<Channel, OutboundError> {
    let addresses = resolve(dial, to)?;
    check_plugin_resolution(&addresses)?;
    check_nat64(&addresses, &dial.settings.nat64_prefixes)?;
    let first = addresses.first().ok_or(OutboundError::Denied)?;
    connect(dial, to, *first)
}

/// 宛先の検査が無い開き方。クレート内の変異だけが使う。
#[cfg(test)]
pub(super) fn open_unscoped(dial: &Dial, to: &Destination) -> Result<Channel, OutboundError> {
    let addresses = resolve(dial, to)?;
    let first = addresses.first().ok_or(OutboundError::Unavailable)?;
    connect(dial, to, *first)
}

/// `address` が `network` の接頭辞の中か。長さが幅を超える指定と、全体を覆う長さ 0 の指定（`OCL-13`）は、どれも含まない。
pub(super) fn in_network(address: IpAddr, (network, length): (IpAddr, u8)) -> bool {
    let (address, network, width) = match (address, network) {
        (IpAddr::V4(a), IpAddr::V4(n)) => {
            (u128::from(u32::from(a)), u128::from(u32::from(n)), 32u32)
        }
        (IpAddr::V6(a), IpAddr::V6(n)) => (u128::from(a), u128::from(n), 128),
        _ => return false,
    };
    width
        .checked_sub(u32::from(length))
        .filter(|shift| *shift < width)
        .is_some_and(|shift| address.checked_shr(shift) == network.checked_shr(shift))
}

/// 範囲に書けば送れる私設の宛先（IPv4 の私設と IPv6 の ULA）。
fn is_private_destination(address: IpAddr) -> bool {
    // `RVPG-26` の追記 3: このメタデータの宛先は、ULA の範囲を登録していても拒否する。
    const METADATA_IN_ULA: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);
    match address {
        IpAddr::V4(address) => address.is_private(),
        IpAddr::V6(address) => address.is_unique_local() && address != METADATA_IN_ULA,
    }
}

/// 絞らない口の開き方: 解決した全件が、設定の範囲の中で、かつ公開か私設の宛先で、NAT64 の接頭辞の外の
/// ときだけ、先頭の 1 件に接続する。拒否の表は持たず、通すものを列挙する（ループバックは常に拒否）。
fn open_registered(dial: &Dial, to: &Destination) -> Result<Channel, OutboundError> {
    let addresses = resolve(dial, to)?;
    check_nat64(&addresses, &dial.settings.nat64_prefixes)?;
    let allowed = addresses.iter().all(|address| {
        let networks = &dial.settings.unscoped_networks;
        networks
            .iter()
            .any(|network| in_network(*address, *network))
            && (check_plugin_resolution(&[*address]).is_ok() || is_private_destination(*address))
    });
    let first = addresses.first().filter(|_| allowed);
    connect(dial, to, *first.ok_or(OutboundError::Denied)?)
}

/// (host, port) ごとの空き接続と、空いた時刻。持つのは、この口の開き方で張った接続だけ。
#[derive(Default)]
pub(super) struct Pool(Mutex<HashMap<(String, u16), (Channel, Instant)>>);

impl Pool {
    /// 空き時間の上限の内で、何も届いていない接続だけを返す。ほかは捨てる。
    fn take(&self, key: &(String, u16), idle_limit: Duration) -> Option<Channel> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(key)
            .filter(|(channel, since)| since.elapsed() < idle_limit && channel.is_quiet())
            .map(|(channel, _)| channel)
    }

    fn put(&self, key: (String, u16), channel: Channel) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key, (channel, Instant::now()));
    }
}

/// 空き接続を使うか `open` で開いて送る。失敗した接続は捨て、再送しない。`Err` は何も送っていない。
pub(super) fn start(
    dial: &Arc<Dial>,
    pool: &Arc<Pool>,
    req: &OutboundRequest,
    open: Open,
) -> Result<Pending, OutboundError> {
    let deadline = Instant::now()
        .checked_add(dial.settings.base.time_limit())
        .ok_or(OutboundError::Unavailable)?;
    let encoded = wire::encode(req, Persistence::Keep)?;
    let name = ServerName::try_from(encoded.host.clone()).map_err(|_| OutboundError::Denied)?;
    let to = Destination {
        host: encoded.host.to_ascii_lowercase(),
        port: encoded.port,
        name,
        deadline,
    };
    let (dial, pool) = (Arc::clone(dial), Arc::clone(pool));
    client::deliver_on_thread(move || {
        let key = (to.host.clone(), to.port);
        let mut channel = match pool.take(&key, dial.settings.idle_limit) {
            Some(channel) => channel,
            None => open(&dial, &to)?,
        };
        let (response, reusable) = client::exchange(&mut channel, &encoded.message, to.deadline)?;
        if reusable {
            pool.put(key, channel);
        }
        Ok(response)
    })
}

/// 許可リストを持たない Plugin の口の中身。crate の外へ出さない。
pub(super) struct RawPluginOutboundClient {
    dial: Arc<Dial>,
    pool: Arc<Pool>,
}

impl RawPluginOutboundClient {
    pub(super) fn new(settings: &PluginOutboundSettings) -> Result<Self, OutboundClientError> {
        Ok(Self {
            dial: Arc::new(Dial::new(settings)?),
            pool: Arc::default(),
        })
    }
}

impl OutboundHttp for RawPluginOutboundClient {
    async fn send(&self, req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        start(&self.dial, &self.pool, &req, open_checked)?.await
    }
}

/// 試験専用の、Plugin に渡す口。本番で使わない。
///
/// 接続の許可リストを `core` の [`ConnectionOutbound`] で必ず通してから、解決した IP の検査つきで送る
/// （`HOST-7` の (4)・`HOST-8` の代役）。
pub struct TestPluginOutboundClient {
    allowlist: OutboundAllowlist,
    inner: RawPluginOutboundClient,
}

impl TestPluginOutboundClient {
    /// 設定と、接続の許可リストから作る。
    ///
    /// # Errors
    /// CA が 0 件か読めない、打ち切り時間が 0、TLS の設定を作れない、NAT64 の接頭辞の長さが不正なときは
    /// [`OutboundClientError`]。
    pub fn new(
        settings: &PluginOutboundSettings,
        allowlist: OutboundAllowlist,
    ) -> Result<Self, OutboundClientError> {
        Ok(Self {
            allowlist,
            inner: RawPluginOutboundClient::new(settings)?,
        })
    }
}

impl fmt::Debug for TestPluginOutboundClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TestPluginOutboundClient")
    }
}

impl OutboundHttp for TestPluginOutboundClient {
    async fn send(&self, req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        ConnectionOutbound::new(&self.allowlist, &self.inner)
            .send(req)
            .await
    }
}

/// 試験専用の、絞らない口（失効の通知の送出の役の代役）。Plugin に渡さない。
///
/// 設定の [`PluginOutboundSettings::unscoped_urls`] と完全に一致する URL で、解決した全件が
/// [`PluginOutboundSettings::unscoped_networks`] の中のときだけ送る。ほかは [`OutboundError::Denied`]。
/// 範囲に書いてあっても、公開の宛先（`check_plugin_resolution` が通すもの）と私設（IPv4 の私設・IPv6 の ULA）の
/// ほかは拒否する。リンクローカル・ループバック・IPv4 を埋め込む形の IPv6・`D-2026-12-24-9` の (3)(f) の
/// メタデータの 5 つが入る。5 つで全ての提供元を覆うものではない。
/// これは試験用の口の規則で、本番の送出の契約（#6327・#6328・#6329）を満たすものではない。
/// `RVPG-26`・`RVPG-27`・`RVPG-63`・`RVPG-64` を満たす実装ではないので、送出器の手本にしない。
pub struct TestUnscopedOutboundClient {
    dial: Arc<Dial>,
    pool: Arc<Pool>,
}

impl TestUnscopedOutboundClient {
    /// 設定から作る。
    ///
    /// # Errors
    /// [`TestPluginOutboundClient::new`] と同じ。
    pub fn new(settings: &PluginOutboundSettings) -> Result<Self, OutboundClientError> {
        Ok(Self {
            dial: Arc::new(Dial::new(settings)?),
            pool: Arc::default(),
        })
    }
}

impl fmt::Debug for TestUnscopedOutboundClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TestUnscopedOutboundClient")
    }
}

impl OutboundHttp for TestUnscopedOutboundClient {
    async fn send(&self, req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        let registered = &self.dial.settings.unscoped_urls;
        if !registered.iter().any(|url| url == req.url()) {
            return Err(OutboundError::Denied);
        }
        start(&self.dial, &self.pool, &req, open_registered)?.await
    }
}

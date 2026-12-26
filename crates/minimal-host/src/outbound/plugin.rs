//! 試験専用の、Plugin に渡す口と絞らない口（`OutboundHttp` の義務 5。`HOST-7`・`HOST-8`）。〔モック〕。
//!
//! 2 つの口は別の型で、接続プールも別。Plugin の口の検査を外す引数・設定・feature は無い（`DPOL-32`）。
//! 経路表は検査の後の「IP と port → 実際のソケット」の置き換えだけで、網の代役。表に無い宛先へは接続しない。
//! 許可リストはここでは扱わない（`core` の `ConnectionOutbound`）。型と関数の名前は仮称（`ACPT-7`）。

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use fandhe_auth_core::outbound_http::{
    OutboundError, OutboundHttp, OutboundRequest, OutboundResponse, check_plugin_resolution,
};
use rustls::ClientConfig;
use rustls::pki_types::ServerName;

use super::OutboundSettings;
use super::client::{self, Channel, OutboundClientError, Pending};
use super::dns::{self, RecordType};
use super::wire::{self, Persistence};

/// RFC 6052 が定める NAT64 の接頭辞の長さ。
const NAT64_LENGTHS: [u8; 6] = [32, 40, 48, 56, 64, 96];

/// 2 つの口へ渡す設定。実装は CA・打ち切り時間・DNS・経路・NAT64 の接頭辞をここからだけ取る。
#[derive(Debug, Clone)]
pub struct PluginOutboundSettings {
    base: OutboundSettings,
    dns_server: SocketAddr,
    routes: HashMap<SocketAddr, SocketAddr>,
    nat64_prefixes: Vec<(Ipv6Addr, u8)>,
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
    name: ServerName<'static>,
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

/// 絞らない口の開き方（失効の通知の送出の役）。
pub(super) fn open_unscoped(dial: &Dial, to: &Destination) -> Result<Channel, OutboundError> {
    let addresses = resolve(dial, to)?;
    let first = addresses.first().ok_or(OutboundError::Unavailable)?;
    connect(dial, to, *first)
}

/// (host, port) ごとの空き接続。持つのは、この口の開き方で張った接続だけ。
#[derive(Default)]
pub(super) struct Pool(Mutex<HashMap<(String, u16), Channel>>);

impl Pool {
    fn take(&self, key: &(String, u16)) -> Option<Channel> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(key)
    }

    fn put(&self, key: (String, u16), channel: Channel) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key, channel);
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
        let mut channel = match pool.take(&key) {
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

/// 試験専用の、Plugin に渡す口。本番で使わない。
pub struct TestPluginOutboundClient {
    dial: Arc<Dial>,
    pool: Arc<Pool>,
}

impl TestPluginOutboundClient {
    /// 設定から作る。
    ///
    /// # Errors
    /// CA が 0 件か読めない、打ち切り時間が 0、TLS の設定を作れない、NAT64 の接頭辞の長さが不正なときは
    /// [`OutboundClientError`]。
    pub fn new(settings: &PluginOutboundSettings) -> Result<Self, OutboundClientError> {
        Ok(Self {
            dial: Arc::new(Dial::new(settings)?),
            pool: Arc::default(),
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
        start(&self.dial, &self.pool, &req, open_checked)?.await
    }
}

/// 試験専用の、絞らない口。Plugin に渡さない。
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
        start(&self.dial, &self.pool, &req, open_unscoped)?.await
    }
}

//! 試験専用の外向きクライアント（送出の契約テスト用）。TLS は `rustls`（`ring`）で、信頼の起点は設定の CA だけ（`HOST-7`・`DPOL-46`）。
//!
//! 期限は呼び出し全体で 1 つ。通信は呼び出しごとのスレッドで行い、ランタイムに依存しない。
//! リダイレクトを追わず、OS の信頼ストア・DNS・環境の代理の設定を使わない。検証を緩める口は持たない。
//! 誤りは種別だけを返し、元の文字列を持たない（`SECR-23`）。

use std::fmt;
use std::future::Future;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};
use std::thread;
use std::time::{Duration, Instant};

use fandhe_auth_core::outbound_http::{OutboundError, OutboundRequest, OutboundResponse};
use fandhe_auth_secret::SecretString;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore};

use super::OutboundSettings;
use super::wire::{self, Persistence};

/// 構築の失敗。証明書の中身は持たない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OutboundClientError {
    /// 信頼する CA が 0 件。
    NoTrustedCa,
    /// CA 証明書を読めない。
    InvalidCa,
    /// 打ち切り時間が 0。
    ZeroTimeLimit,
    /// TLS の設定を作れない。
    Tls,
    /// NAT64 の接頭辞の長さが RFC 6052 の値でない。
    InvalidNat64Prefix,
}

impl fmt::Display for OutboundClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoTrustedCa => "no trusted ca configured",
            Self::InvalidCa => "trusted ca certificate invalid",
            Self::ZeroTimeLimit => "time limit must not be zero",
            Self::Tls => "tls configuration failed",
            Self::InvalidNat64Prefix => "nat64 prefix length invalid",
        })
    }
}

impl std::error::Error for OutboundClientError {}

/// 設定の CA だけを信頼する TLS の設定を作る。打ち切り時間が 0 の設定もここで拒む。
pub(super) fn tls_config(
    settings: &OutboundSettings,
) -> Result<Arc<ClientConfig>, OutboundClientError> {
    if settings.trusted_cas().is_empty() {
        return Err(OutboundClientError::NoTrustedCa);
    }
    if settings.time_limit().is_zero() {
        return Err(OutboundClientError::ZeroTimeLimit);
    }
    let mut roots = RootCertStore::empty();
    for ca in settings.trusted_cas() {
        roots
            .add(CertificateDer::from(ca.clone()))
            .map_err(|_| OutboundClientError::InvalidCa)?;
    }
    let tls = ClientConfig::builder_with_provider(super::ring_provider())
        .with_safe_default_protocol_versions()
        .map_err(|_| OutboundClientError::Tls)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(tls))
}

/// 固定した接続先（ループバックだけ）へ送る、契約テスト用のクライアント。本番で使わない。
///
/// 許可リストも解決した IP の検査も持たないので、`OutboundHttp` を実装せず、Plugin に渡せない。
/// Plugin に渡す口は [`TestPluginOutboundClient`](super::TestPluginOutboundClient)。
/// `OutboundHttp` を実装した型で包めばループバックへは送れる（取り違えを防ぐもので、隔離ではない）。
///
/// ```
/// use fandhe_auth_core::outbound_http::{ConnectionOutbound, OutboundAllowlist};
/// use fandhe_auth_minimal_host::TestPluginOutboundClient;
///
/// fn pass<'a>(allowlist: &'a OutboundAllowlist, client: &'a TestPluginOutboundClient) {
///     let _ = ConnectionOutbound::new(allowlist, client);
/// }
/// ```
///
/// ```compile_fail,E0277
/// use fandhe_auth_core::outbound_http::{ConnectionOutbound, OutboundAllowlist};
/// use fandhe_auth_minimal_host::TestOutboundClient;
///
/// fn pass<'a>(allowlist: &'a OutboundAllowlist, client: &'a TestOutboundClient) {
///     let _ = ConnectionOutbound::new(allowlist, client);
/// }
/// ```
pub struct TestOutboundClient {
    tls: Arc<ClientConfig>,
    settings: OutboundSettings,
}

impl fmt::Debug for TestOutboundClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TestOutboundClient")
    }
}

impl TestOutboundClient {
    /// 設定から作る。
    ///
    /// # Errors
    /// CA が 0 件か読めない、打ち切り時間が 0、TLS の設定を作れないときは [`OutboundClientError`]。
    pub fn new(settings: &OutboundSettings) -> Result<Self, OutboundClientError> {
        let tls = tls_config(settings)?;
        Ok(Self {
            tls,
            settings: settings.clone(),
        })
    }

    /// 要求を、その host の固定の接続先へ 1 回送る。
    ///
    /// # Errors
    /// 要求の形が不正か接続先がループバックでなければ `Denied`、接続先が無いか port が違えば
    /// `Unavailable`。通信の失敗は種別（`Timeout`・`Tls`・`Unavailable`）だけを返す。
    pub async fn send(&self, req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        self.start(&req)?.await
    }

    /// 検査を通った要求を別スレッドで送る。`Err` は何も送っていない。
    fn start(&self, req: &OutboundRequest) -> Result<Pending, OutboundError> {
        let deadline = Instant::now()
            .checked_add(self.settings.time_limit())
            .ok_or(OutboundError::Unavailable)?;
        let encoded = wire::encode(req, Persistence::Close)?;
        let address = self
            .settings
            .address_of(&encoded.host)
            .filter(|address| address.port() == encoded.port)
            .ok_or(OutboundError::Unavailable)?;
        if !address.ip().is_loopback() {
            return Err(OutboundError::Denied);
        }
        let name = ServerName::try_from(encoded.host.clone()).map_err(|_| OutboundError::Denied)?;
        let tls = Arc::clone(&self.tls);
        deliver_on_thread(move || {
            let mut channel = open(tls, name, address, deadline)?;
            exchange(&mut channel, &encoded.message, deadline).map(|(response, _)| response)
        })
    }
}

/// `work` を別スレッドで走らせ、結果を待つ future を返す。`Err` は `work` を走らせていない。
pub(super) fn deliver_on_thread(
    work: impl FnOnce() -> Result<OutboundResponse, OutboundError> + Send + 'static,
) -> Result<Pending, OutboundError> {
    let slot = Arc::new(Mutex::new(Slot::default()));
    let guard = Deliver(Arc::clone(&slot));
    thread::Builder::new()
        .spawn(move || guard.set(work()))
        .map_err(|_| OutboundError::Unavailable)?;
    Ok(Pending(slot))
}

#[derive(Default)]
struct Slot {
    result: Option<Result<OutboundResponse, OutboundError>>,
    finished: bool,
    waker: Option<Waker>,
}

/// 通信のスレッドが持つ。panic で結果が入らなくても future を止めたままにしない。
struct Deliver(Arc<Mutex<Slot>>);

impl Deliver {
    fn set(&self, result: Result<OutboundResponse, OutboundError>) {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).result = Some(result);
    }
}

impl Drop for Deliver {
    fn drop(&mut self) {
        let waker = {
            let mut slot = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            slot.finished = true;
            slot.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

pub(super) struct Pending(Arc<Mutex<Slot>>);

impl Future for Pending {
    type Output = Result<OutboundResponse, OutboundError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut slot = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if slot.finished {
            Poll::Ready(
                slot.result
                    .take()
                    .unwrap_or(Err(OutboundError::Unavailable)),
            )
        } else {
            slot.waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }
}

/// 読み書きのたびに残り時間を設定し直す。小刻みに届く応答でも期限は延びない。
struct Deadlined {
    stream: TcpStream,
    deadline: Instant,
}

impl Deadlined {
    fn remaining(&self) -> io::Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| io::ErrorKind::TimedOut.into())
    }
}

impl Read for Deadlined {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.remaining()?))?;
        self.stream.read(buf)
    }
}

impl Write for Deadlined {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.remaining()?))?;
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// 期限を過ぎた失敗は、握手の途中でも `Timeout` にする。
fn classify(error: &io::Error, deadline: Instant) -> OutboundError {
    let timed_out = matches!(
        error.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    );
    if timed_out || Instant::now() >= deadline {
        OutboundError::Timeout
    } else if error
        .get_ref()
        .is_some_and(<dyn std::error::Error + Send + Sync>::is::<rustls::Error>)
    {
        OutboundError::Tls
    } else {
        OutboundError::Unavailable
    }
}

/// 1 本の接続。握手は最初の書き出しで行う。
pub(super) struct Channel {
    tls: ClientConnection,
    socket: Deadlined,
}

impl Channel {
    /// 空きの間に何も届いていないか。受信待ちのバイト・EOF・確かめの失敗は `false`（使い回さない）。
    pub(super) fn is_quiet(&self) -> bool {
        let stream = &self.socket.stream;
        if stream.set_nonblocking(true).is_err() {
            return false;
        }
        let quiet = matches!(
            stream.peek(&mut [0u8; 1]),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock
        );
        stream.set_nonblocking(false).is_ok() && quiet
    }
}

/// `address` へ接続する。SNI と証明書の検証は `name` で行う。
pub(super) fn open(
    tls: Arc<ClientConfig>,
    name: ServerName<'static>,
    address: SocketAddr,
    deadline: Instant,
) -> Result<Channel, OutboundError> {
    let left = deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or(OutboundError::Timeout)?;
    let stream =
        TcpStream::connect_timeout(&address, left).map_err(|error| classify(&error, deadline))?;
    // 握手と要求の小さな書き込みを、相手の遅延 ACK まで保留させない（試験の待ち時間を抑える）。
    stream
        .set_nodelay(true)
        .map_err(|error| classify(&error, deadline))?;
    Ok(Channel {
        tls: ClientConnection::new(tls, name).map_err(|_| OutboundError::Tls)?,
        socket: Deadlined { stream, deadline },
    })
}

/// 要求を 1 つ送り、応答を 1 つ読む。真偽値は、この接続を次の要求に使い回せるか。
pub(super) fn exchange(
    channel: &mut Channel,
    request: &SecretString,
    deadline: Instant,
) -> Result<(OutboundResponse, bool), OutboundError> {
    let fail = |error: io::Error| classify(&error, deadline);
    channel.socket.deadline = deadline;
    let mut secured = rustls::Stream::new(&mut channel.tls, &mut channel.socket);
    secured
        .write_all(request.expose().as_bytes())
        .map_err(fail)?;
    secured.flush().map_err(fail)?;
    let (response, keep_alive) = wire::read_response(&mut secured, deadline, fail)?;
    // 期限の後に届き終えた応答は成功にしない。
    if Instant::now() >= deadline {
        return Err(OutboundError::Timeout);
    }
    // rustls が受け取り済みの読み残しか `close_notify` があれば使い回さない。ソケットの分は取り出すときに見る。
    // 途中まで届いた TLS の記録はどちらにも現れず、その接続は使い回される。
    let drained = channel
        .tls
        .process_new_packets()
        .is_ok_and(|state| state.plaintext_bytes_to_read() == 0 && !state.peer_has_closed());
    Ok((response, keep_alive && drained))
}

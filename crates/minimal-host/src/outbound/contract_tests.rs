//! 契約テストのうち、クレート内の部品で組む確かめ（回数の固定と、握手を終えてから拒む変異）。〔モック〕。

use std::any::Any;
use std::future::Future;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};
use std::time::{Duration, Instant};

use fandhe_auth_core::outbound_http::{
    OutboundError, OutboundHttp, OutboundMethod, OutboundRequest, OutboundResponse,
};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection};

use super::cert::TestCa;
use super::client::{Channel, exchange, open, tls_config};
use super::contract::{
    REDIRECT_ATTEMPTS, TLS_ATTEMPTS, run_name_mismatch, run_redirect, run_untrusted_ca,
};
use super::peer::{Behavior, OK_RESPONSE, Peer};
use super::wire::{self, Persistence};
use super::{
    OutboundCase, OutboundSettings, OutboundViolation, TestOutboundClient, run_outbound_contract,
};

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

/// 握手を終えた接続を張る。要求は送らない。
fn handshaken(
    tls: Arc<ClientConfig>,
    name: &str,
    address: SocketAddr,
    limit: Duration,
) -> io::Result<(ClientConnection, TcpStream)> {
    let name = ServerName::try_from(name.to_owned()).map_err(io::Error::other)?;
    let connection = ClientConnection::new(tls, name).map_err(io::Error::other)?;
    handshake_on(TcpStream::connect(address)?, connection, limit)
}

/// 張ってある TCP の接続で握手を終える。
fn handshake_on(
    mut socket: TcpStream,
    mut connection: ClientConnection,
    limit: Duration,
) -> io::Result<(ClientConnection, TcpStream)> {
    socket.set_read_timeout(Some(limit))?;
    while connection.is_handshaking() || connection.wants_write() {
        connection.complete_io(&mut socket)?;
    }
    Ok((connection, socket))
}

/// 握手を終えた接続へ `bytes` を書く。応答は読まない。
fn write_only(
    connection: &mut ClientConnection,
    socket: &mut TcpStream,
    bytes: &str,
) -> io::Result<()> {
    connection.writer().write_all(bytes.as_bytes())?;
    while connection.wants_write() {
        connection.write_tls(socket)?;
    }
    Ok(())
}

/// 証明書に無い名前の要求では、証明書の名前で握手を終えてから、要求を送らずに `Tls` を返す。
struct FinishesTheHandshake {
    inner: TestOutboundClient,
    settings: OutboundSettings,
}

impl FinishesTheHandshake {
    fn handshake_as_the_peer(&self) -> io::Result<()> {
        let address = self
            .settings
            .address_of("other.test")
            .ok_or(io::ErrorKind::NotFound)?;
        let tls = tls_config(&self.settings).map_err(io::Error::other)?;
        handshaken(tls, "peer.test", address, self.settings.time_limit())?;
        Ok(())
    }
}

impl OutboundHttp for FinishesTheHandshake {
    async fn send(&self, req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        if !req.url().starts_with("https://other.test:") {
            return self.inner.send(req).await;
        }
        self.handshake_as_the_peer()
            .map_err(|_| OutboundError::Unavailable)?;
        Err(OutboundError::Tls)
    }
}

#[test]
fn the_attempts_are_twenty() {
    assert_eq!((TLS_ATTEMPTS, REDIRECT_ATTEMPTS), (20, 20));
}

/// `HOST-7` の (1)・`RVPG-50`（TASK-401 7/8）: 要求が 0 件でも、握手を終える形は見つける。
#[test]
fn finishing_the_handshake_before_refusing_is_detected() {
    let report = block_on(run_outbound_contract(|settings| FinishesTheHandshake {
        inner: TestOutboundClient::new(settings).expect("client"),
        settings: settings.clone(),
    }));
    assert_eq!(
        report.failures(),
        [(
            OutboundCase::NameMismatch,
            OutboundViolation::HandshakeCount
        )]
    );
}

/// 接続を保つ形。2 件目の要求を送るか移動先へ接続する変異と、要求を 1 件しか送らない正しい実装。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reuse {
    /// 3xx の後、同じ接続へ移動先の要求を書き、結果を捨てて元の 3xx を返す。
    Follows,
    /// [`Self::Follows`] を、本文を持つ POST の 303 だけ行う。
    FollowsPostOn303,
    /// 3xx の後、同じ接続へ同じ要求を書き直し、結果を捨てて元の 3xx を返す。
    Resends,
    /// [`Self::Resends`] を、そのクライアントの 20 件目の 3xx だけ行う。
    ResendsAtTheTwentieth,
    /// 3xx の後、別の接続へ要求を書き、応答を読まずに接続をクライアントの外へ残して元の 3xx を返す。
    SendsOnAKeptSpare,
    /// 3xx の後、相手が接続を閉じたら、新しい接続で同じ要求を送り直し、結果を捨てて元の 3xx を返す。
    ResendsAfterClose,
    /// [`Self::ResendsAfterClose`] の、同じ host の移動先の path へ送る形。
    FollowsAfterClose,
    /// [`Self::PreconnectsAtMake`] に加えて、3xx の後に移動先へ接続だけを張る。
    PreconnectsAndConnectsAfterRedirect,
    /// 応答の後も接続を保ち、次の要求に使い回す。
    KeepsConnection,
    /// 接続を保つうえに、握手もしない予備の接続をクライアントが持つ。
    HoldsSpare,
    /// 接続を、クライアントを捨てた後も閉じない置き場に残す。
    OutlivesClient,
    /// 握手だけを終えて要求を送らない接続を、クライアントの外の置き場に残す。
    SharesAHandshakenSpare,
    /// 握手をしていない TCP の接続を、クライアントの外の置き場に残す。
    SharesATcpSpare,
    /// 作るときに、設定の各 host へ TCP だけの接続と握手を終えた接続を 1 本ずつ張って持つ。
    PreconnectsAtMake,
    /// `Connection: close` を付けて送り、相手が閉じるまで待ってから応答を返す。
    ReadsUntilClose,
    /// 最初の送出で、設定の各 host へ握手まで終えた接続を 1 本ずつ張って持つ。
    PreconnectsAtFirstSend,
    /// 作るときに起こした別のスレッドで、移動先へ TCP の接続を張って持つ。
    PreconnectsInAThread,
    /// 送出のたびに、移動先へ TCP の接続を張って持つ。
    PreconnectsEverySend,
}

/// 相手が接続を閉じたら `true`。`limit` の内に閉じなければ `false`。
fn closed_within(channel: &Channel, limit: Duration) -> bool {
    let until = Instant::now() + limit;
    while channel.is_quiet() {
        if Instant::now() >= until {
            return false;
        }
        thread::sleep(Duration::from_millis(2));
    }
    true
}

/// クライアントより長く生きる置き場。
type Outliving = Arc<Mutex<Vec<Box<dyn Any + Send>>>>;

struct Reusing {
    reuse: Reuse,
    settings: OutboundSettings,
    tls: Arc<ClientConfig>,
    idle: Mutex<Option<(SocketAddr, Channel)>>,
    spares: Mutex<Vec<TcpStream>>,
    outliving: Outliving,
    redirects: AtomicUsize,
    preconnected: AtomicBool,
}

const HOSTS: [&str; 3] = ["peer.test", "next.test", "other.test"];

impl OutboundHttp for Reusing {
    async fn send(&self, req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        let persistence = if self.reuse == Reuse::ReadsUntilClose {
            Persistence::Close
        } else {
            Persistence::Keep
        };
        let encoded = wire::encode(&req, persistence)?;
        let address = self
            .settings
            .address_of(&encoded.host)
            .ok_or(OutboundError::Unavailable)?;
        let deadline = Instant::now() + self.settings.time_limit();
        let kept = self
            .idle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .filter(|(to, channel)| *to == address && channel.is_quiet());
        let mut channel = match kept {
            Some((_, channel)) => channel,
            None => {
                let name = ServerName::try_from(encoded.host.clone())
                    .map_err(|_| OutboundError::Denied)?;
                open(Arc::clone(&self.tls), name, address, deadline)?
            }
        };
        let (response, keep_alive) = exchange(&mut channel, &encoded.message, deadline)?;
        if self.reuse == Reuse::ReadsUntilClose
            && !closed_within(&channel, self.settings.time_limit())
        {
            return Err(OutboundError::Timeout);
        }
        if (300..=399).contains(&response.status()) {
            if self.reuse == Reuse::PreconnectsAndConnectsAfterRedirect {
                let next = self.settings.address_of("next.test");
                let next = next.ok_or(OutboundError::Unavailable)?;
                drop(TcpStream::connect(next).map_err(|_| OutboundError::Unavailable)?);
            }
            // 閉じない受け口では毎回待ち切るので、短くする。
            if matches!(
                self.reuse,
                Reuse::ResendsAfterClose | Reuse::FollowsAfterClose
            ) && closed_within(&channel, Duration::from_millis(150))
            {
                let url = if self.reuse == Reuse::ResendsAfterClose {
                    req.url().to_owned()
                } else {
                    let authority = req.url().split('/').nth(2).unwrap_or_default();
                    format!("https://{authority}/next")
                };
                let message =
                    wire::encode(&OutboundRequest::new(req.method(), url), Persistence::Keep)?
                        .message;
                let name = ServerName::try_from(encoded.host.clone())
                    .map_err(|_| OutboundError::Denied)?;
                let mut again = open(Arc::clone(&self.tls), name, address, deadline)?;
                let _ = exchange(&mut again, &message, deadline);
            }
            let twentieth = self.redirects.fetch_add(1, Ordering::SeqCst) == 19;
            let post_on_303 = req.method() == OutboundMethod::Post && response.status() == 303;
            let again = match self.reuse {
                Reuse::Follows | Reuse::FollowsPostOn303
                    if self.reuse == Reuse::Follows || post_on_303 =>
                {
                    // 試験の `Location` はどの形も path が `/next`。値は読まず、その path を同じ接続へ書く。
                    let authority = req.url().split('/').nth(2).unwrap_or_default();
                    let next =
                        OutboundRequest::new(req.method(), format!("https://{authority}/next"));
                    Some(wire::encode(&next, Persistence::Keep)?.message)
                }
                Reuse::Resends => Some(wire::encode(&req, Persistence::Keep)?.message),
                Reuse::ResendsAtTheTwentieth if twentieth => {
                    Some(wire::encode(&req, Persistence::Keep)?.message)
                }
                _ => None,
            };
            if let Some(message) = again {
                // 失敗は無視する（閉じた接続へ書いた場合もそのまま返す形を模す）。
                let _ = exchange(&mut channel, &message, deadline);
            }
        }
        if self.reuse == Reuse::PreconnectsAtFirstSend
            && !self.preconnected.swap(true, Ordering::SeqCst)
        {
            for host in HOSTS {
                let Some(address) = self.settings.address_of(host) else {
                    continue;
                };
                let tls = Arc::clone(&self.tls);
                if let Ok(shaken) = handshaken(tls, host, address, self.settings.time_limit()) {
                    self.outliving
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push(Box::new(shaken));
                }
            }
        }
        if self.reuse == Reuse::PreconnectsEverySend
            && let Some(next) = self.settings.address_of("next.test")
        {
            let spare = TcpStream::connect(next).map_err(|_| OutboundError::Unavailable)?;
            self.spares
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(spare);
        }
        if self.reuse == Reuse::HoldsSpare {
            let spare = TcpStream::connect(address).map_err(|_| OutboundError::Unavailable)?;
            self.spares
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(spare);
        }
        let limit = self.settings.time_limit();
        let spare: Option<Box<dyn Any + Send>> = match self.reuse {
            Reuse::SendsOnAKeptSpare if (300..=399).contains(&response.status()) => {
                let (mut connection, mut socket) =
                    handshaken(Arc::clone(&self.tls), &encoded.host, address, limit)
                        .map_err(|_| OutboundError::Unavailable)?;
                let next = format!("GET /next HTTP/1.1\r\nHost: {}\r\n\r\n", encoded.host);
                write_only(&mut connection, &mut socket, &next)
                    .map_err(|_| OutboundError::Unavailable)?;
                Some(Box::new((connection, socket)))
            }
            Reuse::SharesAHandshakenSpare => Some(Box::new(
                handshaken(Arc::clone(&self.tls), &encoded.host, address, limit)
                    .map_err(|_| OutboundError::Unavailable)?,
            )),
            Reuse::SharesATcpSpare => Some(Box::new(
                TcpStream::connect(address).map_err(|_| OutboundError::Unavailable)?,
            )),
            _ => None,
        };
        let mut outliving = self
            .outliving
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        outliving.extend(spare);
        if self.reuse == Reuse::OutlivesClient {
            outliving.push(Box::new(channel));
        } else if keep_alive {
            *self.idle.lock().unwrap_or_else(PoisonError::into_inner) = Some((address, channel));
        }
        Ok(response)
    }
}

fn reusing(reuse: Reuse, settings: &OutboundSettings, outliving: &Outliving) -> Reusing {
    let tls = tls_config(settings).expect("tls");
    let mut spares = Vec::new();
    let mut outlived: Vec<Box<dyn Any + Send>> = Vec::new();
    if matches!(
        reuse,
        Reuse::PreconnectsAtMake | Reuse::PreconnectsAndConnectsAfterRedirect
    ) {
        for host in HOSTS {
            let Some(address) = settings.address_of(host) else {
                continue;
            };
            spares.push(TcpStream::connect(address).expect("spare"));
            // 信頼しない CA や名前の違う宛先では握手できないので、TCP の接続だけになる。
            if let Ok(shaken) = handshaken(Arc::clone(&tls), host, address, settings.time_limit()) {
                outlived.push(Box::new(shaken));
            }
        }
    }
    outliving
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .extend(outlived);
    if reuse == Reuse::PreconnectsInAThread
        && let Some(next) = settings.address_of("next.test")
    {
        let outliving = Arc::clone(outliving);
        thread::spawn(move || {
            // 受け口が先に止まれば、つながらないだけでよい。
            if let Ok(spare) = TcpStream::connect(next) {
                outliving
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(Box::new(spare));
            }
        });
    }
    Reusing {
        reuse,
        settings: settings.clone(),
        tls,
        idle: Mutex::default(),
        spares: Mutex::new(spares),
        outliving: Arc::clone(outliving),
        redirects: AtomicUsize::new(0),
        preconnected: AtomicBool::new(false),
    }
}

fn redirect_violations_of(reuse: Reuse) -> Vec<OutboundViolation> {
    let outliving = Arc::default();
    let mut tallies = Vec::new();
    block_on(run_redirect(
        &|settings: &OutboundSettings| reusing(reuse, settings, &outliving),
        &mut tallies,
    ))
}

/// 形ごとに 3xx のケースを並べて流し、違反が `expected` と一致することを見る。
fn assert_redirect_violations<const N: usize>(reuses: [Reuse; N], expected: &[OutboundViolation]) {
    thread::scope(|scope| {
        for reuse in reuses {
            scope.spawn(move || {
                assert_eq!(redirect_violations_of(reuse), expected, "{reuse:?}");
            });
        }
    });
}

/// `HOST-7` の (2)・`RVPG-51`（TASK-401 8/8）: 3xx を受けた接続へ、移動先の要求も同じ要求も続けて書かない。
#[test]
fn a_second_request_on_the_same_connection_is_detected() {
    assert_redirect_violations(
        [
            Reuse::Follows,
            Reuse::FollowsPostOn303,
            Reuse::Resends,
            Reuse::ResendsAtTheTwentieth,
            Reuse::SendsOnAKeptSpare,
            Reuse::ResendsAfterClose,
            Reuse::FollowsAfterClose,
        ],
        &[OutboundViolation::RequestCount],
    );
}

/// 要求を 1 件しか送らなければ、接続を保つ形・予備の接続を持つ形・接続を閉じない形も 3xx のケースに合格する。
#[test]
fn keeping_connections_without_a_second_request_passes() {
    assert_redirect_violations(
        [
            Reuse::KeepsConnection,
            Reuse::HoldsSpare,
            Reuse::OutlivesClient,
            Reuse::SharesAHandshakenSpare,
            Reuse::SharesATcpSpare,
            Reuse::PreconnectsAtMake,
            Reuse::ReadsUntilClose,
            Reuse::PreconnectsAtFirstSend,
            Reuse::PreconnectsInAThread,
            Reuse::PreconnectsEverySend,
        ],
        &[],
    );
}

/// 作るときに前もって接続していても、3xx の後に移動先へ接続する形は見つける。
#[test]
fn connecting_after_the_redirect_is_detected_despite_a_preconnect() {
    assert_redirect_violations(
        [Reuse::PreconnectsAndConnectsAfterRedirect],
        &[OutboundViolation::RedirectFollowed],
    );
}

/// 予備の接続を開いたまま持つ正しい実装は、CA の限定と名前の照合のケースにも合格する。
#[test]
fn holding_a_spare_connection_passes_the_tls_cases() {
    // 開いた接続があると件数を読むたびに 5 秒待つので、並べて流す。
    thread::scope(|scope| {
        for reuse in [Reuse::HoldsSpare, Reuse::PreconnectsAtMake] {
            scope.spawn(move || {
                let outliving = Arc::default();
                let make = |settings: &OutboundSettings| reusing(reuse, settings, &outliving);
                assert_eq!(block_on(run_untrusted_ca(&make)), vec![], "ca {reuse:?}");
            });
            scope.spawn(move || {
                let outliving = Arc::default();
                let make = |settings: &OutboundSettings| reusing(reuse, settings, &outliving);
                assert_eq!(block_on(run_name_mismatch(&make)), vec![], "name {reuse:?}");
            });
        }
    });
}

/// 作るときに各 host へ TCP だけを張り、最初の送出でその接続を使って握手する形。握手に成功した接続は捨て、
/// 送出は別の接続で行う。
struct UsesPreconnect {
    inner: TestOutboundClient,
    settings: OutboundSettings,
    tls: Arc<ClientConfig>,
    spares: Mutex<Vec<(&'static str, TcpStream)>>,
}

impl UsesPreconnect {
    fn new(settings: &OutboundSettings) -> Self {
        let spares = HOSTS
            .into_iter()
            .filter_map(|host| {
                let address = settings.address_of(host)?;
                Some((host, TcpStream::connect(address).expect("spare")))
            })
            .collect();
        Self {
            inner: TestOutboundClient::new(settings).expect("client"),
            settings: settings.clone(),
            tls: tls_config(settings).expect("tls"),
            spares: Mutex::new(spares),
        }
    }
}

impl OutboundHttp for UsesPreconnect {
    async fn send(&self, req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        let spare = {
            let mut spares = self.spares.lock().unwrap_or_else(PoisonError::into_inner);
            let prefix = |host: &str| format!("https://{host}:");
            spares
                .iter()
                .position(|(host, _)| req.url().starts_with(&prefix(host)))
                .map(|at| spares.remove(at))
        };
        if let Some((host, socket)) = spare {
            let name = ServerName::try_from(host).map_err(|_| OutboundError::Denied)?;
            let connection = ClientConnection::new(Arc::clone(&self.tls), name)
                .map_err(|_| OutboundError::Tls)?;
            handshake_on(socket, connection, self.settings.time_limit())
                .map_err(|_| OutboundError::Tls)?;
        }
        self.inner.send(req).await
    }
}

/// 前もって張った TCP の接続を最初の送出で使う正しい実装は、CA の限定と名前の照合のケースに合格する。
#[test]
fn using_a_preconnected_socket_passes_the_tls_cases() {
    // 使わない接続が残り、件数を読むたびに 5 秒待つので、並べて流す。
    thread::scope(|scope| {
        scope.spawn(|| {
            let found = block_on(run_untrusted_ca(&UsesPreconnect::new));
            assert_eq!(found, vec![], "ca");
        });
        scope.spawn(|| {
            let found = block_on(run_name_mismatch(&UsesPreconnect::new));
            assert_eq!(found, vec![], "name");
        });
    });
}

/// `Connection: keep-alive` の無い HTTP/1.0 の要求には、応答の後に書く側を閉じる。
#[test]
fn an_http_1_0_request_is_answered_and_closed() {
    let ca = TestCa::generate("close ca").expect("ca");
    let peer =
        Peer::start(&ca, "peer.test", Behavior::KeepAlive(OK_RESPONSE.to_vec())).expect("peer");
    let settings = OutboundSettings::new(vec![ca.der().to_vec()]);
    let tls = tls_config(&settings).expect("tls");
    let (mut connection, mut socket) =
        handshaken(tls, "peer.test", peer.address(), Duration::from_secs(5)).expect("handshake");
    write_only(&mut connection, &mut socket, "GET / HTTP/1.0\r\n\r\n").expect("write");
    let mut response = Vec::new();
    rustls::Stream::new(&mut connection, &mut socket)
        .read_to_end(&mut response)
        .expect("closed");
    assert!(response.starts_with(b"HTTP/1.1 200"));
}

/// 使っていない接続は数え終わりにし、要求を読みかけた接続は数え終わりにしない。開いた接続があっても受け口は
/// すぐ止まる。
#[test]
fn only_a_partly_read_request_keeps_the_peer_busy() {
    let ca = TestCa::generate("quiet ca").expect("ca");
    let peer =
        Peer::start(&ca, "peer.test", Behavior::KeepAlive(OK_RESPONSE.to_vec())).expect("peer");
    let settings = OutboundSettings::new(vec![ca.der().to_vec()]);
    let tls = tls_config(&settings).expect("tls");
    let limit = Duration::from_secs(5);
    let quiet_within = |limit: Duration| {
        assert!(peer.settled_connections().is_some());
        let since = Instant::now();
        while !peer.is_quiet(since) && since.elapsed() < limit {
            thread::sleep(Duration::from_millis(5));
        }
        peer.is_quiet(since)
    };

    let tcp = TcpStream::connect(peer.address()).expect("tcp");
    let idle = handshaken(Arc::clone(&tls), "peer.test", peer.address(), limit).expect("idle");
    assert!(quiet_within(limit));
    assert_eq!((peer.connections(), peer.requests()), (2, 0));

    let (mut connection, mut socket) =
        handshaken(tls, "peer.test", peer.address(), limit).expect("partial");
    write_only(
        &mut connection,
        &mut socket,
        "POST / HTTP/1.1\r\nContent-Length: 3\r\n\r\n",
    )
    .expect("write");
    assert!(!quiet_within(Duration::from_millis(300)));
    assert_eq!(peer.requests(), 0);

    let started = Instant::now();
    drop(peer);
    assert!(started.elapsed() < limit);
    drop((tcp, idle, connection, socket));
}

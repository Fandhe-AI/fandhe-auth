//! 契約テストのうち、クレート内の部品で組む確かめ（回数の固定と、握手を終えてから拒む変異）。〔モック〕。

use std::future::Future;
use std::io;
use std::net::{SocketAddr, TcpStream};
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};
use std::time::Instant;

use fandhe_auth_core::outbound_http::{
    OutboundError, OutboundHttp, OutboundMethod, OutboundRequest, OutboundResponse,
};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection};

use super::client::{Channel, exchange, open, tls_config};
use super::contract::{REDIRECT_ATTEMPTS, TLS_ATTEMPTS, run_redirect};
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
        let name = ServerName::try_from("peer.test").map_err(io::Error::other)?;
        let mut connection = ClientConnection::new(tls, name).map_err(io::Error::other)?;
        let mut socket = TcpStream::connect(address)?;
        socket.set_read_timeout(Some(self.settings.time_limit()))?;
        while connection.is_handshaking() || connection.wants_write() {
            connection.complete_io(&mut socket)?;
        }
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

/// 接続を保つ形。前の 4 つは同じ接続へ続けて送る変異、後の 3 つは要求を 1 件しか送らない正しい実装。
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
    /// 応答の後も接続を保ち、次の要求に使い回す。
    KeepsConnection,
    /// 接続を保つうえに、握手もしない予備の接続をクライアントが持つ。
    HoldsSpare,
    /// 接続を、クライアントを捨てた後も閉じない置き場に残す。
    OutlivesClient,
}

struct Reusing {
    reuse: Reuse,
    settings: OutboundSettings,
    tls: Arc<ClientConfig>,
    idle: Mutex<Option<(SocketAddr, Channel)>>,
    spares: Mutex<Vec<TcpStream>>,
    /// クライアントより長く生きる置き場。
    outliving: Arc<Mutex<Vec<Channel>>>,
    redirects: AtomicUsize,
}

impl OutboundHttp for Reusing {
    async fn send(&self, req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        let encoded = wire::encode(&req, Persistence::Keep)?;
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
        if (300..=399).contains(&response.status()) {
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
        if self.reuse == Reuse::HoldsSpare {
            let spare = TcpStream::connect(address).map_err(|_| OutboundError::Unavailable)?;
            self.spares
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(spare);
        }
        if self.reuse == Reuse::OutlivesClient {
            self.outliving
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(channel);
        } else if keep_alive {
            *self.idle.lock().unwrap_or_else(PoisonError::into_inner) = Some((address, channel));
        }
        Ok(response)
    }
}

fn redirect_violations_of(reuse: Reuse) -> Vec<OutboundViolation> {
    let outliving = Arc::default();
    let mut tallies = Vec::new();
    block_on(run_redirect(
        &|settings: &OutboundSettings| Reusing {
            reuse,
            settings: settings.clone(),
            tls: tls_config(settings).expect("tls"),
            idle: Mutex::default(),
            spares: Mutex::default(),
            outliving: Arc::clone(&outliving),
            redirects: AtomicUsize::new(0),
        },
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
        ],
        &[],
    );
}

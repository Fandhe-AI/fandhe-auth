//! 契約テストのうち、クレート内の部品で組む確かめ（回数の固定と、握手を終えてから拒む変異）。〔モック〕。

use std::future::Future;
use std::io;
use std::net::TcpStream;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};

use fandhe_auth_core::outbound_http::{
    OutboundError, OutboundHttp, OutboundRequest, OutboundResponse,
};
use rustls::ClientConnection;
use rustls::pki_types::ServerName;

use super::client::tls_config;
use super::contract::{REDIRECT_ATTEMPTS, TLS_ATTEMPTS};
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

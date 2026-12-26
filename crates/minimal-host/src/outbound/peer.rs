//! TLS の模擬の受け口（`127.0.0.1`）。故障は実装へ注入せず、受け口の側で起こす。
//!
//! 持つのは件数だけ（接続・握手・読み終えた要求・`Content-Encoding` の付いた要求・本文の不一致）で、
//! 受けたヘッダの値と本文を残さない。期待の本文として持つのは試験のダミーだけ。
//! `Drop` で待ち受けと全ての接続を止める。

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rustls::{ServerConfig, ServerConnection, Stream};

use super::cert::{CertError, TestCa};

/// 正常な応答。
pub(super) const OK_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
const DRIP_HEAD: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\n\r\n";
const DRIP_BODY: usize = 16;
const IDLE: Duration = Duration::from_millis(5);
/// 相手が黙っても受け口のスレッドが残らないための上限（試験の固定値）。
const READ_LIMIT: Duration = Duration::from_secs(10);

/// 受け口の振る舞い。
#[derive(Debug, Clone)]
pub(super) enum Behavior {
    /// 要求を読み、この応答を返して閉じる。
    Answer(Vec<u8>),
    /// 要求を読み、`delay` だけ待ってから、この応答を返して閉じる。
    AnswerAfter { delay: Duration, response: Vec<u8> },
    /// 要求を読み、この応答を返して、`close_notify` を送らずに切る。
    /// 組み立てるのはクレート内の試験だけ。
    #[cfg_attr(not(test), expect(dead_code))]
    CutWithoutCloseNotify(Vec<u8>),
    /// 接続を受けて、握手をせず黙る。
    SilentBeforeHandshake,
    /// 要求を読んで黙る。
    SilentAfterRequest,
    /// 本文を `interval` ごとに 1 バイトずつ、16 回で返し終える。
    Drip { interval: Duration },
}

#[derive(Debug, Default)]
struct Counters {
    connections: AtomicUsize,
    handshakes: AtomicUsize,
    requests: AtomicUsize,
    content_encoded: AtomicUsize,
    altered_bodies: AtomicUsize,
    stop: AtomicBool,
}

impl Counters {
    fn stopped(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    /// `duration` の間待つ。停止なら `false`。
    fn pause(&self, duration: Duration) -> bool {
        let until = std::time::Instant::now() + duration;
        while std::time::Instant::now() < until && !self.stopped() {
            thread::sleep(IDLE.min(duration));
        }
        !self.stopped()
    }

    fn hold(&self) {
        while self.pause(IDLE) {}
    }
}

/// 動いている受け口。
pub(super) struct Peer {
    address: SocketAddr,
    counters: Arc<Counters>,
    accept: Option<JoinHandle<()>>,
}

impl Peer {
    /// `ca` が `dns_name` に出した証明書で待ち受ける。
    pub(super) fn start(
        ca: &TestCa,
        dns_name: &str,
        behavior: Behavior,
    ) -> Result<Self, CertError> {
        Self::start_with(ca, dns_name, behavior, None)
    }

    /// [`Self::start`] に加えて、受けた本文を `expected` とバイト単位で照合する。
    pub(super) fn start_expecting(
        ca: &TestCa,
        dns_name: &str,
        behavior: Behavior,
        expected: Vec<u8>,
    ) -> Result<Self, CertError> {
        Self::start_with(ca, dns_name, behavior, Some(expected.into()))
    }

    fn start_with(
        ca: &TestCa,
        dns_name: &str,
        behavior: Behavior,
        expected: Option<Arc<[u8]>>,
    ) -> Result<Self, CertError> {
        let (cert, key) = ca.issue(dns_name)?;
        let config = ServerConfig::builder_with_provider(super::ring_provider())
            .with_safe_default_protocol_versions()
            .map_err(|_| CertError)?
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .map_err(|_| CertError)?;
        let config = Arc::new(config);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|_| CertError)?;
        let address = listener.local_addr().map_err(|_| CertError)?;
        let counters = Arc::new(Counters::default());
        let shared = Arc::clone(&counters);
        let accept = thread::spawn(move || {
            let mut handlers = Vec::new();
            for stream in listener.incoming() {
                if shared.stopped() {
                    break;
                }
                let Ok(stream) = stream else { continue };
                shared.connections.fetch_add(1, Ordering::SeqCst);
                let (config, behavior, counters) =
                    (Arc::clone(&config), behavior.clone(), Arc::clone(&shared));
                let expected = expected.clone();
                handlers.push(thread::spawn(move || {
                    // 相手が先に閉じるのは試験の範囲なので、失敗は捨てる。
                    let _ = serve(stream, config, &behavior, expected.as_deref(), &counters);
                }));
            }
            for handler in handlers {
                let _ = handler.join();
            }
        });
        Ok(Self {
            address,
            counters,
            accept: Some(accept),
        })
    }

    pub(super) fn address(&self) -> SocketAddr {
        self.address
    }

    #[cfg(test)]
    pub(super) fn connections(&self) -> usize {
        self.counters.connections.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    pub(super) fn handshakes(&self) -> usize {
        self.counters.handshakes.load(Ordering::SeqCst)
    }

    pub(super) fn requests(&self) -> usize {
        self.counters.requests.load(Ordering::SeqCst)
    }

    /// `Content-Encoding` のヘッダが付いていた要求の件数。
    pub(super) fn content_encoded_requests(&self) -> usize {
        self.counters.content_encoded.load(Ordering::SeqCst)
    }

    /// 本文が期待と違った要求の件数。[`Self::start_expecting`] の受け口だけが数える。
    pub(super) fn altered_bodies(&self) -> usize {
        self.counters.altered_bodies.load(Ordering::SeqCst)
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.counters.stop.store(true, Ordering::SeqCst);
        // accept を起こす。失敗したら join せず、待ち続けない。
        if TcpStream::connect_timeout(&self.address, Duration::from_secs(1)).is_ok()
            && let Some(accept) = self.accept.take()
        {
            let _ = accept.join();
        }
    }
}

fn serve(
    mut socket: TcpStream,
    config: Arc<ServerConfig>,
    behavior: &Behavior,
    expected: Option<&[u8]>,
    counters: &Counters,
) -> io::Result<()> {
    if matches!(behavior, Behavior::SilentBeforeHandshake) {
        counters.hold();
        return Ok(());
    }
    socket.set_read_timeout(Some(READ_LIMIT))?;
    socket.set_write_timeout(Some(READ_LIMIT))?;
    let mut connection = ServerConnection::new(config).map_err(io::Error::other)?;
    while connection.is_handshaking() {
        connection.complete_io(&mut socket)?;
    }
    counters.handshakes.fetch_add(1, Ordering::SeqCst);
    let mut secured = Stream::new(&mut connection, &mut socket);
    receive(&mut secured, expected, counters)?;
    match behavior {
        Behavior::SilentBeforeHandshake => {}
        Behavior::SilentAfterRequest => counters.hold(),
        Behavior::Answer(response) => secured.write_all(response)?,
        Behavior::AnswerAfter { delay, response } => {
            if !counters.pause(*delay) {
                return Ok(());
            }
            secured.write_all(response)?;
        }
        Behavior::CutWithoutCloseNotify(response) => {
            secured.write_all(response)?;
            return secured.flush();
        }
        Behavior::Drip { interval } => {
            secured.write_all(DRIP_HEAD)?;
            secured.flush()?;
            for _ in 0..DRIP_BODY {
                if !counters.pause(*interval) {
                    return Ok(());
                }
                secured.write_all(b".")?;
                secured.flush()?;
            }
        }
    }
    connection.send_close_notify();
    while connection.wants_write() {
        connection.write_tls(&mut socket)?;
    }
    Ok(())
}

/// 要求を 1 つ読んで数える。要求の件数を最後に足し、応答を受けた側が古い件数を読まないようにする。
fn receive(source: &mut impl Read, expected: Option<&[u8]>, counters: &Counters) -> io::Result<()> {
    let received = read_request(source, expected)?;
    if received.content_encoded {
        counters.content_encoded.fetch_add(1, Ordering::SeqCst);
    }
    if received.altered {
        counters.altered_bodies.fetch_add(1, Ordering::SeqCst);
    }
    counters.requests.fetch_add(1, Ordering::SeqCst);
    Ok(())
}

/// 読んだ要求の照合結果。ヘッダの値と本文は持たない。
struct Received {
    /// `Content-Encoding` のヘッダがある（値は見ない。`RVPG-16` は付けた件数を数える）。
    content_encoded: bool,
    /// ヘッダの後に受けたバイト列が、期待の本文と違う。
    altered: bool,
}

/// ヘッダと `Content-Length` 分の本文を読み切る。中身は照合して捨てる。
fn read_request(source: &mut impl Read, expected: Option<&[u8]>) -> io::Result<Received> {
    let mut received = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(at) = received.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&received[..at]);
            let fields = || head.split("\r\n").filter_map(|line| line.split_once(':'));
            let length = fields()
                .find_map(|(name, value)| {
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().ok())?
                })
                .unwrap_or(0);
            if received.len() >= at + 4 + length {
                return Ok(Received {
                    content_encoded: fields()
                        .any(|(name, _)| name.trim().eq_ignore_ascii_case("content-encoding")),
                    altered: expected.is_some_and(|body| body != &received[at + 4..]),
                });
            }
        }
        let count = source.read(&mut chunk)?;
        if count == 0 || received.len() > 128 * 1024 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        received.extend_from_slice(&chunk[..count]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lowercase_content_length_reads_the_whole_body() {
        let head: &[u8] = b"POST / HTTP/1.1\r\ncontent-length: 3\r\n\r\n";
        let mut source = head.chain(&b"a=1"[..]);
        read_request(&mut source, None).expect("request");
        let mut rest = Vec::new();
        source.read_to_end(&mut rest).expect("rest");
        assert!(rest.is_empty());
    }

    fn read(header: &str, body: &[u8], expected: Option<&[u8]>) -> Received {
        let head = format!(
            "POST / HTTP/1.1\r\n{header}Content-Length: {}\r\n\r\n",
            body.len()
        );
        let mut source = head.as_bytes().chain(body);
        read_request(&mut source, expected).expect("request")
    }

    #[test]
    fn any_content_encoding_header_is_counted() {
        for header in [
            "content-encoding: gzip\r\n",
            "Content-Encoding: identity\r\n",
            "CONTENT-ENCODING:\r\n",
        ] {
            assert!(read(header, b"a=1", None).content_encoded, "{header:?}");
        }
        for header in [
            "",
            "Accept-Encoding: gzip\r\n",
            "Content-Type: text/plain\r\n",
        ] {
            assert!(!read(header, b"a=1", None).content_encoded, "{header:?}");
        }
    }

    #[test]
    fn a_body_differing_from_the_expected_bytes_is_altered() {
        let expected: &[u8] = b"logout_token=aaaa";
        assert!(!read("", expected, Some(expected)).altered);
        for body in [
            &[0x1f, 0x8b, 0x08, 0xff][..],
            b"logout_token=aaa",
            b"logout_token=aaaaa",
        ] {
            assert!(read("", body, Some(expected)).altered, "{body:?}");
        }
        assert!(!read("", b"anything", None).altered);
    }
}

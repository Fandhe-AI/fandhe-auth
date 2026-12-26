//! TLS の模擬の受け口（`127.0.0.1`）。故障は実装へ注入せず、受け口の側で起こす。
//!
//! 持つのは接続・握手・読み終えた要求・合図で書いた後続の件数と、数え切る目印だけで、ヘッダの値と本文を残さない。
//! `Drop` で待ち受けと全ての接続を止める。

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rustls::{ServerConfig, ServerConnection, Stream};

use super::cert::{CertError, TestCa};

/// 正常な応答。
pub(super) const OK_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
const DRIP_HEAD: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\n\r\n";
const DRIP_BODY: usize = 16;
const IDLE: Duration = Duration::from_millis(5);
/// 相手が黙っても受け口のスレッドが残らないための上限（試験の固定値）。
const READ_LIMIT: Duration = Duration::from_secs(10);
/// 目印の接続が受け付けられるまで待つ上限（試験の固定値）。
const MARK_LIMIT: Duration = Duration::from_secs(5);

/// 受け口の振る舞い。
#[derive(Debug, Clone)]
pub(super) enum Behavior {
    /// 要求を読み、この応答を返して閉じる。
    Answer(Vec<u8>),
    /// 要求を読み、`delay` だけ待ってから、この応答を返して閉じる。
    AnswerAfter { delay: Duration, response: Vec<u8> },
    /// 要求を読み、この応答を返して、`close_notify` を送らずに切る。
    CutWithoutCloseNotify(Vec<u8>),
    /// 要求を読み、この応答と `close_notify` を 1 回の書き込みで返し、TCP は閉じない。
    /// 組み立てるのはクレート内の試験だけ。
    #[cfg_attr(not(test), expect(dead_code))]
    CloseNotifyWithResponse(Vec<u8>),
    /// 接続を受けて、握手をせず切る。
    CutBeforeHandshake,
    /// 接続を受けて、握手をせず黙る。
    SilentBeforeHandshake,
    /// 要求を読んで `response` を返し、`signal` が立ったら一度だけ下ろして `extra` を書く。
    /// `extra` が空なら、代わりに書く側を閉じる。組み立てるのはクレート内の試験だけ。
    #[cfg_attr(not(test), expect(dead_code))]
    LateAfterResponse {
        response: Vec<u8>,
        extra: Vec<u8>,
        signal: Arc<AtomicBool>,
    },
    /// 接続を閉じず、要求を読むたびにこの応答を返す。
    KeepAlive(Vec<u8>),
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
    /// 合図の後の書き込みか切断を終えた件数。
    late: AtomicUsize,
    /// 数えない目印の接続の送り元。
    marker: Mutex<Option<SocketAddr>>,
    marks: AtomicUsize,
    /// 扱い終えて閉じた接続の件数。
    closed: AtomicUsize,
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
                {
                    let mut marker = shared.marker.lock().unwrap_or_else(PoisonError::into_inner);
                    if marker.is_some() && stream.peer_addr().ok() == *marker {
                        *marker = None;
                        shared.marks.fetch_add(1, Ordering::SeqCst);
                        continue;
                    }
                }
                shared.connections.fetch_add(1, Ordering::SeqCst);
                let (config, behavior, counters) =
                    (Arc::clone(&config), behavior.clone(), Arc::clone(&shared));
                handlers.push(thread::spawn(move || {
                    // 相手が先に閉じるのは試験の範囲なので、失敗は捨てる。
                    let _ = serve(stream, config, &behavior, &counters);
                    counters.closed.fetch_add(1, Ordering::SeqCst);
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

    pub(super) fn connections(&self) -> usize {
        self.counters.connections.load(Ordering::SeqCst)
    }

    /// ここまでに届いた接続を数え切った件数。目印の接続を 1 本張り、受け付けられてから読む
    /// （受け付けは届いた順）。目印は件数に含めない。確かめられなければ `None`。
    pub(super) fn settled_connections(&self) -> Option<usize> {
        let before = self.counters.marks.load(Ordering::SeqCst);
        let _mark = {
            let mut marker = self
                .counters
                .marker
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let stream = TcpStream::connect_timeout(&self.address, MARK_LIMIT).ok()?;
            *marker = Some(stream.local_addr().ok()?);
            stream
        };
        let until = Instant::now() + MARK_LIMIT;
        while self.counters.marks.load(Ordering::SeqCst) == before {
            if Instant::now() >= until {
                return None;
            }
            thread::sleep(IDLE);
        }
        Some(self.connections())
    }

    #[cfg(test)]
    pub(super) fn late_writes(&self) -> usize {
        self.counters.late.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    pub(super) fn handshakes(&self) -> usize {
        self.counters.handshakes.load(Ordering::SeqCst)
    }

    pub(super) fn closed_connections(&self) -> usize {
        self.counters.closed.load(Ordering::SeqCst)
    }

    pub(super) fn requests(&self) -> usize {
        self.counters.requests.load(Ordering::SeqCst)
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
    counters: &Counters,
) -> io::Result<()> {
    if matches!(behavior, Behavior::SilentBeforeHandshake) {
        counters.hold();
        return Ok(());
    }
    if matches!(behavior, Behavior::CutBeforeHandshake) {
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
    read_request(&mut secured)?;
    counters.requests.fetch_add(1, Ordering::SeqCst);
    match behavior {
        Behavior::CutBeforeHandshake | Behavior::SilentBeforeHandshake => {}
        Behavior::SilentAfterRequest => counters.hold(),
        Behavior::KeepAlive(response) => loop {
            secured.write_all(response)?;
            secured.flush()?;
            if !next_request_arrives(secured.sock, counters)? {
                return Ok(());
            }
            read_request(&mut secured)?;
            counters.requests.fetch_add(1, Ordering::SeqCst);
        },
        Behavior::LateAfterResponse {
            response,
            extra,
            signal,
        } => {
            secured.write_all(response)?;
            secured.flush()?;
            while !signal.swap(false, Ordering::SeqCst) {
                if !counters.pause(IDLE) {
                    return Ok(());
                }
            }
            if extra.is_empty() {
                secured.sock.shutdown(Shutdown::Write)?;
            } else {
                secured.write_all(extra)?;
                secured.flush()?;
            }
            counters.late.fetch_add(1, Ordering::SeqCst);
            counters.hold();
            return Ok(());
        }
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
        Behavior::CloseNotifyWithResponse(response) => {
            // 分けて送ると、相手が `close_notify` を受け取る前に使い回しを決めうる。
            connection.writer().write_all(response)?;
            connection.send_close_notify();
            let mut records = Vec::new();
            while connection.wants_write() {
                connection.write_tls(&mut records)?;
            }
            socket.write_all(&records)?;
            counters.hold();
            return Ok(());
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

/// 次の要求の先頭が届くまで待つ。相手が閉じたか、受け口が止まるなら `false`。
///
/// `peek` で待つので、途中まで届いた要求を打ち切りで捨てない。
fn next_request_arrives(socket: &TcpStream, counters: &Counters) -> io::Result<bool> {
    socket.set_read_timeout(Some(IDLE))?;
    let arrived = loop {
        if counters.stopped() {
            break false;
        }
        match socket.peek(&mut [0u8; 1]) {
            Ok(count) => break count > 0,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) => {}
            Err(error) => return Err(error),
        }
    };
    socket.set_read_timeout(Some(READ_LIMIT))?;
    Ok(arrived)
}

/// ヘッダと `Content-Length` 分の本文を読み切る。中身は捨てる。
fn read_request(source: &mut impl Read) -> io::Result<()> {
    let mut received = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(at) = received.windows(4).position(|w| w == b"\r\n\r\n") {
            let length = String::from_utf8_lossy(&received[..at])
                .split("\r\n")
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().ok())?
                })
                .unwrap_or(0);
            if received.len() >= at + 4 + length {
                return Ok(());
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
        read_request(&mut source).expect("request");
        let mut rest = Vec::new();
        source.read_to_end(&mut rest).expect("rest");
        assert!(rest.is_empty());
    }
}

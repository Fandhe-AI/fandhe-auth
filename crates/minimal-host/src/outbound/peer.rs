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
    /// ヘッダかトレーラーに `Content-Encoding` がある（値は見ない。`RVPG-16` は付けた件数を数える）。
    content_encoded: bool,
    /// 本文（chunked は復号後）が期待と違うか、`Content-Length` を超える余りがあるか、
    /// `chunked` 以外の `Transfer-Encoding` を含む。
    altered: bool,
}

/// ヘッダと本文（`Content-Length` 分か chunked の終わりまで）を読み切る。中身は照合して捨てる。
///
/// `Transfer-Encoding` は `chunked` だけを復号し、ほかの値を含む要求は本文の改変に数える。
/// chunked でない本文は `Content-Length` の分（無ければ 0）だけを照合する。それを超える余りは、
/// 本文を読み終えた時点で届いていた分だけを改変に数える。
fn read_request(source: &mut impl Read, expected: Option<&[u8]>) -> io::Result<Received> {
    let mut received = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(at) = received.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&received[..at]);
            let fields = || head.split("\r\n").filter_map(|line| line.split_once(':'));
            let codings: Vec<String> = fields()
                .filter(|(name, _)| name.trim().eq_ignore_ascii_case("transfer-encoding"))
                .flat_map(|(_, value)| value.split(','))
                .map(|coding| coding.trim().to_ascii_lowercase())
                .collect();
            let rest = &received[at + 4..];
            let mut excess = false;
            let body = if codings.last().is_some_and(|last| last == "chunked") {
                dechunk(rest)?
            } else {
                let length = fields()
                    .find_map(|(name, value)| {
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().ok())?
                    })
                    .unwrap_or(0);
                excess = rest.len() > length;
                rest.get(..length).map(|body| (body.to_vec(), false))
            };
            if let Some((body, encoded_trailer)) = body {
                let other_coding = !(codings.is_empty() || codings == ["chunked"]);
                return Ok(Received {
                    content_encoded: encoded_trailer
                        || fields().any(|(name, _)| is_content_encoding(name)),
                    altered: expected
                        .is_some_and(|expected| other_coding || excess || expected != body),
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

fn is_content_encoding(name: &str) -> bool {
    name.trim().eq_ignore_ascii_case("content-encoding")
}

/// chunked の本文を復号する。
/// - 戻り値: 本文と、トレーラーに `Content-Encoding` があるか。終わりが未着なら `None`
/// - エラー: 大きさの行やチャンクの区切りが壊れている
fn dechunk(mut data: &[u8]) -> io::Result<Option<(Vec<u8>, bool)>> {
    let invalid = || io::Error::from(io::ErrorKind::InvalidData);
    let line_end = |data: &[u8]| data.windows(2).position(|w| w == b"\r\n");
    let mut body = Vec::new();
    loop {
        let Some(at) = line_end(data) else {
            return Ok(None);
        };
        let line = String::from_utf8_lossy(&data[..at]);
        let digits = line.split(';').next().unwrap_or_default().trim();
        if !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(invalid());
        }
        let size = usize::from_str_radix(digits, 16).map_err(|_| invalid())?;
        data = &data[at + 2..];
        if size == 0 {
            break;
        }
        let Some(end) = size.checked_add(2).filter(|end| *end <= data.len()) else {
            return Ok(None);
        };
        if &data[size..end] != b"\r\n" {
            return Err(invalid());
        }
        body.extend_from_slice(&data[..size]);
        data = &data[end..];
    }
    let mut encoded = false;
    loop {
        let Some(at) = line_end(data) else {
            return Ok(None);
        };
        if at == 0 {
            return Ok(Some((body, encoded)));
        }
        let line = String::from_utf8_lossy(&data[..at]);
        encoded |= line
            .split_once(':')
            .is_some_and(|(name, _)| is_content_encoding(name));
        data = &data[at + 2..];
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

    #[test]
    fn a_body_not_matching_content_length_is_altered() {
        let body = "logout_token=aaaa";
        let expected = body.as_bytes();
        for (length, sent) in [
            ("", body.to_owned()),
            ("Content-Length: 0\r\n", body.to_owned()),
            ("Content-Length: 3\r\n", body.to_owned()),
            ("Content-Length: 17\r\n", format!("{body}a")),
        ] {
            let head = format!("POST / HTTP/1.1\r\n{length}\r\n");
            // ヘッダと本文が 1 回の読みで届く形と、分かれて届く形。
            let whole = format!("{head}{sent}");
            let joined = read_request(&mut whole.as_bytes(), Some(expected)).expect("request");
            assert!(joined.altered, "{length:?}");
            let mut source = head.as_bytes().chain(sent.as_bytes());
            let split = read_request(&mut source, Some(expected)).expect("request");
            assert!(split.altered, "{length:?}");
        }
    }

    fn read_raw(message: &str, expected: &[u8]) -> io::Result<Received> {
        // 1 回の読みで届かない形にする。
        let (first, second) = message.as_bytes().split_at(message.len() - 3);
        read_request(&mut first.chain(second), Some(expected))
    }

    fn chunked(coding: &str, rest: &str) -> String {
        format!("POST / HTTP/1.1\r\nTransfer-Encoding: {coding}\r\n\r\n{rest}")
    }

    #[test]
    fn a_chunked_body_is_decoded_before_comparing() {
        let split = "4;ext=1\r\nlogo\r\nA\r\nut_token=a\r\n0\r\n\r\n";
        let expected: &[u8] = b"logout_token=a";
        for coding in ["chunked", "Chunked"] {
            let received = read_raw(&chunked(coding, split), expected).expect("request");
            assert!(!received.altered, "{coding}");
            assert!(!received.content_encoded, "{coding}");
        }
        let other = read_raw(&chunked("chunked", split), b"logout_token=b").expect("request");
        assert!(other.altered);
    }

    #[test]
    fn a_transfer_coding_other_than_chunked_is_altered() {
        let body = "3\r\na=1\r\n0\r\n\r\n";
        for coding in ["gzip, chunked", "chunked, chunked"] {
            let received = read_raw(&chunked(coding, body), b"a=1").expect("request");
            assert!(received.altered, "{coding}");
        }
        let received = read_raw(&chunked("gzip", "a=1"), b"a=1").expect("request");
        assert!(received.altered);
    }

    #[test]
    fn content_encoding_in_a_chunked_trailer_is_counted() {
        let body = "3\r\na=1\r\n0\r\nContent-Encoding: gzip\r\n\r\n";
        let received = read_raw(&chunked("chunked", body), b"a=1").expect("request");
        assert!(received.content_encoded);
    }

    #[test]
    fn a_broken_or_unfinished_chunked_body_is_not_a_request() {
        for body in [
            "x\r\n",
            "+3\r\na=1\r\n0\r\n\r\n",
            "2\r\na=1\r\n0\r\n\r\n",
            "3\r\na=1\r\n",
            "ffffffffffffffff\r\na=1\r\n",
        ] {
            assert!(
                read_raw(&chunked("chunked", body), b"a=1").is_err(),
                "{body:?}"
            );
        }
    }
}

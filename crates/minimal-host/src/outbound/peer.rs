//! TLS の模擬の受け口（`127.0.0.1`）。故障は実装へ注入せず、受け口の側で起こす。
//!
//! 持つのは件数（接続・握手・読み終えた要求・`Content-Encoding` の付いた要求・本文の不一致・合図で書いた後続など）と、
//! 要求を読み終えた時刻、要求の行の末尾の番号、数え切る目印だけで、受けたヘッダの値と本文を残さない。期待の本文として持つのは試験のダミーだけ。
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
/// 開いた接続を使っていないと数えるまでの、最後の受信からの時間。相手の OS は、受け口の確認応答が届くまで
/// 後続の小さな送信を保留しうる（Nagle と遅延 ACK。Linux の下限は 40 ミリ秒）ので、それより長くする（試験の固定値）。
const SETTLE: Duration = Duration::from_millis(100);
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
    /// 接続を閉じず、要求を読むたびにこの応答を返す。`Connection: close` の要求（`keep-alive` の無い HTTP/1.0 を含む）には応答の後に書く側だけを
    /// 閉じ、読みは続けて後の要求を数える。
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
    /// 1 バイト以上を送ってきた接続の件数。
    spoken: AtomicUsize,
    /// 要求を読み終えた時刻（時刻順）。
    arrivals: Mutex<Vec<Instant>>,
    /// 宛先の末尾が番号の要求の、番号と読み終えた時刻。
    numbered: Mutex<Vec<(usize, Instant)>>,
    content_encoded: AtomicUsize,
    altered_bodies: AtomicUsize,
    /// 合図の後の書き込みか切断を終えた件数。
    late: AtomicUsize,
    /// 数えない目印の接続の送り元。
    marker: Mutex<Option<SocketAddr>>,
    marks: AtomicUsize,
    /// 扱い終えて閉じた接続の件数。
    closed: AtomicUsize,
    /// 受け付けた接続ごとの進み具合。件数より先に足す。
    progress: Mutex<Vec<Arc<Mutex<Progress>>>>,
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

/// 1 本の接続の進み具合。
#[derive(Debug)]
struct Progress {
    /// 要求の先頭を読んで、まだ数えていない。
    reading: bool,
    /// 扱い終えた。
    done: bool,
    /// 受信が空だと分かった読みの、始めた時刻。
    empty_since: Option<Instant>,
    /// 最後にバイトを受けた時刻（受けていなければ受け付けた時刻）。
    received_at: Instant,
    /// 1 バイト以上を受けた。
    spoke: bool,
}

impl Progress {
    fn of(progress: &Mutex<Self>) -> std::sync::MutexGuard<'_, Self> {
        progress.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// 受信を短い区切りで待ち、空だった時刻を残すソケット。停止の合図で読みを打ち切る。
struct Watched<'a> {
    socket: TcpStream,
    progress: &'a Mutex<Progress>,
    counters: &'a Counters,
}

impl Read for Watched<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let until = Instant::now() + READ_LIMIT;
        loop {
            let started = Instant::now();
            match self.socket.read(buf) {
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    Progress::of(self.progress).empty_since = Some(started);
                    if self.counters.stopped() || started >= until {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                }
                other => {
                    if other.as_ref().is_ok_and(|count| *count > 0) {
                        let mut progress = Progress::of(self.progress);
                        progress.received_at = Instant::now();
                        if !progress.spoke {
                            progress.spoke = true;
                            self.counters.spoken.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                    return other;
                }
            }
        }
    }
}

impl Write for Watched<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.socket.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

/// 読んだら「要求を読みかけている」と印を付ける読み口。
struct Marking<'a, R> {
    source: &'a mut R,
    progress: &'a Mutex<Progress>,
}

impl<R: Read> Read for Marking<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let count = self.source.read(buf)?;
        if count > 0 {
            Progress::of(self.progress).reading = true;
        }
        Ok(count)
    }
}

/// 受け口の 3 つの件数。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Counts {
    pub(super) connections: usize,
    pub(super) handshakes: usize,
    pub(super) requests: usize,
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
        Self::start_with(ca, dns_name, |_| behavior, None)
    }

    /// [`Self::start`] と同じ。振る舞いは、待ち受けの番地が決まってから `behavior` で作る。
    pub(super) fn start_at(
        ca: &TestCa,
        dns_name: &str,
        behavior: impl FnOnce(SocketAddr) -> Behavior,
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
        Self::start_with(ca, dns_name, |_| behavior, Some(expected.into()))
    }

    fn start_with(
        ca: &TestCa,
        dns_name: &str,
        behavior: impl FnOnce(SocketAddr) -> Behavior,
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
        let behavior = behavior(address);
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
                let progress = Arc::new(Mutex::new(Progress {
                    reading: false,
                    done: false,
                    empty_since: None,
                    received_at: Instant::now(),
                    spoke: false,
                }));
                shared
                    .progress
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(Arc::clone(&progress));
                shared.connections.fetch_add(1, Ordering::SeqCst);
                let (config, behavior, counters) =
                    (Arc::clone(&config), behavior.clone(), Arc::clone(&shared));
                let expected = expected.clone();
                handlers.push(thread::spawn(move || {
                    // 相手が先に閉じるのは試験の範囲なので、失敗は捨てる。
                    let _ = serve(
                        stream,
                        config,
                        &behavior,
                        expected.as_deref(),
                        &counters,
                        &progress,
                    );
                    Progress::of(&progress).done = true;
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

    /// 届いた接続を数え切り、全て扱い終えてから読んだ件数。確かめられなければ `None`。
    ///
    /// 接続を閉じる受け口（[`Behavior::Answer`] など）でだけ使う。握手の件数は相手の `send` の解決より
    /// 後に増えうる。呼ぶ側の実行器を最大で `MARK_LIMIT` の 2 回分塞ぐ。
    pub(super) fn settled_counts(&self) -> Option<Counts> {
        self.settled_connections()?;
        let until = Instant::now() + MARK_LIMIT;
        while self.closed_connections() < self.connections() {
            if Instant::now() >= until {
                return None;
            }
            thread::sleep(IDLE);
        }
        Some(self.counts())
    }

    /// 受け付けた全ての接続が、扱い終えたか、要求を読みかけておらず受信が空だと分かったか。
    ///
    /// 空だと分かるのは、`since` より後で、かつ最後の受信から [`SETTLE`] を過ぎてから始めた読みだけ。
    /// 開いたまま使っていない接続は数え残しにしない。
    pub(super) fn is_quiet(&self, since: Instant) -> bool {
        self.counters
            .progress
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .all(|progress| {
                let progress = Progress::of(progress);
                progress.done
                    || (!progress.reading
                        && progress
                            .empty_since
                            .is_some_and(|at| at >= since && at >= progress.received_at + SETTLE))
            })
    }

    /// ここまでの件数。接続を数え切ってから読むには、先に [`Self::is_quiet`] を見る。
    pub(super) fn counts(&self) -> Counts {
        Counts {
            connections: self.connections(),
            handshakes: self.counters.handshakes.load(Ordering::SeqCst),
            requests: self.requests(),
        }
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

    /// 1 バイト以上を送ってきた接続の件数。
    pub(super) fn spoken_connections(&self) -> usize {
        self.counters.spoken.load(Ordering::SeqCst)
    }

    pub(super) fn requests(&self) -> usize {
        self.counters.requests.load(Ordering::SeqCst)
    }

    /// 要求を読み終えた時刻の列（時刻順）。
    pub(super) fn arrivals(&self) -> Vec<Instant> {
        self.counters
            .arrivals
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// 宛先の末尾が番号の要求の、番号と読み終えた時刻の列。
    pub(super) fn numbered_arrivals(&self) -> Vec<(usize, Instant)> {
        self.counters
            .numbered
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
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
    socket: TcpStream,
    config: Arc<ServerConfig>,
    behavior: &Behavior,
    expected: Option<&[u8]>,
    counters: &Counters,
    progress: &Mutex<Progress>,
) -> io::Result<()> {
    if matches!(behavior, Behavior::SilentBeforeHandshake) {
        counters.hold();
        return Ok(());
    }
    if matches!(behavior, Behavior::CutBeforeHandshake) {
        return Ok(());
    }
    // 応答の小さな書き込みを相手の遅延 ACK まで保留させない（試験の待ち時間を抑える）。
    socket.set_nodelay(true)?;
    socket.set_read_timeout(Some(IDLE))?;
    socket.set_write_timeout(Some(READ_LIMIT))?;
    let mut socket = Watched {
        socket,
        progress,
        counters,
    };
    let mut connection = ServerConnection::new(config).map_err(io::Error::other)?;
    while connection.is_handshaking() {
        connection.complete_io(&mut socket)?;
    }
    counters.handshakes.fetch_add(1, Ordering::SeqCst);
    let mut secured = Stream::new(&mut connection, &mut socket);
    let mut close_requested = receive(&mut secured, expected, counters, progress)?;
    match behavior {
        Behavior::CutBeforeHandshake | Behavior::SilentBeforeHandshake => {}
        Behavior::SilentAfterRequest => counters.hold(),
        Behavior::KeepAlive(response) => {
            let mut half_closed = false;
            loop {
                if !half_closed {
                    secured.write_all(response)?;
                    secured.flush()?;
                    if close_requested {
                        secured.conn.send_close_notify();
                        while secured.conn.wants_write() {
                            secured.conn.write_tls(&mut secured.sock)?;
                        }
                        secured.sock.socket.shutdown(Shutdown::Write)?;
                        half_closed = true;
                    }
                }
                if !next_request_arrives(&secured.sock.socket, counters, progress)? {
                    return Ok(());
                }
                close_requested = receive(&mut secured, expected, counters, progress)?;
            }
        }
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
                secured.sock.socket.shutdown(Shutdown::Write)?;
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
fn next_request_arrives(
    socket: &TcpStream,
    counters: &Counters,
    progress: &Mutex<Progress>,
) -> io::Result<bool> {
    loop {
        if counters.stopped() {
            return Ok(false);
        }
        let started = Instant::now();
        match socket.peek(&mut [0u8; 1]) {
            Ok(count) => return Ok(count > 0),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                Progress::of(progress).empty_since = Some(started);
            }
            Err(error) => return Err(error),
        }
    }
}

/// 要求を 1 つ読んで数え、その要求が接続を閉じるよう求めたかを返す。要求の件数を最後に足し、応答を受けた側が古い件数を読まないようにする。
fn receive(
    source: &mut impl Read,
    expected: Option<&[u8]>,
    counters: &Counters,
    progress: &Mutex<Progress>,
) -> io::Result<bool> {
    let received = read_request(&mut Marking { source, progress }, expected)?;
    if received.content_encoded {
        counters.content_encoded.fetch_add(1, Ordering::SeqCst);
    }
    if received.altered {
        counters.altered_bodies.fetch_add(1, Ordering::SeqCst);
    }
    {
        // 列が時刻順になるよう、時刻は鍵を取ってから読む。件数より先に足す。
        let mut arrivals = counters
            .arrivals
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        arrivals.push(now);
        if let Some(number) = received.number {
            counters
                .numbered
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((number, now));
        }
    }
    counters.requests.fetch_add(1, Ordering::SeqCst);
    Progress::of(progress).reading = false;
    Ok(received.close_requested)
}

/// 読んだ要求の照合結果。ヘッダの値と本文は持たない。
struct Received {
    /// 要求の行の宛先の末尾が番号なら、その値。
    number: Option<usize>,
    /// ヘッダかトレーラーに `Content-Encoding` がある（値は見ない。`RVPG-16` は付けた件数を数える）。
    content_encoded: bool,
    /// 本文（chunked は復号後）が期待と違うか、本文の終わりの後に余りがあるか、
    /// `chunked` 以外の `Transfer-Encoding` を含む。
    altered: bool,
    /// `Connection` のヘッダに `close` があるか、`keep-alive` の無い HTTP/1.0 の要求。
    close_requested: bool,
}

/// ヘッダと本文（`Content-Length` 分か chunked の終わりまで）を読み切る。中身は照合して捨てる。
///
/// `Transfer-Encoding` は `chunked` だけを復号し、ほかの値を含む要求は本文の改変に数える。
/// chunked でない本文は `Content-Length` の分（無ければ 0）だけを照合する。本文の終わりの後の余りは、
/// chunked も含めて、本文を読み終えた時点で届いていた分だけを改変に数える。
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
            let body = if codings.last().is_some_and(|last| last == "chunked") {
                dechunk(rest)?
            } else {
                let length = fields()
                    .find_map(|(name, value)| {
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().ok())?
                    })
                    .unwrap_or(0);
                rest.get(..length).map(|body| Body {
                    bytes: body.to_vec(),
                    encoded_trailer: false,
                    excess: rest.len() > length,
                })
            };
            if let Some(body) = body {
                let other_coding = !(codings.is_empty() || codings == ["chunked"]);
                let connection_option = |wanted: &str| {
                    fields().any(|(name, value)| {
                        name.trim().eq_ignore_ascii_case("connection")
                            && value
                                .split(',')
                                .any(|option| option.trim().eq_ignore_ascii_case(wanted))
                    })
                };
                let old_version = head
                    .lines()
                    .next()
                    .is_some_and(|line| line.trim_end().ends_with("HTTP/1.0"));
                return Ok(Received {
                    close_requested: connection_option("close")
                        || (old_version && !connection_option("keep-alive")),
                    number: request_number(&head),
                    content_encoded: body.encoded_trailer
                        || fields().any(|(name, _)| is_content_encoding(name)),
                    altered: expected.is_some_and(|expected| {
                        other_coding || body.excess || expected != body.bytes
                    }),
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

/// 要求の行の宛先の、最後の `/` より後が番号なら返す。
fn request_number(head: &str) -> Option<usize> {
    let target = head.split("\r\n").next()?.split(' ').nth(1)?;
    target.rsplit('/').next()?.parse().ok()
}

fn is_content_encoding(name: &str) -> bool {
    name.trim().eq_ignore_ascii_case("content-encoding")
}

/// 終わりまで届いた本文。
struct Body {
    bytes: Vec<u8>,
    /// トレーラーに `Content-Encoding` がある。
    encoded_trailer: bool,
    /// 本文の終わりの後に、届いているバイトがある。
    excess: bool,
}

/// chunked の本文を復号する。終わりが未着なら `None`。
/// - エラー: 大きさの行やチャンクの区切りが壊れている
fn dechunk(mut data: &[u8]) -> io::Result<Option<Body>> {
    let invalid = || io::Error::from(io::ErrorKind::InvalidData);
    let line_end = |data: &[u8]| data.windows(2).position(|w| w == b"\r\n");
    let mut bytes = Vec::new();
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
        bytes.extend_from_slice(&data[..size]);
        data = &data[end..];
    }
    let mut encoded_trailer = false;
    loop {
        let Some(at) = line_end(data) else {
            return Ok(None);
        };
        if at == 0 {
            return Ok(Some(Body {
                bytes,
                encoded_trailer,
                excess: data.len() > 2,
            }));
        }
        let line = String::from_utf8_lossy(&data[..at]);
        encoded_trailer |= line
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
    fn only_a_numeric_end_of_the_target_is_a_number() {
        for (target, expected) in [
            ("/contract/0", Some(0)),
            ("/contract/49", Some(49)),
            ("/contract", None),
            ("/contract/", None),
            ("/", None),
        ] {
            let message = format!("POST {target} HTTP/1.1\r\nX-Test: /7\r\n\r\n");
            let received = read_request(&mut message.as_bytes(), None).expect("request");
            assert_eq!(received.number, expected, "{target}");
        }
    }

    #[test]
    fn any_content_encoding_header_is_counted() {
        for header in [
            "content-encoding: gzip\r\n",
            "Content-Encoding: identity\r\n",
            "CONTENT-ENCODING:\r\n",
            // 同じ名前の行が 2 つある形・ほかの行の後にある形・値を次の行へ折り返した形。
            "Content-Encoding: gzip\r\nContent-Encoding: br\r\n",
            "Content-Type: text/plain\r\nContent-Encoding: gzip\r\n",
            "Content-Encoding:\r\n gzip\r\n",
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
    fn bytes_after_a_chunked_body_are_altered() {
        for ending in ["0\r\n\r\n", "0\r\nX-Test: v\r\n\r\n"] {
            for (excess, altered) in [("", false), ("a", true), ("0\r\n\r\n", true)] {
                let message = chunked("chunked", &format!("3\r\na=1\r\n{ending}{excess}"));
                // 1 回の読みで届く形と、分かれて届く形。
                let whole = read_request(&mut message.as_bytes(), Some(b"a=1")).expect("request");
                assert_eq!(whole.altered, altered, "{ending:?} {excess:?}");
                let (first, second) = message
                    .as_bytes()
                    .split_at(message.len() - excess.len() - 1);
                let split = read_request(&mut first.chain(second), Some(b"a=1")).expect("request");
                assert_eq!(split.altered, altered, "{ending:?} {excess:?}");
            }
        }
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

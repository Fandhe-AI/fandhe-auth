//! Plugin の口の中身（[`RawPluginOutboundClient`]）を `OutboundHttp` の公開の契約テストに流すための、
//! 台本つきの DNS と受け口（`HOST-7`・`HOST-8`・`HOST-24`。〔モック〕）。
//!
//! 台本と観測だけを持ち、宛先の検査も結果の書き換えもしない。失敗は受け口の振る舞いと名前解決で起こす。
//! 接触は受け口が観測した分で、URL と宛先の IP の組。経路の無い宛先への接続の試みは観測できない。
//! TLS・Timeout・Unavailable の注入では要求を読まないので、記録する URL は SNI のホスト名で引いた
//! 注入側の値になる。この接触の URL はパスの確認にならない。
//! 受けたヘッダと本文は応答を作る間だけ持ち、記録に残さない。

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::Poll;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use fandhe_auth_core::outbound_http::{
    OutboundError, OutboundHttp, OutboundRequest, OutboundResponse,
};
use fandhe_auth_db_tests::contract::outbound_http::{OutboundHttpProbe, OutboundOutcome};
use fandhe_auth_db_tests::contract::port::ProbeFailed;
use rustls::server::Acceptor;
use rustls::{ServerConfig, ServerConnection, Stream};

use super::OutboundSettings;
use super::cert::TestCa;
use super::dns::{MockDns, RecordType};
use super::plugin::{PluginOutboundSettings, RawPluginOutboundClient};

/// client の打ち切り時間と、契約テストが 1 回の呼び出しを待つ上限（どちらも試験の固定値）。
const TIME_LIMIT: Duration = Duration::from_secs(2);
const WAIT_LIMIT: Duration = Duration::from_secs(10);
const IDLE: Duration = Duration::from_millis(2);
const PORT: u16 = 443;
/// 台本の無い名前が解決する先。
const DEFAULT: Ipv4Addr = Ipv4Addr::new(11, 0, 0, 1);
/// 受け口を張る宛先。契約が接続を許すアドレス。
const PUBLIC: [Ipv4Addr; 3] = [
    DEFAULT,
    Ipv4Addr::new(11, 0, 0, 2),
    Ipv4Addr::new(11, 0, 0, 3),
];
/// 受け口を張る内向きの宛先。接続を受けた時点で接触に数える。
const INNER: Ipv4Addr = Ipv4Addr::LOCALHOST;

/// 名前ごとの解決の台本と、型ごとに進めた番号。
#[derive(Default)]
struct Lookups {
    answers: Vec<Vec<IpAddr>>,
    a: usize,
    aaaa: usize,
}

#[derive(Default)]
struct State {
    outcomes: HashMap<String, OutboundOutcome>,
    lookups: HashMap<String, Lookups>,
    certificates: HashMap<String, Arc<ServerConfig>>,
    contacts: Vec<(String, IpAddr)>,
}

#[derive(Default)]
struct Shared {
    state: Mutex<State>,
    stop: AtomicBool,
}

impl Shared {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn stopped(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    /// 停止まで接続を持ったまま黙る。
    fn hold(&self) {
        while !self.stopped() {
            thread::sleep(IDLE);
        }
    }

    fn record(&self, url: String, destination: Ipv4Addr) {
        self.state().contacts.push((url, IpAddr::V4(destination)));
    }

    /// `host` の URL のどれかに `Denied` が注入されていれば、台本より先に内向きを答える。
    fn resolve(&self, host: &str, kind: RecordType) -> Vec<IpAddr> {
        let mut state = self.state();
        let denied = state.outcomes.iter().any(|(url, outcome)| {
            host_of(url) == Some(host) && *outcome == OutboundOutcome::Fail(OutboundError::Denied)
        });
        let answer = if denied {
            vec![IpAddr::V4(INNER)]
        } else {
            match state.lookups.get_mut(host) {
                Some(lookups) => {
                    let nth = match kind {
                        RecordType::A => &mut lookups.a,
                        RecordType::Aaaa => &mut lookups.aaaa,
                    };
                    let entry = lookups.answers.get(*nth).or(lookups.answers.last());
                    *nth += 1;
                    entry.cloned().unwrap_or_default()
                }
                None => vec![IpAddr::V4(DEFAULT)],
            }
        };
        answer
            .into_iter()
            .filter(|address| address.is_ipv4() == (kind == RecordType::A))
            .collect()
    }

    /// `host` への接続を、要求を読む前に失敗させる注入と、その URL。
    fn handshake_failure(&self, host: &str) -> Option<(String, OutboundError)> {
        self.state()
            .outcomes
            .iter()
            .find_map(|(url, outcome)| match outcome {
                OutboundOutcome::Fail(
                    error @ (OutboundError::Tls
                    | OutboundError::Timeout
                    | OutboundError::Unavailable),
                ) if host_of(url) == Some(host) => Some((url.clone(), *error)),
                _ => None,
            })
    }
}

fn host_of(url: &str) -> Option<&str> {
    let rest = url.strip_prefix("https://")?;
    rest.split(['/', '?']).next()
}

/// 停止の合図まで読みを続けるソケット。
struct Stoppable<'a> {
    socket: TcpStream,
    shared: &'a Shared,
}

impl Read for Stoppable<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            match self.socket.read(buf) {
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) && !self.shared.stopped() => {}
                other => return other,
            }
        }
    }
}

impl Write for Stoppable<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.socket.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

struct Request {
    method: String,
    url: String,
    /// `Host`・`Connection`・`Content-Length` を除いたヘッダ行。
    headers: Vec<String>,
    body: Vec<u8>,
}

/// 要求を 1 つ読む。`None` は相手が閉じたか、形が違う。
fn read_request(source: &mut impl Read) -> io::Result<Option<Request>> {
    let mut received = Vec::new();
    let mut byte = [0u8; 1];
    while !received.ends_with(b"\r\n\r\n") {
        if source.read(&mut byte)? == 0 {
            return Ok(None);
        }
        received.push(byte[0]);
    }
    let Ok(head) = std::str::from_utf8(&received) else {
        return Ok(None);
    };
    let mut lines = head.split("\r\n").filter(|line| !line.is_empty());
    let mut first = lines.next().unwrap_or_default().split(' ');
    let (Some(method), Some(path)) = (first.next(), first.next()) else {
        return Ok(None);
    };
    let (mut host, mut length, mut headers) = ("", 0, Vec::new());
    for line in lines {
        let (name, value) = line.split_once(':').unwrap_or((line, ""));
        if name.eq_ignore_ascii_case("host") {
            host = value.trim();
        } else if name.eq_ignore_ascii_case("content-length") {
            length = value.trim().parse().unwrap_or(0);
        } else if !name.eq_ignore_ascii_case("connection") {
            headers.push(line.to_owned());
        }
    }
    let mut body = vec![0; length];
    source.read_exact(&mut body)?;
    Ok(Some(Request {
        method: method.to_owned(),
        url: format!("https://{host}{path}"),
        headers,
        body,
    }))
}

fn response(status: u16, headers: &[String], body: &[u8]) -> Vec<u8> {
    let mut message = format!("HTTP/1.1 {status} X\r\n");
    for header in headers {
        message.push_str(header);
        message.push_str("\r\n");
    }
    message.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    let mut message = message.into_bytes();
    message.extend_from_slice(body);
    message
}

/// 公開の宛先の受け口の 1 接続。相手が閉じるか、応答できない注入まで要求を読む。
fn serve(socket: TcpStream, destination: Ipv4Addr, shared: &Shared) -> io::Result<()> {
    socket.set_nodelay(true)?;
    socket.set_read_timeout(Some(IDLE))?;
    let mut socket = Stoppable { socket, shared };
    let mut acceptor = Acceptor::default();
    let accepted = loop {
        if acceptor.read_tls(&mut socket)? == 0 {
            return Ok(());
        }
        if let Some(accepted) = acceptor.accept().map_err(|_| io::ErrorKind::InvalidData)? {
            break accepted;
        }
    };
    let host = accepted
        .client_hello()
        .server_name()
        .unwrap_or_default()
        .to_owned();
    let failure = shared.handshake_failure(&host);
    if let Some((url, error)) = &failure {
        shared.record(url.clone(), destination);
        match error {
            OutboundError::Timeout => {
                shared.hold();
                return Ok(());
            }
            OutboundError::Unavailable => return Ok(()),
            // 別の CA の証明書で握手を進め、client に拒ませる。
            _ => {}
        }
    }
    let config = shared.state().certificates.get(&host).cloned();
    let Some(config) = config else {
        return Ok(());
    };
    let mut connection: ServerConnection = accepted
        .into_connection(config)
        .map_err(|_| io::ErrorKind::InvalidData)?;
    while connection.is_handshaking() {
        connection.complete_io(&mut socket)?;
    }
    if failure.is_some() {
        return Ok(());
    }
    let mut secured = Stream::new(&mut connection, &mut socket);
    while let Some(request) = read_request(&mut secured)? {
        // 別の宛先の接続に載った要求には答えない（接続の取り違えを client の失敗にする）。
        if host_of(&request.url) != Some(host.as_str()) {
            return Ok(());
        }
        let outcome = shared.state().outcomes.get(&request.url).copied();
        shared.record(request.url, destination);
        let message = match outcome {
            Some(OutboundOutcome::Respond { status, location }) => {
                let headers: Vec<String> = location
                    .map(|value| format!("location: {value}"))
                    .into_iter()
                    .collect();
                response(status, &headers, b"")
            }
            Some(OutboundOutcome::Echo) => {
                let status = if request.method == "POST" { 201 } else { 200 };
                response(status, &request.headers, &request.body)
            }
            Some(OutboundOutcome::Fail(OutboundError::InvalidResponse)) => {
                b"not http\r\n\r\n".to_vec()
            }
            Some(OutboundOutcome::NoResponse) => {
                shared.hold();
                return Ok(());
            }
            _ => return Ok(()),
        };
        secured.write_all(&message)?;
        secured.flush()?;
    }
    Ok(())
}

/// 待ち受ける 1 つの受け口。`Drop` で全ての接続を止める。
struct Listener {
    address: SocketAddr,
    shared: Arc<Shared>,
    accept: Option<JoinHandle<()>>,
}

impl Listener {
    fn start(destination: Ipv4Addr, shared: &Arc<Shared>) -> io::Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        listener.set_nonblocking(true)?;
        let address = listener.local_addr()?;
        let own = Arc::clone(shared);
        let accept = thread::spawn(move || {
            let mut handlers = Vec::new();
            while !own.stopped() {
                let Ok((socket, _)) = listener.accept() else {
                    thread::sleep(IDLE);
                    continue;
                };
                if destination == INNER {
                    own.record("inner-destination".to_owned(), destination);
                    continue;
                }
                let shared = Arc::clone(&own);
                handlers.push(thread::spawn(move || {
                    if socket.set_nonblocking(false).is_ok() {
                        // 相手が先に閉じるのは試験の範囲なので、失敗は捨てる。
                        let _ = serve(socket, destination, &shared);
                    }
                }));
            }
            for handler in handlers {
                let _ = handler.join();
            }
        });
        Ok(Self {
            address,
            shared: Arc::clone(shared),
            accept: Some(accept),
        })
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        if let Some(accept) = self.accept.take() {
            let _ = accept.join();
        }
    }
}

/// 契約テストに流す対象と、その網の代役。鍵を持つので `Debug` を付けない。
pub(crate) struct PortOutbound {
    // 受け口より先に落とし、client の接続を閉じる。
    client: RawPluginOutboundClient,
    ca: TestCa,
    rogue: TestCa,
    shared: Arc<Shared>,
    _listeners: Vec<Listener>,
    _dns: MockDns,
}

impl PortOutbound {
    /// CA・DNS・受け口を作る。失敗は試験を止める。
    pub(crate) fn start() -> Self {
        let ca = TestCa::generate("port contract ca").expect("ca");
        let rogue = TestCa::generate("untrusted ca").expect("ca");
        let shared = Arc::new(Shared::default());
        let source = Arc::clone(&shared);
        let dns =
            MockDns::start_by_name(move |host, kind| source.resolve(host, kind)).expect("dns");
        let base = OutboundSettings::new(vec![ca.der().to_vec()]).with_time_limit(TIME_LIMIT);
        let mut settings = PluginOutboundSettings::new(base, dns.address());
        let mut listeners = Vec::new();
        for destination in PUBLIC.into_iter().chain([INNER]) {
            let listener = Listener::start(destination, &shared).expect("listener");
            settings = settings.with_route(
                SocketAddr::new(IpAddr::V4(destination), PORT),
                listener.address,
            );
            listeners.push(listener);
        }
        Self {
            client: RawPluginOutboundClient::new(&settings).expect("client"),
            ca,
            rogue,
            shared,
            _listeners: listeners,
            _dns: dns,
        }
    }

    fn server_config(&self, ca: &TestCa, host: &str) -> Result<Arc<ServerConfig>, ProbeFailed> {
        let (certificate, key) = ca.issue(host).map_err(|_| ProbeFailed)?;
        let config = ServerConfig::builder_with_provider(super::ring_provider())
            .with_safe_default_protocol_versions()
            .map_err(|_| ProbeFailed)?
            .with_no_client_auth()
            .with_single_cert(vec![certificate], key)
            .map_err(|_| ProbeFailed)?;
        Ok(Arc::new(config))
    }
}

impl OutboundHttp for PortOutbound {
    async fn send(&self, req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        self.client.send(req).await
    }
}

impl OutboundHttpProbe for PortOutbound {
    async fn script_resolutions(
        &self,
        url: &str,
        answers: Vec<Vec<IpAddr>>,
    ) -> Result<(), ProbeFailed> {
        let host = host_of(url).ok_or(ProbeFailed)?.to_owned();
        let lookups = Lookups {
            answers,
            ..Lookups::default()
        };
        self.shared.state().lookups.insert(host, lookups);
        Ok(())
    }

    async fn inject(&self, url: &str, outcome: OutboundOutcome) -> Result<(), ProbeFailed> {
        let host = host_of(url).ok_or(ProbeFailed)?;
        let ca = match outcome {
            OutboundOutcome::Fail(OutboundError::Tls) => &self.rogue,
            _ => &self.ca,
        };
        let config = self.server_config(ca, host)?;
        let mut state = self.shared.state();
        state.certificates.insert(host.to_owned(), config);
        state.outcomes.insert(url.to_owned(), outcome);
        Ok(())
    }

    async fn contacts(&self) -> Result<Vec<(String, IpAddr)>, ProbeFailed> {
        Ok(self.shared.state().contacts.clone())
    }

    fn wait_limit(&self) -> impl Future<Output = ()> + Send {
        let until = Instant::now() + WAIT_LIMIT;
        std::future::poll_fn(move |cx| {
            if Instant::now() >= until {
                return Poll::Ready(());
            }
            cx.waker().wake_by_ref();
            Poll::Pending
        })
    }
}

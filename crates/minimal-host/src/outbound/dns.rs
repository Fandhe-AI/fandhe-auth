//! 名前解決の問い合わせ（A・AAAA）と、UDP の模擬 DNS（`127.0.0.1`）。試験に要る最小の形だけ。
//!
//! OS の名前解決を使わず、指定された宛先にだけ問い合わせる。CNAME は扱わない。
//! 応答は ID・質問・応答コード・長さを確かめ、不正なら `Unavailable`（`SECR-23`: 中身は持たない）。

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use fandhe_auth_core::outbound_http::OutboundError;
use ring::rand::{SecureRandom, SystemRandom};

const HEADER: usize = 12;
const CLASS_IN: u16 = 1;
/// UDP の DNS の応答の上限。超える分は切れて、不正な応答になる。
const MAX_MESSAGE: usize = 512;
const IDLE: Duration = Duration::from_millis(5);

/// 問い合わせる型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RecordType {
    A,
    Aaaa,
}

impl RecordType {
    fn code(self) -> u16 {
        match self {
            Self::A => 1,
            Self::Aaaa => 28,
        }
    }
}

fn query(id: u16, host: &str, kind: RecordType) -> Option<Vec<u8>> {
    let mut message = Vec::with_capacity(HEADER + host.len() + 6);
    message.extend_from_slice(&id.to_be_bytes());
    // 再帰を求め、質問は 1 件。
    message.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in host.split('.') {
        let length = u8::try_from(label.len()).ok()?;
        if length == 0 || length > 63 {
            return None;
        }
        message.push(length);
        message.extend_from_slice(label.as_bytes());
    }
    message.push(0);
    message.extend_from_slice(&kind.code().to_be_bytes());
    message.extend_from_slice(&CLASS_IN.to_be_bytes());
    (message.len() <= HEADER + 255 + 4).then_some(message)
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    let pair = bytes.get(at..at.checked_add(2)?)?;
    Some(u16::from_be_bytes(pair.try_into().ok()?))
}

/// `at` の名前を読み飛ばし、次の位置を返す。圧縮の指し先はたどらない。
fn name_end(message: &[u8], mut at: usize) -> Option<usize> {
    loop {
        let length = usize::from(*message.get(at)?);
        match length {
            0 => return Some(at + 1),
            1..=63 => at += 1 + length,
            0xc0.. => return message.get(at + 1).map(|_| at + 2),
            _ => return None,
        }
    }
}

/// `request` への応答からアドレスを取り出す。回答 0 件は空の一覧。
pub(super) fn parse_response(
    request: &[u8],
    response: &[u8],
    kind: RecordType,
) -> Option<Vec<IpAddr>> {
    if response.get(..2)? != request.get(..2)? {
        return None;
    }
    let flags = u16_at(response, 2)?;
    // 応答で、標準の問い合わせで、切れておらず、誤りが無い。
    if flags & 0x8000 == 0 || flags & 0x7a0f != 0 || u16_at(response, 4)? != 1 {
        return None;
    }
    let question = request.get(HEADER..)?;
    let mut at = HEADER + question.len();
    if response.get(HEADER..at)? != question {
        return None;
    }
    let mut addresses = Vec::new();
    for _ in 0..u16_at(response, 6)? {
        at = name_end(response, at)?;
        let (code, class) = (u16_at(response, at)?, u16_at(response, at + 2)?);
        let length = usize::from(u16_at(response, at + 8)?);
        let data = response.get(at + 10..at + 10 + length)?;
        if code != kind.code() || class != CLASS_IN {
            return None;
        }
        addresses.push(match kind {
            RecordType::A => IpAddr::from(<[u8; 4]>::try_from(data).ok()?),
            RecordType::Aaaa => IpAddr::from(<[u8; 16]>::try_from(data).ok()?),
        });
        at += 10 + length;
    }
    Some(addresses)
}

/// `server` に 1 回だけ問い合わせる。再送しない。
pub(super) fn lookup(
    server: SocketAddr,
    host: &str,
    kind: RecordType,
    deadline: Instant,
) -> Result<Vec<IpAddr>, OutboundError> {
    let mut id = [0u8; 2];
    SystemRandom::new()
        .fill(&mut id)
        .map_err(|_| OutboundError::Unavailable)?;
    let request = query(u16::from_be_bytes(id), host, kind).ok_or(OutboundError::Denied)?;
    let left = deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or(OutboundError::Timeout)?;
    let fail = |error: io::Error| match error.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => OutboundError::Timeout,
        _ => OutboundError::Unavailable,
    };
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).map_err(fail)?;
    socket.connect(server).map_err(fail)?;
    socket.set_read_timeout(Some(left)).map_err(fail)?;
    socket.send(&request).map_err(fail)?;
    let mut response = [0u8; MAX_MESSAGE];
    let count = socket.recv(&mut response).map_err(fail)?;
    response
        .get(..count)
        .and_then(|response| parse_response(&request, response, kind))
        .ok_or(OutboundError::Unavailable)
}

/// 型ごとの答えの台本。n 回目の問い合わせに n 番目を返し、尽きたら最後を繰り返す。空は回答 0 件。
#[derive(Debug, Clone, Default)]
pub(super) struct Script {
    pub(super) a: Vec<Vec<Ipv4Addr>>,
    pub(super) aaaa: Vec<Vec<Ipv6Addr>>,
}

impl Script {
    fn answer(&self, kind: RecordType, nth: usize) -> Vec<IpAddr> {
        match kind {
            RecordType::A => {
                let entry = self.a.get(nth).or(self.a.last());
                entry.map_or_else(Vec::new, |all| {
                    all.iter().copied().map(IpAddr::V4).collect()
                })
            }
            RecordType::Aaaa => {
                let entry = self.aaaa.get(nth).or(self.aaaa.last());
                entry.map_or_else(Vec::new, |all| {
                    all.iter().copied().map(IpAddr::V6).collect()
                })
            }
        }
    }
}

#[derive(Default)]
struct State {
    a: AtomicUsize,
    aaaa: AtomicUsize,
    stop: AtomicBool,
}

/// 動いている模擬 DNS。`Drop` で止まる。
pub(super) struct MockDns {
    address: SocketAddr,
    state: Arc<State>,
    worker: Option<JoinHandle<()>>,
}

impl MockDns {
    /// 名前は見ず、型だけで台本のとおりに答える。
    pub(super) fn start(script: Script) -> io::Result<Self> {
        Self::spawn(move |_, kind, nth| script.answer(kind, nth))
    }

    /// 問い合わせの名前ごとに `source` が答える。
    #[cfg(test)]
    pub(super) fn start_by_name(
        source: impl Fn(&str, RecordType) -> Vec<IpAddr> + Send + 'static,
    ) -> io::Result<Self> {
        Self::spawn(move |name, kind, _| source(name, kind))
    }

    fn spawn(
        source: impl Fn(&str, RecordType, usize) -> Vec<IpAddr> + Send + 'static,
    ) -> io::Result<Self> {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        socket.set_read_timeout(Some(IDLE))?;
        let address = socket.local_addr()?;
        let state = Arc::new(State::default());
        let shared = Arc::clone(&state);
        let worker = thread::spawn(move || {
            let mut request = [0u8; MAX_MESSAGE];
            while !shared.stop.load(Ordering::SeqCst) {
                let Ok((count, from)) = socket.recv_from(&mut request) else {
                    continue;
                };
                if let Some(response) = answer(&request[..count], &source, &shared) {
                    // 相手が先に閉じるのは試験の範囲なので、失敗は捨てる。
                    let _ = socket.send_to(&response, from);
                }
            }
        });
        Ok(Self {
            address,
            state,
            worker: Some(worker),
        })
    }

    pub(super) fn address(&self) -> SocketAddr {
        self.address
    }

    /// 受けた問い合わせの件数（A, AAAA）。
    #[cfg(test)]
    pub(super) fn queries(&self) -> (usize, usize) {
        (
            self.state.a.load(Ordering::SeqCst),
            self.state.aaaa.load(Ordering::SeqCst),
        )
    }
}

impl Drop for MockDns {
    fn drop(&mut self) {
        self.state.stop.store(true, Ordering::SeqCst);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// 質問の名前を、点で区切った形にする。
fn question_name(question: &[u8]) -> Option<String> {
    let mut labels = Vec::new();
    let mut at = 0;
    loop {
        let length = usize::from(*question.get(at)?);
        if length == 0 {
            return Some(labels.join("."));
        }
        labels.push(std::str::from_utf8(question.get(at + 1..at + 1 + length)?).ok()?);
        at += 1 + length;
    }
}

fn answer(
    request: &[u8],
    source: &impl Fn(&str, RecordType, usize) -> Vec<IpAddr>,
    state: &State,
) -> Option<Vec<u8>> {
    let question_end = name_end(request, HEADER)? + 4;
    let question = request.get(HEADER..question_end)?;
    let code = u16_at(request, question_end - 4)?;
    let (kind, count) = if code == RecordType::A.code() {
        (RecordType::A, &state.a)
    } else if code == RecordType::Aaaa.code() {
        (RecordType::Aaaa, &state.aaaa)
    } else {
        return None;
    };
    let nth = count.fetch_add(1, Ordering::SeqCst);
    let data: Vec<Vec<u8>> = source(&question_name(question)?, kind, nth)
        .into_iter()
        .map(|address| match address {
            IpAddr::V4(a) => a.octets().to_vec(),
            IpAddr::V6(a) => a.octets().to_vec(),
        })
        .collect();
    let mut response = request.get(..2)?.to_vec();
    response.extend_from_slice(&[0x81, 0x80, 0, 1]);
    response.extend_from_slice(&u16::try_from(data.len()).ok()?.to_be_bytes());
    response.extend_from_slice(&[0, 0, 0, 0]);
    response.extend_from_slice(question);
    for record in data {
        // 名前は質問を指し、TTL は 0。
        response.extend_from_slice(&[0xc0, 0x0c]);
        response.extend_from_slice(&code.to_be_bytes());
        response.extend_from_slice(&CLASS_IN.to_be_bytes());
        response.extend_from_slice(&[0, 0, 0, 0]);
        response.extend_from_slice(&u16::try_from(record.len()).ok()?.to_be_bytes());
        response.extend_from_slice(&record);
    }
    Some(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(request: &[u8], kind: RecordType) -> Vec<u8> {
        let address = Ipv4Addr::new(11, 0, 0, 1);
        let script = Script {
            a: vec![vec![address]],
            aaaa: vec![vec![address.to_ipv6_mapped()]],
        };
        let state = State::default();
        let source = move |_: &str, kind, nth| script.answer(kind, nth);
        let response = answer(request, &source, &state).expect("answer");
        assert!(parse_response(request, &response, kind).is_some());
        response
    }

    #[test]
    fn broken_responses_are_rejected_without_reading_out_of_bounds() {
        for kind in [RecordType::A, RecordType::Aaaa] {
            let request = query(7, "peer.test", kind).expect("query");
            let good = response(&request, kind);
            for length in 0..good.len() {
                assert_eq!(parse_response(&request, &good[..length], kind), None);
            }
            // ID・応答の印・切れた印・応答コード・質問の件数・質問の名前・回答の型。
            let answer_type = request.len() + 3;
            for (at, value) in [
                (1, 8),
                (2, 0x01),
                (2, 0x83),
                (3, 0x83),
                (5, 2),
                (13, b'x'),
                (answer_type, 5),
            ] {
                let mut bad = good.clone();
                bad[at] = value;
                assert_eq!(parse_response(&request, &bad, kind), None, "byte {at}");
            }
        }
    }

    #[test]
    fn names_with_bad_labels_are_not_queried() {
        // 最後の値は、ラベルは全て正しく、全長だけが上限を超える。
        let too_long = ["abcdefgh"; 32].join(".");
        for host in ["", "a..b", &"a".repeat(64), &too_long] {
            assert_eq!(query(1, host, RecordType::A), None);
        }
    }
}

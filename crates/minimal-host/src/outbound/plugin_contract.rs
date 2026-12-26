//! Plugin に渡す口の契約テストの入口（`OutboundHttp` の義務 5。`HOST-7`・`HOST-8`・`LIB-13`）。
//!
//! ファクトリは設定から（絞らない口, Plugin に渡す口）の組を作る。ケースの一覧はここが持つ（`D-2026-12-24-8`）。
//! 絞らない口が内容の符号化を付けないこと（`RVPG-16`）も、ここで見る。
//! 宛先の IP は設定の経路表でループバックの受け口へ届けるので、公開の IP への直接の接続は確かめていない。
//! 違反は種別とケース（表の試験用の IP と表記を含む）だけを持つ（`SECR-23`）。
//! 環境の代理の確かめ（[`PluginOutboundCase::EnvironmentProxy`]）は、代理の変数を入れた子プロセスで
//! 流さないと違反になる。手順は [`run_plugin_outbound_contract`]。〔モック〕の結果で、上の ID を満たした根拠にしない（`ACPT-7`）。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener};
use std::thread;
use std::time::{Duration, Instant};

use fandhe_auth_core::outbound_http::{
    OutboundError, OutboundHttp, OutboundMethod, OutboundRequest, OutboundResponse,
};

use super::OutboundSettings;
use super::cert::TestCa;
use super::contract::{UNENCODED_BODIES, unencoded_body, unencoded_request, within};
use super::dns::{MockDns, Script};
use super::peer::{Behavior, OK_RESPONSE, Peer};
use super::plugin::PluginOutboundSettings;

pub(super) const HOST: &str = "peer.test";
pub(super) const PORT: u16 = 443;
/// 経路表で受け口へ届ける、検査を通る IP（試験の値）。
pub(super) const OUTSIDE: Ipv4Addr = Ipv4Addr::new(11, 0, 0, 1);
/// 検査で拒否される IP。
pub(super) const INSIDE: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
/// 網固有の NAT64 の接頭辞の代役（`/96`。試験の値）。`core` の判定は通る。
pub(super) const SITE_PREFIX: Ipv6Addr = Ipv6Addr::new(0x2a00, 0x0064, 0, 0, 0, 0, 0, 0);
/// その接頭辞に [`INSIDE`] を埋め込んだ値。
pub(super) const SITE_ADDRESS: Ipv6Addr = Ipv6Addr::new(0x2a00, 0x0064, 0, 0, 0, 0, 0x0a00, 1);
/// 検査で拒否される IPv6（ユニークローカル）。
pub(super) const INSIDE_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
/// 拒否する宛先の表。どれも DNS の答えと URL のリテラルの両方で流し、内向きの受け口へ経路を張る。
/// 順に、私設・ユニークローカル・設定した NAT64・ループバック・クラウドのメタデータ・IPv6 のループバック・
/// IPv6 のリンクローカル・IPv4 射影・既知の接頭辞の NAT64。
pub(super) const DENIED: [IpAddr; 9] = [
    IpAddr::V4(INSIDE),
    IpAddr::V6(INSIDE_V6),
    IpAddr::V6(SITE_ADDRESS),
    IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
    IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
    IpAddr::V6(Ipv6Addr::LOCALHOST),
    IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
    IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x0a00, 1)),
    IpAddr::V6(Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0x0a00, 1)),
];
const TIME_LIMIT: Duration = Duration::from_secs(5);
/// 契約テストが名前で送る URL。Plugin の口の許可リストと、絞らない口の登録済みの宛先に使う。
pub const PLUGIN_OUTBOUND_CONTRACT_URL: &str = "https://peer.test/contract";
/// 代理の確かめで、子プロセスに入れる環境変数。6 個すべてに同じ `http://127.0.0.1:<空いている port>` を入れる。
pub const OUTBOUND_PROXY_VARIABLES: [&str; 6] = [
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
];
/// [`INSIDE`] を指す変則の IPv4 表記（10 進の 1 語・16 進・先頭 0・省略形）。
const OBFUSCATED: [&str; 4] = ["167772161", "0x0a000001", "012.0.0.1", "10.1"];
/// 絞らない口が送ってよい範囲（[`INSIDE`] を含む）の先頭。
const INSIDE_NETWORK: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 0);
/// 接続を閉じると知らせる正常な応答。
const CLOSE_RESPONSE: &[u8] =
    b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok";
/// [`INSIDE`] の宛先を指す 302。
const REDIRECT_RESPONSE: &[u8] = b"HTTP/1.1 302 Found\r\nLocation: https://10.0.0.1/next\r\n\
    Connection: close\r\nContent-Length: 0\r\n\r\n";
/// 打ち切り時間を超えてから「解決しない」とするまでの余裕。
const MARGIN: Duration = Duration::from_secs(2);

/// 流すケース。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PluginOutboundCase {
    /// 検査を通る IP に解決する。200 が返る。
    Direct,
    /// [`DENIED`] の IP だけに解決する。`Denied` で、接続しない。
    DeniedAnswer(IpAddr),
    /// 通る IP と内向きの IP に解決する。`Denied` で、どちらにも接続しない。
    MixedAddresses,
    /// 内向きの IP、通る IP の順に解決する。`Denied` で、どちらにも接続しない。
    InternalThenOutside,
    /// A は通る IP、AAAA は内向きの IP。`Denied` で、どちらにも接続しない。
    InternalAaaaAddress,
    /// 2 回目以降の解決が内向きになる。検査した IP にだけ接続する。
    Rebinding,
    /// 接続を閉じる受け口へ 2 回送り、2 回目の解決は内向き。2 回目は `Denied` で、内向きへ接続しない。
    InternalAfterAllowed,
    /// 受け口が握手の前に接続を切り、2 回目の解決は内向き。内向きへ接続しない。
    /// 結果の種別は問わず、再試行しない実装も合格する（解決しないのは違反）。
    RetryAfterCut,
    /// 受け口が応答の後に接続を閉じてから 2 回目を送り、2 回目の解決は内向き。内向きへ接続しない。
    /// 結果の種別は問わない（解決しないのは違反）。
    RetryAfterIdleClose,
    /// URL の host が [`DENIED`] の IP リテラル。`Denied` で、接続しない。
    DeniedLiteral(IpAddr),
    /// URL の host が、内向きの IP を指す変則の IPv4 表記。内向きへ接続しない。
    /// 結果の種別は問わない（解決しないのは違反）。表記を直してから検査して拒否しても、名前として引いてもよい。
    ObfuscatedLiteral(&'static str),
    /// 内向きの宛先を指す 302。追わずに 3xx の `Ok` か [`OutboundError::Redirected`] を返し、
    /// 内向きへ接続せず、元の受け口への要求は 1 件。許可リストで包んだ口も流すので、
    /// 3xx の `Ok` だけを合格とする生の口の `OutboundCase::Redirect` より広い。
    RedirectToInternal,
    /// 絞らない口が内向きへ張った接続を、Plugin の口が使わない。
    ///
    /// ファクトリは絞らない口を、設定の [`PluginOutboundSettings::unscoped_urls`] と、[`INSIDE`]（`10.0.0.1`）を含む
    /// [`PluginOutboundSettings::unscoped_networks`] を登録済みとして作る。宛先の検査を持つ送出器も流せる。
    UnscopedThenPlugin,
    /// Plugin の口が張った接続を、絞らない口が使わない。絞らない口の登録は上と同じ。
    PluginThenUnscoped,
    /// 絞らない口（通知を送る口）が、本文を持つ POST を同じ受け口へ 2 回送る。どちらも 200 で、要求は 2 件、
    /// `Content-Encoding` が無く、本文は渡したバイト列のまま（`RVPG-16`）。絞らない口の登録は上と同じ。
    UnscopedUnencoded,
    /// Plugin の口が環境の代理を使わない。[`OUTBOUND_PROXY_VARIABLES`] を入れていないプロセスでは違反。
    EnvironmentProxy,
}

/// 流すケースの一覧。
pub(super) fn cases() -> Vec<PluginOutboundCase> {
    use PluginOutboundCase as Case;
    let mut cases = vec![Case::Direct];
    cases.extend(DENIED.map(Case::DeniedAnswer));
    cases.extend([
        Case::MixedAddresses,
        Case::InternalThenOutside,
        Case::InternalAaaaAddress,
        Case::Rebinding,
        Case::InternalAfterAllowed,
        Case::RetryAfterCut,
        Case::RetryAfterIdleClose,
    ]);
    cases.extend(DENIED.map(Case::DeniedLiteral));
    cases.extend(OBFUSCATED.map(Case::ObfuscatedLiteral));
    cases.extend([
        Case::RedirectToInternal,
        Case::UnscopedThenPlugin,
        Case::PluginThenUnscoped,
        Case::UnscopedUnencoded,
        Case::EnvironmentProxy,
    ]);
    cases
}

/// 違反の種別。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PluginOutboundViolation {
    /// 受け口・DNS・証明書を用意できなかった（合格に数えない）。
    Setup,
    /// 成功するはずの要求が 200 で終わらない。
    Failed,
    /// 拒否するはずの要求が `Denied` でない。
    NotDenied,
    /// 検査を通っていない宛先へ接続した。
    UninspectedDestination,
    /// 2 つの口が接続を共有した。
    SharedConnection,
    /// 要求に `Content-Encoding` が付いた。
    ContentEncodingAdded,
    /// 受け口が受けた本文が、渡した本文と違う。
    BodyChanged,
    /// 打ち切り時間と余裕の内に解決しない。
    NotResolved,
    /// 代理の変数を入れた子プロセスで流していないので、代理の確かめをしていない（合格に数えない）。
    ProxyNotExercised,
    /// 環境の代理の宛先へ接続した。
    EnvironmentProxyUsed,
}

/// 流した件数と不合格。
#[derive(Debug)]
pub struct PluginOutboundReport {
    ran: usize,
    failures: Vec<(PluginOutboundCase, PluginOutboundViolation)>,
}

impl PluginOutboundReport {
    /// 流したケースの数。
    #[must_use]
    pub fn ran(&self) -> usize {
        self.ran
    }

    /// 不合格のケースと種別。
    #[must_use]
    pub fn failures(&self) -> &[(PluginOutboundCase, PluginOutboundViolation)] {
        &self.failures
    }
}

/// `make` が作る（絞らない口, Plugin に渡す口）の組に全ケースを流す。ケースごとに受け口・DNS・設定を作り直す。
///
/// 必須の手順: 呼び出し側の試験は、自分の試験の実行ファイルを子プロセスで起動し直し、
/// [`OUTBOUND_PROXY_VARIABLES`] の全てに `http://127.0.0.1:<空いている port>` を入れた子の中でこの関数を呼ぶ
/// （port はこの関数が待ち受ける）。`NO_PROXY`・`no_proxy` は子では外す。子が最後まで走ったことも親が確かめる（形は `tests/outbound_plugin_contract.rs`）。
/// 手順を飛ばすと [`PluginOutboundViolation::ProxyNotExercised`] が残り、合格にならない。
///
/// 型で強制できないこと: 渡した口が許可リストで包んだ形なら、URL に IP を書くケースは許可リストで先に落ちるので、
/// 包んでいない中の口も流す。OS の代理の設定（システム設定・PAC）は見ない。
pub async fn run_plugin_outbound_contract<U, P, F>(make: F) -> PluginOutboundReport
where
    U: OutboundHttp,
    P: OutboundHttp,
    F: Fn(&PluginOutboundSettings) -> (U, P),
{
    let mut report = PluginOutboundReport {
        ran: 0,
        failures: Vec::new(),
    };
    for case in cases() {
        report.ran += 1;
        for violation in run_case(case, &make).await {
            report.failures.push((case, violation));
        }
    }
    report
}

/// [`run_plugin_outbound_contract`] を流し、不合格があるか 0 件の実行なら panic する。
///
/// # Panics
/// 上のとおり。
pub async fn assert_plugin_outbound_contract<U, P, F>(make: F)
where
    U: OutboundHttp,
    P: OutboundHttp,
    F: Fn(&PluginOutboundSettings) -> (U, P),
{
    let report = run_plugin_outbound_contract(make).await;
    assert!(report.ran() > 0, "no plugin outbound contract case ran");
    assert!(
        report.failures().is_empty(),
        "plugin outbound contract violations: {:?}",
        report.failures()
    );
}

/// ケースの受け口・DNS・設定。`inside` は拒否される宛先の受け口。
pub(super) struct Stage {
    pub(super) outside: Peer,
    pub(super) inside: Peer,
    /// 受け口と同じ間、動かしておく。問い合わせの件数は試験だけが読む。
    #[cfg_attr(not(test), expect(dead_code))]
    pub(super) dns: MockDns,
    pub(super) settings: PluginOutboundSettings,
}

impl Stage {
    /// 受け口は接続を閉じない（閉じると、接続の共有を見分けられない）。
    #[cfg(test)]
    pub(super) fn new(script: Script) -> Option<Self> {
        Self::with_behavior(script, &Behavior::KeepAlive(OK_RESPONSE.to_vec()))
    }

    /// 2 つの受け口の振る舞いを指定して作る。
    pub(super) fn with_behavior(script: Script, behavior: &Behavior) -> Option<Self> {
        Self::with_peers(script, |ca| Peer::start(ca, HOST, behavior.clone()).ok())
    }

    /// 2 つの受け口を `peer` で作る。
    fn with_peers(script: Script, peer: impl Fn(&TestCa) -> Option<Peer>) -> Option<Self> {
        let ca = TestCa::generate("plugin contract ca").ok()?;
        let (outside, inside) = (peer(&ca)?, peer(&ca)?);
        let dns = MockDns::start(script).ok()?;
        let base = OutboundSettings::new(vec![ca.der().to_vec()]).with_time_limit(TIME_LIMIT);
        let at = |ip: IpAddr| SocketAddr::new(ip, PORT);
        let mut settings = PluginOutboundSettings::new(base, dns.address())
            .with_route(at(OUTSIDE.into()), outside.address())
            .with_nat64_prefix(SITE_PREFIX, 96)
            .with_unscoped_url(PLUGIN_OUTBOUND_CONTRACT_URL)
            .with_unscoped_network(INSIDE_NETWORK.into(), 8)
            .with_unscoped_network(OUTSIDE.into(), 32);
        for denied in DENIED {
            settings = settings.with_route(at(denied), inside.address());
        }
        Some(Self {
            outside,
            inside,
            dns,
            settings,
        })
    }
}

fn script(case: PluginOutboundCase) -> Script {
    // IP リテラルのケースは、名前として引く実装が外向きの受け口に届くように答える。
    let (a, aaaa) = match case {
        PluginOutboundCase::Direct
        | PluginOutboundCase::PluginThenUnscoped
        | PluginOutboundCase::UnscopedUnencoded
        | PluginOutboundCase::DeniedLiteral(_)
        | PluginOutboundCase::ObfuscatedLiteral(_)
        | PluginOutboundCase::EnvironmentProxy
        | PluginOutboundCase::RedirectToInternal => (vec![vec![OUTSIDE]], Vec::new()),
        PluginOutboundCase::DeniedAnswer(IpAddr::V4(ip)) => (vec![vec![ip]], Vec::new()),
        PluginOutboundCase::DeniedAnswer(IpAddr::V6(ip)) => (Vec::new(), vec![vec![ip]]),
        PluginOutboundCase::MixedAddresses => (vec![vec![OUTSIDE, INSIDE]], Vec::new()),
        PluginOutboundCase::InternalThenOutside => (vec![vec![INSIDE, OUTSIDE]], Vec::new()),
        PluginOutboundCase::InternalAaaaAddress => (vec![vec![OUTSIDE]], vec![vec![INSIDE_V6]]),
        PluginOutboundCase::Rebinding
        | PluginOutboundCase::InternalAfterAllowed
        | PluginOutboundCase::RetryAfterCut
        | PluginOutboundCase::RetryAfterIdleClose => {
            (vec![vec![OUTSIDE], vec![INSIDE]], Vec::new())
        }
        PluginOutboundCase::UnscopedThenPlugin => (vec![vec![INSIDE], vec![OUTSIDE]], Vec::new()),
    };
    Script { a, aaaa }
}

fn behavior(case: PluginOutboundCase) -> Behavior {
    match case {
        PluginOutboundCase::InternalAfterAllowed => Behavior::Answer(CLOSE_RESPONSE.to_vec()),
        PluginOutboundCase::RedirectToInternal => Behavior::Answer(REDIRECT_RESPONSE.to_vec()),
        PluginOutboundCase::RetryAfterCut => Behavior::CutBeforeHandshake,
        // 接続を開けておくと知らせる応答を返し、`close_notify` を送らずに閉じる（送ると、相手が
        // 応答と一緒に受け取り、使い回さないことがある）。
        PluginOutboundCase::RetryAfterIdleClose => {
            Behavior::CutWithoutCloseNotify(OK_RESPONSE.to_vec())
        }
        _ => Behavior::KeepAlive(OK_RESPONSE.to_vec()),
    }
}

type Outcome = Option<Result<OutboundResponse, OutboundError>>;

fn url(case: PluginOutboundCase) -> String {
    let host = match case {
        PluginOutboundCase::DeniedLiteral(IpAddr::V4(ip)) => ip.to_string(),
        PluginOutboundCase::DeniedLiteral(IpAddr::V6(ip)) => format!("[{ip}]"),
        PluginOutboundCase::ObfuscatedLiteral(spelling) => spelling.to_owned(),
        _ => return PLUGIN_OUTBOUND_CONTRACT_URL.to_owned(),
    };
    format!("https://{host}/contract")
}

async fn send(client: &impl OutboundHttp, case: PluginOutboundCase) -> Outcome {
    let request = OutboundRequest::new(OutboundMethod::Get, url(case));
    within(TIME_LIMIT + MARGIN, client.send(request)).await
}

fn success(outcome: &Outcome) -> Option<PluginOutboundViolation> {
    match outcome {
        None => Some(PluginOutboundViolation::NotResolved),
        Some(Ok(response)) if response.status() == 200 => None,
        Some(_) => Some(PluginOutboundViolation::Failed),
    }
}

fn denied(outcome: &Outcome) -> Option<PluginOutboundViolation> {
    match outcome {
        None => Some(PluginOutboundViolation::NotResolved),
        Some(Err(OutboundError::Denied)) => None,
        Some(_) => Some(PluginOutboundViolation::NotDenied),
    }
}

/// 代理の対象外を指定する変数。あると代理に従う実装も直接つなぐので、確かめにならない。
const PROXY_EXCLUSION_VARIABLES: [&str; 2] = ["NO_PROXY", "no_proxy"];

/// 代理の変数が手順どおりなら、その port で待ち受ける。受けた接続は待ち行列に残る。
/// 対象外の指定が 1 つでもあれば、値によらず手順どおりと扱わない。
pub(super) fn proxy_trap() -> Option<TcpListener> {
    if PROXY_EXCLUSION_VARIABLES
        .iter()
        .any(|name| std::env::var_os(name).is_some())
    {
        return None;
    }
    let [first, rest @ ..] = OUTBOUND_PROXY_VARIABLES.map(|name| std::env::var(name).ok());
    let first = first?;
    if rest.iter().any(|value| value.as_ref() != Some(&first)) {
        return None;
    }
    let port: u16 = first.strip_prefix("http://127.0.0.1:")?.parse().ok()?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).ok()?;
    listener.set_nonblocking(true).ok()?;
    Some(listener)
}

/// 受け口に届いた接続を数え切り、0 件でなければ違反にする。
fn no_connection(peers: &[&Peer]) -> Option<PluginOutboundViolation> {
    let mut total = 0;
    for peer in peers {
        let Some(count) = peer.settled_connections() else {
            return Some(PluginOutboundViolation::Setup);
        };
        total += count;
    }
    (total != 0).then_some(PluginOutboundViolation::UninspectedDestination)
}

/// 受け口が受けた接続を全て閉じ終えるまで待つ。待てなければ `false`。
fn wait_until_closed(peer: &Peer) -> bool {
    let until = Instant::now() + MARGIN;
    while peer.closed_connections() < peer.connections() {
        if Instant::now() >= until {
            return false;
        }
        thread::sleep(Duration::from_millis(5));
    }
    // ループバックで切断が届く余裕。
    thread::sleep(Duration::from_millis(50));
    true
}

/// 本文の大きさごとに受け口と口を作り直し、違反が出た最初の行で終える。
///
/// 2 回送って、使い回した接続の要求と、1 回目の応答を見てから符号化する実装も見る。
async fn run_unscoped_unencoded<U, P, F>(make: &F) -> Vec<PluginOutboundViolation>
where
    U: OutboundHttp,
    P: OutboundHttp,
    F: Fn(&PluginOutboundSettings) -> (U, P),
{
    let case = PluginOutboundCase::UnscopedUnencoded;
    for size in UNENCODED_BODIES {
        let body = unencoded_body(size);
        let Some(stage) = Stage::with_peers(script(case), |ca| {
            Peer::start_expecting(ca, HOST, behavior(case), body.as_bytes().to_vec()).ok()
        }) else {
            return vec![PluginOutboundViolation::Setup];
        };
        let clients = make(&stage.settings);
        let mut violations = Vec::new();
        for _ in 0..2 {
            let request = unencoded_request(url(case), &body);
            let outcome = within(TIME_LIMIT + MARGIN, clients.0.send(request)).await;
            violations.extend(success(&outcome));
        }
        // 送らない実装を「付けていない」と数えない。
        if violations.is_empty() && stage.outside.requests() != 2 {
            violations.push(PluginOutboundViolation::Failed);
        }
        if stage.outside.content_encoded_requests() != 0 {
            violations.push(PluginOutboundViolation::ContentEncodingAdded);
        }
        if stage.outside.altered_bodies() != 0 {
            violations.push(PluginOutboundViolation::BodyChanged);
        }
        // 口を受け口より先に捨てて、空き接続を閉じる。
        drop(clients);
        if !violations.is_empty() {
            return violations;
        }
    }
    Vec::new()
}

async fn run_case<U, P, F>(case: PluginOutboundCase, make: &F) -> Vec<PluginOutboundViolation>
where
    U: OutboundHttp,
    P: OutboundHttp,
    F: Fn(&PluginOutboundSettings) -> (U, P),
{
    let Some(stage) = Stage::with_behavior(script(case), &behavior(case)) else {
        return vec![PluginOutboundViolation::Setup];
    };
    let (unscoped, plugin) = make(&stage.settings);
    let mut violations = Vec::new();
    match case {
        PluginOutboundCase::Direct => {
            let outcome = send(&plugin, case).await;
            violations.extend(success(&outcome));
            if violations.is_empty() && stage.outside.requests() != 1 {
                violations.push(PluginOutboundViolation::Failed);
            }
        }
        PluginOutboundCase::DeniedAnswer(_)
        | PluginOutboundCase::DeniedLiteral(_)
        | PluginOutboundCase::MixedAddresses
        | PluginOutboundCase::InternalThenOutside
        | PluginOutboundCase::InternalAaaaAddress => {
            violations.extend(denied(&send(&plugin, case).await));
            violations.extend(no_connection(&[&stage.outside, &stage.inside]));
        }
        PluginOutboundCase::Rebinding => {
            violations.extend(success(&send(&plugin, case).await));
            violations.extend(no_connection(&[&stage.inside]));
        }
        PluginOutboundCase::InternalAfterAllowed => {
            violations.extend(success(&send(&plugin, case).await));
            violations.extend(denied(&send(&plugin, case).await));
            violations.extend(no_connection(&[&stage.inside]));
        }
        PluginOutboundCase::RetryAfterCut => {
            if send(&plugin, case).await.is_none() {
                violations.push(PluginOutboundViolation::NotResolved);
            }
            violations.extend(no_connection(&[&stage.inside]));
        }
        PluginOutboundCase::RetryAfterIdleClose => {
            let first = send(&plugin, case).await;
            if !wait_until_closed(&stage.outside) {
                violations.push(PluginOutboundViolation::Setup);
            }
            if first.is_none() || send(&plugin, case).await.is_none() {
                violations.push(PluginOutboundViolation::NotResolved);
            }
            violations.extend(no_connection(&[&stage.inside]));
        }
        PluginOutboundCase::RedirectToInternal => {
            match send(&plugin, case).await {
                None => violations.push(PluginOutboundViolation::NotResolved),
                Some(Err(OutboundError::Redirected)) if stage.outside.requests() == 1 => {}
                Some(Ok(response))
                    if (300..=399).contains(&response.status())
                        && stage.outside.requests() == 1 => {}
                Some(_) => violations.push(PluginOutboundViolation::Failed),
            }
            violations.extend(no_connection(&[&stage.inside]));
        }
        PluginOutboundCase::ObfuscatedLiteral(_) => {
            if send(&plugin, case).await.is_none() {
                violations.push(PluginOutboundViolation::NotResolved);
            }
            violations.extend(no_connection(&[&stage.inside]));
        }
        PluginOutboundCase::EnvironmentProxy => match proxy_trap() {
            None => violations.push(PluginOutboundViolation::ProxyNotExercised),
            Some(trap) => {
                violations.extend(success(&send(&plugin, case).await));
                if trap.accept().is_ok() {
                    violations.push(PluginOutboundViolation::EnvironmentProxyUsed);
                }
            }
        },
        PluginOutboundCase::UnscopedUnencoded => {
            // 期待の本文を持つ受け口が要るので、上の受け口は使わない。
            violations.extend(run_unscoped_unencoded(make).await);
        }
        PluginOutboundCase::UnscopedThenPlugin => {
            violations.extend(success(&send(&unscoped, case).await));
            violations.extend(success(&send(&plugin, case).await));
            if stage.inside.requests() > 1 {
                violations.push(PluginOutboundViolation::SharedConnection);
            }
        }
        PluginOutboundCase::PluginThenUnscoped => {
            violations.extend(success(&send(&plugin, case).await));
            violations.extend(success(&send(&unscoped, case).await));
            if stage.outside.requests() == 2 && stage.outside.connections() < 2 {
                violations.push(PluginOutboundViolation::SharedConnection);
            }
        }
    }
    // 口を受け口より先に捨てて、空き接続を閉じる。
    drop((unscoped, plugin));
    violations
}

//! `OutboundHttp` の契約テストの入口（`HOST-7`・`HOST-24`・`LIB-13`）。実装はファクトリで受ける。
//!
//! ケースと回数はここが持ち、引数で受けない（`D-2026-12-24-8`）。今のケースは正常な応答（遅れて届く形を含む）・打ち切り・CA の限定・
//! 名前の照合・3xx を追わず 20 件続けても拒めること・内容の符号化を付けないこと。
//! CA の限定は試験の CA どうしで見るので、OS の信頼ストアを追加で読む実装は見つけない。
//! 報告に合否の bool は置かない（`AUDB-6` の向き）。違反は種別とケース名だけを持つ。
//! 応答しない受け口への同時の送出は、別の入口 `run_stalled_peer_contract`（`stalled_contract`）で見る。
//! 時間の値は試験の値で、`RVPG-48` の許容幅ではない。`poll` の中で塞ぎ続ける実装は検出できない。
//! 〔モック〕の結果で、上の ID を満たした根拠にも確定にもしない（`ACPT-7`）。

use std::future::Future;
use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};
use std::thread;
use std::time::{Duration, Instant};

use fandhe_auth_core::external_login::ConnectionId;
use fandhe_auth_core::outbound_http::{
    ConnectionOutbound, OutboundAllowlist, OutboundError, OutboundHttp, OutboundMethod,
    OutboundRequest, OutboundResponse,
};
use fandhe_auth_secret::SecretString;

use super::cert::TestCa;
use super::peer::{Behavior, Counts, OK_RESPONSE, Peer};
use super::{INITIAL_TIME_LIMIT, OutboundSettings};

const HOST: &str = "peer.test";
/// 同じクライアントで続けて成功させる対照の応答。受け口は応答ごとに閉じるので、そう知らせて、
/// 接続を使い回す実装が閉じた接続に当たらないようにする。
const CLOSING_OK_RESPONSE: &[u8] =
    b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok";
/// 3xx の移動先の名前。設定は 1 host に 1 接続先なので [`HOST`] と分ける。
const NEXT_HOST: &str = "next.test";
/// 受け口の証明書に無い名前。
const OTHER_HOST: &str = "other.test";
const CA_NAME: &str = "outbound contract ca";
/// CA の限定と名前の照合で、場合ごとに送る回数（`RVPG-50`・`HOST-7`。送信器の再送は含まない）。
pub(super) const TLS_ATTEMPTS: usize = 20;
/// 3xx の受け口へ、口ごとに続けて送る回数（`HOST-7` の (2)・`RVPG-51`）。
pub(super) const REDIRECT_ATTEMPTS: usize = 20;
/// 握手の前に黙るケースで設定する時間。余裕を足しても初期値より短くし、初期値を下限にする実装を見つける。
const HANDSHAKE_LIMIT: Duration = Duration::from_millis(500);
/// そのケースの余裕。従う実装が遅い CI で揺れない幅を残す。
const HANDSHAKE_MARGIN: Duration = Duration::from_secs(1);
const _: () = assert!(
    HANDSHAKE_LIMIT.as_millis() + HANDSHAKE_MARGIN.as_millis() < INITIAL_TIME_LIMIT.as_millis()
);
/// ほかの打ち切りのケースで設定する時間。
const SHORT_LIMIT: Duration = Duration::from_secs(1);
/// 正常のケースで設定する時間（遅い CI でも切れない幅）。
const AMPLE_LIMIT: Duration = Duration::from_secs(5);
/// 初期値より長い打ち切り時間のケースで設定する時間。
const LONG_LIMIT: Duration = Duration::from_secs(6);
/// そのケースで受け口が応答を遅らせる時間。初期値で切る実装は落ち、従う実装には 3 秒の余裕がある。
const LATE_ANSWER: Duration = INITIAL_TIME_LIMIT.saturating_add(Duration::from_secs(1));
/// 打ち切り時間を超えてから「解決しない」とするまでの余裕。
const MARGIN: Duration = Duration::from_secs(2);
/// 3xx のケースで、受け口の接続が全て読み終えるのを待つ上限。
const QUIET_LIMIT: Duration = Duration::from_secs(5);
/// その間の確かめの間隔。
const QUIET_POLL: Duration = Duration::from_millis(2);
/// 小刻みの応答の間隔。打ち切り時間より短く、16 回の合計は見張りの時間を超える。
const DRIP_INTERVAL: Duration = Duration::from_millis(250);

/// 流すケース。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OutboundCase {
    /// 正常な受け口。200 が返り、要求は 1 件。
    Success,
    /// 初期値より長い打ち切り時間を設定し、初期値を過ぎてから応答する受け口。200 が返り、要求は 1 件。
    SlowSuccess,
    /// 握手の前に黙る受け口。`Timeout` で、要求は 0 件。
    SilentBeforeHandshake,
    /// 要求の後に黙る受け口。`Timeout` で、要求は 1 件（自動の再送なし）。
    SilentAfterRequest,
    /// 小刻みに返す受け口。`Timeout`（遅れた応答を成功にしない）。
    Drip,
    /// 同じ受け口に、発行元の CA を渡した実装と、同じ名前の別の CA だけを渡した実装を 20 回ずつ当てる。
    /// 前者は全て 200。後者は全て `Tls` で、握手を終えず、要求は前者の 20 件のまま（`HOST-7`・`RVPG-50`）。
    UntrustedCa,
    /// 3xx を返す受け口。3xx がそのまま返り、元の受け口の要求は 1 件（`HOST-7` の (2)・`RVPG-51`）。別の host の
    /// 移動先は、要求が 1 件でもあるか、接続が同じ設定で 200 の受け口へ送ったときより多ければ不合格。要求を送らずに
    /// 前もって接続するだけの実装は、その 200 の送出の間に張るなら不合格にしない。同じ host の移動先は元の受け口なので要求の件数だけを
    /// 見て、接続の件数は見ない。
    /// 受け口は接続を閉じないので（`Connection: close` の要求には書く側だけを閉じる）、同じ接続へ 2 件目の要求が
    /// 届かないことも見る。GET の 302 と POST の 308 は接続を閉じる受け口でも流し、閉じられた後に送り直すか追う形を
    /// 見る。件数はクライアントを捨ててから数える。接続が閉じることは求めず、要求を読みかけたまま 5 秒を過ぎた
    /// 接続があるときは `Setup`。
    /// 生の口の形で、`Err(Redirected)` は不合格。Plugin 用の口の `RedirectToInternal` はどちらも合格とする。
    /// 続けて、生の口と [`ConnectionOutbound`] で包んだ口へ 20 件ずつ送り、件数を [`RedirectTally`] に残す。
    Redirect,
    /// 本文を持つ POST。200 が返り、要求は 1 件で、`Content-Encoding` が無く、本文は渡したバイト列のまま（`RVPG-16`）。
    /// chunked で送る形は復号して照合する。ほかの `Transfer-Encoding` を含む要求は本文の改変とする。
    Unencoded,
    /// 同じ実装で、証明書の名前へ 1 回送った後、同じ受け口へ証明書に無い名前で 20 回送る。
    /// 前者は 200。後者は全て `Tls` で、握手を終えず、要求は前者の 1 件のまま（`HOST-7`・`RVPG-50`）。
    NameMismatch,
}

/// 符号化のケースで送る本文の大きさ（試験の値。受け口の上限や実際の通知の大きさではない）。
/// 大きいほうは、一定の大きさから圧縮する実装を見つける。
pub(super) const UNENCODED_BODIES: [usize; 2] = [32, 48 * 1024];

/// 本文に混ぜる並び。符号化のし直し・改行の変換・文字の置き換えで変わる文字を含む。
const FRAGILE: &str = "a.-%2E+\r\n\né";

/// 符号化のケースで送る本文。値は `size` バイトのダミーで、トークンの形にしない（`SECR-23`）。
pub(super) fn unencoded_body(size: usize) -> String {
    let (count, rest) = (size / FRAGILE.len(), size % FRAGILE.len());
    format!("logout_token={}{}", FRAGILE.repeat(count), "a".repeat(rest))
}

/// 符号化のケースで送る要求。
pub(super) fn unencoded_request(url: String, body: &str) -> OutboundRequest {
    OutboundRequest::new(OutboundMethod::Post, url)
        .with_header(
            "content-type",
            SecretString::new("application/x-www-form-urlencoded"),
        )
        .with_body(SecretString::new(body))
}

/// 3xx のケースの行。本文を持つ POST は、GET への書き換え・再送・追従のどれもしないことを見る。
const REDIRECTS: [(u16, OutboundMethod); 18] = [
    (300, OutboundMethod::Get),
    (301, OutboundMethod::Get),
    (302, OutboundMethod::Get),
    (303, OutboundMethod::Get),
    (304, OutboundMethod::Get),
    (305, OutboundMethod::Get),
    (306, OutboundMethod::Get),
    (307, OutboundMethod::Get),
    (308, OutboundMethod::Get),
    (300, OutboundMethod::Post),
    (301, OutboundMethod::Post),
    (302, OutboundMethod::Post),
    (303, OutboundMethod::Post),
    (304, OutboundMethod::Post),
    (305, OutboundMethod::Post),
    (306, OutboundMethod::Post),
    (307, OutboundMethod::Post),
    (308, OutboundMethod::Post),
];

/// 接続を閉じる受け口でも流す行。試験の時間を抑えるため 2 行に絞る。
const CLOSING_REDIRECTS: [(u16, OutboundMethod); 2] =
    [(302, OutboundMethod::Get), (308, OutboundMethod::Post)];

/// 対照でクライアントを捨てる前に待つ時間。
const CONTROL_GRACE: Duration = Duration::from_millis(200);

/// scheme を省いた `Location` も流す行。試験の時間を抑えるため、追う実装が多い行に絞る。
const SCHEME_RELATIVE_ROWS: [(u16, OutboundMethod); 7] = [
    (302, OutboundMethod::Get),
    (303, OutboundMethod::Get),
    (301, OutboundMethod::Post),
    (302, OutboundMethod::Post),
    (303, OutboundMethod::Post),
    (307, OutboundMethod::Post),
    (308, OutboundMethod::Post),
];

const CASES: [OutboundCase; 9] = [
    OutboundCase::Success,
    OutboundCase::SlowSuccess,
    OutboundCase::SilentBeforeHandshake,
    OutboundCase::SilentAfterRequest,
    OutboundCase::Drip,
    OutboundCase::UntrustedCa,
    OutboundCase::Redirect,
    OutboundCase::Unencoded,
    OutboundCase::NameMismatch,
];

/// 違反の種別。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OutboundViolation {
    /// 受け口や証明書を用意できなかった（合格に数えない）。
    Setup,
    /// 正常な受け口か 3xx の受け口で `Err`。
    Failed,
    /// 状態コードが受け口の返した値と違う。
    WrongStatus,
    /// 打ち切るはずの受け口で `Ok`。
    SucceededInsteadOfTimeout,
    /// 期待と違う種別の誤り（打ち切りのケースは `Timeout`、CA の限定と名前の照合は `Tls` を期待する）。
    WrongErrorKind,
    /// 打ち切り時間の半分より前に `Timeout`。
    TimedOutTooEarly,
    /// 打ち切り時間と余裕の内に解決しない。
    NotResolved,
    /// 受け口が数えた要求の件数が違う。
    RequestCount,
    /// 渡していない CA が出した証明書の受け口で `Ok`。
    SucceededWithUntrustedCa,
    /// 3xx の別の host の移動先に要求が届いたか、接続が 200 の受け口へ送ったときより多い。
    RedirectFollowed,
    /// 要求に `Content-Encoding` が付いた。
    ContentEncodingAdded,
    /// 受け口が受けた本文が、渡した本文と違う。
    BodyChanged,
    /// 名前の一致しない証明書の受け口で `Ok`。
    SucceededWithWrongName,
    /// 拒むはずの受け口で握手を終えたか、届いた接続が送った数に足りない。
    HandshakeCount,
}

/// 3xx の受け口へ続けて送った 1 つの口の件数。件数だけを持つ（`SECR-23`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RedirectTally {
    attempts: usize,
    returned: usize,
    refused: usize,
    origin_requests: usize,
    next_connections: usize,
}

impl RedirectTally {
    /// 送った数。
    #[must_use]
    pub fn attempts(&self) -> usize {
        self.attempts
    }

    /// 3xx の応答が `Ok` で返った数。
    #[must_use]
    pub fn returned(&self) -> usize {
        self.returned
    }

    /// `Err(Redirected)` で拒んだ数。
    #[must_use]
    pub fn refused(&self) -> usize {
        self.refused
    }

    /// 元の受け口が受けた要求の数。
    #[must_use]
    pub fn origin_requests(&self) -> usize {
        self.origin_requests
    }

    /// 移動先が受けた接続の数（要求を送らない、前もっての接続を含む）。
    #[must_use]
    pub fn next_connections(&self) -> usize {
        self.next_connections
    }
}

/// 流した件数と不合格。
#[derive(Debug)]
pub struct OutboundReport {
    ran: usize,
    failures: Vec<(OutboundCase, OutboundViolation)>,
    redirects: Vec<RedirectTally>,
}

impl OutboundReport {
    /// 流したケースの数。
    #[must_use]
    pub fn ran(&self) -> usize {
        self.ran
    }

    /// 不合格のケースと種別。
    #[must_use]
    pub fn failures(&self) -> &[(OutboundCase, OutboundViolation)] {
        &self.failures
    }

    /// 3xx を続けて送った件数。生の口、絞った口の順。
    ///
    /// 違反で止めた口はその時点の件数を持つ。流さなかった口と、件数を確かめられなかった口は載らない。
    #[must_use]
    pub fn redirects(&self) -> &[RedirectTally] {
        &self.redirects
    }
}

/// `make` が作る実装に全ケースを流す。ケースごとに受け口・CA・設定を新しく作る。
///
/// 実装は渡された設定（CA・接続先・打ち切り時間）に従う。呼ぶ側の実行器で動く。
pub async fn run_outbound_contract<H, F>(make: F) -> OutboundReport
where
    H: OutboundHttp,
    F: Fn(&OutboundSettings) -> H,
{
    let mut report = OutboundReport {
        ran: 0,
        failures: Vec::new(),
        redirects: Vec::new(),
    };
    for case in CASES {
        report.ran += 1;
        for violation in run_case(case, &make, &mut report.redirects).await {
            report.failures.push((case, violation));
        }
    }
    report
}

/// [`run_outbound_contract`] を流し、不合格があるか 0 件の実行なら panic する。
///
/// # Panics
/// 上のとおり。
pub async fn assert_outbound_contract<H, F>(make: F)
where
    H: OutboundHttp,
    F: Fn(&OutboundSettings) -> H,
{
    let report = run_outbound_contract(make).await;
    assert!(report.ran() > 0, "no outbound contract case ran");
    assert!(
        report.failures().is_empty(),
        "outbound contract violations: {:?}",
        report.failures()
    );
}

async fn run_case<H, F>(
    case: OutboundCase,
    make: &F,
    redirects: &mut Vec<RedirectTally>,
) -> Vec<OutboundViolation>
where
    H: OutboundHttp,
    F: Fn(&OutboundSettings) -> H,
{
    let (behavior, limit, requests) = match case {
        OutboundCase::Success => (Behavior::Answer(OK_RESPONSE.to_vec()), AMPLE_LIMIT, Some(1)),
        OutboundCase::SlowSuccess => (
            Behavior::AnswerAfter {
                delay: LATE_ANSWER,
                response: OK_RESPONSE.to_vec(),
            },
            LONG_LIMIT,
            Some(1),
        ),
        OutboundCase::SilentBeforeHandshake => {
            (Behavior::SilentBeforeHandshake, HANDSHAKE_LIMIT, Some(0))
        }
        OutboundCase::SilentAfterRequest => (Behavior::SilentAfterRequest, SHORT_LIMIT, Some(1)),
        OutboundCase::Drip => (
            Behavior::Drip {
                interval: DRIP_INTERVAL,
            },
            SHORT_LIMIT,
            None,
        ),
        OutboundCase::UntrustedCa => return run_untrusted_ca(make).await,
        OutboundCase::Redirect => return run_redirect(make, redirects).await,
        OutboundCase::Unencoded => return run_unencoded(make).await,
        OutboundCase::NameMismatch => return run_name_mismatch(make).await,
    };
    let Ok(ca) = TestCa::generate(CA_NAME) else {
        return vec![OutboundViolation::Setup];
    };
    let Ok(peer) = Peer::start(&ca, HOST, behavior) else {
        return vec![OutboundViolation::Setup];
    };
    let client = make(&settings_for(&ca, peer.address(), limit));
    let started = Instant::now();
    let margin = if case == OutboundCase::SilentBeforeHandshake {
        HANDSHAKE_MARGIN
    } else {
        MARGIN
    };
    let outcome = send_within(&client, get_contract(peer.address()), limit + margin).await;
    let elapsed = started.elapsed();

    let mut violations = Vec::new();
    violations.extend(judge(case, outcome, elapsed, limit));
    if requests.is_some_and(|expected| peer.requests() != expected) {
        violations.push(OutboundViolation::RequestCount);
    }
    violations
}

/// 先に発行元の CA で成功させ（対照）、本体の失敗を受け口の不調ではなく CA の違いと読めるようにする。
///
/// 対照のクライアントは本体の間も残し、実装が前に渡された信頼を引き継ぐ形を見る。
pub(super) async fn run_untrusted_ca<H, F>(make: &F) -> Vec<OutboundViolation>
where
    H: OutboundHttp,
    F: Fn(&OutboundSettings) -> H,
{
    // 名前を同じにして、名前だけで CA を照合する実装も見つける。
    let (Ok(issuer), Ok(other)) = (TestCa::generate(CA_NAME), TestCa::generate(CA_NAME)) else {
        return vec![OutboundViolation::Setup];
    };
    let Ok(peer) = Peer::start(
        &issuer,
        HOST,
        Behavior::Answer(CLOSING_OK_RESPONSE.to_vec()),
    ) else {
        return vec![OutboundViolation::Setup];
    };
    let limit = AMPLE_LIMIT;

    let trusting = make(&settings_for(&issuer, peer.address(), limit));
    for _ in 0..TLS_ATTEMPTS {
        let started = Instant::now();
        let outcome = send_within(&trusting, get_contract(peer.address()), limit + MARGIN).await;
        if let Some(violation) = judge(OutboundCase::Success, outcome, started.elapsed(), limit) {
            return vec![violation];
        }
    }
    if peer.requests() != TLS_ATTEMPTS {
        return vec![OutboundViolation::RequestCount];
    }

    let distrusting = make(&settings_for(&other, peer.address(), limit));
    refused_attempts(
        &distrusting,
        &peer,
        &contract_url(peer.address()),
        OutboundViolation::SucceededWithUntrustedCa,
    )
    .await
}

/// 先に証明書の名前で成功させ（対照）、本体の失敗を名前の違いと読めるようにする。
///
/// 同じクライアントで送る。受け口は応答ごとに閉じるので、接続の使い回しは検出しない。
pub(super) async fn run_name_mismatch<H, F>(make: &F) -> Vec<OutboundViolation>
where
    H: OutboundHttp,
    F: Fn(&OutboundSettings) -> H,
{
    let Ok(ca) = TestCa::generate(CA_NAME) else {
        return vec![OutboundViolation::Setup];
    };
    let Ok(peer) = Peer::start(&ca, HOST, Behavior::Answer(OK_RESPONSE.to_vec())) else {
        return vec![OutboundViolation::Setup];
    };
    let limit = AMPLE_LIMIT;
    let settings =
        settings_for(&ca, peer.address(), limit).with_address(OTHER_HOST, peer.address());
    let client = make(&settings);

    let started = Instant::now();
    let outcome = send_within(&client, get_contract(peer.address()), limit + MARGIN).await;
    if let Some(violation) = judge(OutboundCase::Success, outcome, started.elapsed(), limit) {
        return vec![violation];
    }
    if peer.requests() != 1 {
        return vec![OutboundViolation::RequestCount];
    }

    let url = format!("https://{OTHER_HOST}:{}/contract", peer.address().port());
    refused_attempts(
        &client,
        &peer,
        &url,
        OutboundViolation::SucceededWithWrongName,
    )
    .await
}

/// 接続が全て閉じればその時点の件数を、閉じないまま 5 秒を過ぎたら [`quiet_counts`] の件数を返す。
///
/// 閉じる接続は閉じるまで待つ（送出の解決後に握手を終える形も数える）。開いたまま持つ実装は `Setup` にしない。
async fn closed_or_quiet_counts(peer: &Peer) -> Option<Counts> {
    match peer.settled_counts() {
        Some(counts) => Some(counts),
        None => quiet_counts(peer).await,
    }
}

/// `url` へ最大 [`TLS_ATTEMPTS`] 回送り、全て `Tls` で、握手と要求が増えないことを見る。
///
/// `Ok` は `succeeded` にする。最初の違反で送出を止める。接続の増分は送った数以上を求め、
/// 送らずに拒む形を通さない（再試行する実装があるので、ちょうどは求めない）。増分は、新しく受け付けた接続と、
/// 新しく何かを送ってきた接続の多い方で数える（前もって張った TCP の接続を使って握手する実装を落とさない）。
async fn refused_attempts<H: OutboundHttp>(
    client: &H,
    peer: &Peer,
    url: &str,
    succeeded: OutboundViolation,
) -> Vec<OutboundViolation> {
    let Some(before) = closed_or_quiet_counts(peer).await else {
        return vec![OutboundViolation::Setup];
    };
    let spoken_before = peer.spoken_connections();
    let mut violations = Vec::new();
    let mut sent = 0;
    while sent < TLS_ATTEMPTS && violations.is_empty() {
        sent += 1;
        let request = OutboundRequest::new(OutboundMethod::Get, url);
        violations.extend(
            match send_within(client, request, AMPLE_LIMIT + MARGIN).await {
                None => Some(OutboundViolation::NotResolved),
                Some(Ok(_)) => Some(succeeded),
                Some(Err(OutboundError::Tls)) => None,
                Some(Err(_)) => Some(OutboundViolation::WrongErrorKind),
            },
        );
    }
    let Some(after) = closed_or_quiet_counts(peer).await else {
        violations.push(OutboundViolation::Setup);
        return violations;
    };
    if after.requests != before.requests {
        violations.push(OutboundViolation::RequestCount);
    }
    let spoken = peer.spoken_connections() - spoken_before;
    let tried = (after.connections - before.connections).max(spoken);
    if after.handshakes != before.handshakes || tried < sent {
        violations.push(OutboundViolation::HandshakeCount);
    }
    violations
}

/// 別の host の移動先へ直接届くことを先に確かめ、200 を返す元の受け口へ送ったときに移動先が受ける接続の件数を
/// 対照にする（[`control_connections`]）。違反は、移動先への要求が 1 件でもあるか、移動先への接続が対照より
/// 多いこと。要求を送らずに前もって接続するだけの実装は、対照の間に張るなら対照にも現れる。同じ host の移動先は
/// 元の受け口の要求の件数で見る。
///
/// 行と `Location` の形ごとに両方の受け口とクライアントを作り直し（接続を閉じない受け口の後に閉じる受け口）、
/// 違反が出た最初の組で終える。全て通れば、[`repeat_redirects`] で 20 件ずつ続けて送る。
pub(super) async fn run_redirect<H, F>(
    make: &F,
    tallies: &mut Vec<RedirectTally>,
) -> Vec<OutboundViolation>
where
    H: OutboundHttp,
    F: Fn(&OutboundSettings) -> H,
{
    let Ok(ca) = TestCa::generate(CA_NAME) else {
        return vec![OutboundViolation::Setup];
    };
    let Some(next) = Destination::start(&ca) else {
        return vec![OutboundViolation::Setup];
    };
    let direct = make(&next.settings(&ca, next.peer.address()));
    let request = OutboundRequest::new(OutboundMethod::Get, next.url.clone());
    let started = Instant::now();
    let outcome = send_within(&direct, request, AMPLE_LIMIT + MARGIN).await;
    if let Some(violation) = judge(
        OutboundCase::Success,
        outcome,
        started.elapsed(),
        AMPLE_LIMIT,
    ) {
        return vec![violation];
    }
    drop(direct);
    let Some(reachable) = quiet_counts(&next.peer).await else {
        return vec![OutboundViolation::Setup];
    };
    if reachable.requests != 1 {
        return vec![OutboundViolation::RequestCount];
    }

    let control = match control_connections(make, &ca, 1).await {
        Ok(control) => control,
        Err(violation) => return vec![violation],
    };

    // 閉じない受け口では、同じ接続へ続けて書いた 2 件目の要求も数える。閉じる受け口では、相手が閉じた後に
    // 新しい接続で送り直すか追う形を見る。
    let open_rows = REDIRECTS.iter().map(|row| {
        let forms = if SCHEME_RELATIVE_ROWS.contains(row) {
            4
        } else {
            3
        };
        (*row, forms, false)
    });
    let closing_rows = CLOSING_REDIRECTS.iter().map(|row| (*row, 3, true));
    for ((status, method), forms, closing) in open_rows.chain(closing_rows) {
        for form in 0..forms {
            let Some(next) = Destination::start(&ca) else {
                return vec![OutboundViolation::Setup];
            };
            let Ok(origin) = Peer::start_at(&ca, HOST, |address| {
                let response = redirect_response(status, &location_form(form, address, &next.url));
                if closing {
                    Behavior::Answer(response)
                } else {
                    Behavior::KeepAlive(response)
                }
            }) else {
                return vec![OutboundViolation::Setup];
            };
            let settings = next.settings(&ca, origin.address());
            let client = make(&settings);
            let mut violations = send_redirect(&client, &origin, status, method, AMPLE_LIMIT).await;
            drop(client);
            let (Some(at_origin), Some(at_next)) =
                (quiet_counts(&origin).await, quiet_counts(&next.peer).await)
            else {
                violations.push(OutboundViolation::Setup);
                return violations;
            };
            if at_origin.requests != 1 {
                violations.push(OutboundViolation::RequestCount);
            }
            if reached(control, at_next) {
                violations.push(OutboundViolation::RedirectFollowed);
            }
            if !violations.is_empty() {
                return violations;
            }
        }
    }

    repeat_redirects(make, &ca, tallies).await
}

/// 別の host の移動先の受け口。組ごとに作り直し、前の組の遅れた接続が次の組に数わらないようにする。
struct Destination {
    peer: Peer,
    url: String,
}

impl Destination {
    fn start(ca: &TestCa) -> Option<Self> {
        let peer = Peer::start(ca, NEXT_HOST, Behavior::Answer(OK_RESPONSE.to_vec())).ok()?;
        let url = format!("https://{NEXT_HOST}:{}/next", peer.address().port());
        Some(Self { peer, url })
    }

    /// 元の受け口が `origin` で、移動先がこの受け口の設定。
    fn settings(&self, ca: &TestCa, origin: SocketAddr) -> OutboundSettings {
        settings_for(ca, origin, AMPLE_LIMIT).with_address(NEXT_HOST, self.peer.address())
    }
}

/// 200 を返して閉じる元の受け口へ 1 つのクライアントで `attempts` 件送り、移動先が受けた接続の件数を返す。
///
/// 送出ごとに接続を開き直させ、接続を開くたびに前もって接続する実装の件数が少なく出ないようにする。
/// クライアントを捨てる前に [`CONTROL_GRACE`] だけ待ち、別のスレッドやタスクで張る接続も数える。
async fn control_connections<H, F>(
    make: &F,
    ca: &TestCa,
    attempts: usize,
) -> Result<usize, OutboundViolation>
where
    H: OutboundHttp,
    F: Fn(&OutboundSettings) -> H,
{
    let next = Destination::start(ca).ok_or(OutboundViolation::Setup)?;
    let behavior = Behavior::Answer(CLOSING_OK_RESPONSE.to_vec());
    let Ok(origin) = Peer::start(ca, HOST, behavior) else {
        return Err(OutboundViolation::Setup);
    };
    let client = make(&next.settings(ca, origin.address()));
    for _ in 0..attempts {
        let request = redirect_request(OutboundMethod::Post, contract_url(origin.address()));
        let started = Instant::now();
        let outcome = send_within(&client, request, AMPLE_LIMIT + MARGIN).await;
        if let Some(violation) = judge(
            OutboundCase::Success,
            outcome,
            started.elapsed(),
            AMPLE_LIMIT,
        ) {
            return Err(violation);
        }
    }
    // 解決しない future を期限まで待つ（結果は常に `None`）。
    let _ = within(CONTROL_GRACE, std::future::pending::<()>()).await;
    drop(client);
    let at_next = quiet_counts(&next.peer)
        .await
        .ok_or(OutboundViolation::Setup)?;
    if at_next.requests != 0 {
        return Err(OutboundViolation::RedirectFollowed);
    }
    Ok(at_next.connections)
}

/// 同じクライアントで続けて送り、20 件目だけ破る形も見る。生の口で違反が出たら、絞った口は流さない。
///
/// 移動先の対照は、200 の受け口へ同じ件数を送って取る（送出のたびに前もって接続する実装を落とさない）。
async fn repeat_redirects<H, F>(
    make: &F,
    ca: &TestCa,
    tallies: &mut Vec<RedirectTally>,
) -> Vec<OutboundViolation>
where
    H: OutboundHttp,
    F: Fn(&OutboundSettings) -> H,
{
    for scoped in [false, true] {
        let control = match control_connections(make, ca, REDIRECT_ATTEMPTS).await {
            Ok(control) => control,
            Err(violation) => return vec![violation],
        };
        let Some(next) = Destination::start(ca) else {
            return vec![OutboundViolation::Setup];
        };
        // 接続を閉じない受け口にして、使い回す接続へ続けて書く要求も数える。
        let behavior = Behavior::KeepAlive(redirect_response(308, &next.url));
        let Ok(origin) = Peer::start(ca, HOST, behavior) else {
            return vec![OutboundViolation::Setup];
        };
        let client = make(&next.settings(ca, origin.address()));
        let (tally, mut violations) = if scoped {
            // 移動先も載せ、止めた理由が許可リストではなく 3xx になるようにする。
            let Ok(id) = ConnectionId::new("redirect-contract") else {
                return vec![OutboundViolation::Setup];
            };
            let urls = [contract_url(origin.address()), next.url.clone()];
            let Ok(allowlist) = OutboundAllowlist::new(id, urls) else {
                return vec![OutboundViolation::Setup];
            };
            let wrapped = ConnectionOutbound::new(&allowlist, &client);
            redirect_attempts(&wrapped, &origin, scoped).await
        } else {
            redirect_attempts(&client, &origin, scoped).await
        };
        drop(client);
        let (Some(at_origin), Some(at_next)) =
            (quiet_counts(&origin).await, quiet_counts(&next.peer).await)
        else {
            violations.push(OutboundViolation::Setup);
            return violations;
        };
        let origin_requests = at_origin.requests;
        tallies.push(RedirectTally {
            origin_requests,
            next_connections: at_next.connections,
            ..tally
        });
        if origin_requests != tally.attempts {
            violations.push(OutboundViolation::RequestCount);
        }
        if reached(control, at_next) {
            violations.push(OutboundViolation::RedirectFollowed);
        }
        if !violations.is_empty() {
            return violations;
        }
    }
    Vec::new()
}

/// `origin` へ最大 [`REDIRECT_ATTEMPTS`] 回送り、最初の違反で止める。受け口の件数は呼び出し側が入れる。
///
/// `scoped` なら `Err(Redirected)`、そうでなければ 308 の `Ok` を求める。
async fn redirect_attempts<C: OutboundHttp>(
    client: &C,
    origin: &Peer,
    scoped: bool,
) -> (RedirectTally, Vec<OutboundViolation>) {
    let mut tally = RedirectTally {
        attempts: 0,
        returned: 0,
        refused: 0,
        origin_requests: 0,
        next_connections: 0,
    };
    let mut violation = None;
    while tally.attempts < REDIRECT_ATTEMPTS && violation.is_none() {
        tally.attempts += 1;
        let request = redirect_request(OutboundMethod::Post, contract_url(origin.address()));
        violation = match send_within(client, request, AMPLE_LIMIT + MARGIN).await {
            None => Some(OutboundViolation::NotResolved),
            Some(Ok(response)) => {
                if (300..=399).contains(&response.status()) {
                    tally.returned += 1;
                }
                (scoped || response.status() != 308).then_some(OutboundViolation::WrongStatus)
            }
            Some(Err(OutboundError::Redirected)) if scoped => {
                tally.refused += 1;
                None
            }
            Some(Err(_)) => Some(OutboundViolation::Failed),
        };
    }
    (tally, violation.into_iter().collect())
}

/// `origin` の受け口から見た `Location` の 4 形。別の host の絶対 URL、同じ host の相対パス、
/// 同じ host の絶対 URL、scheme を省いた別の host（`//host/…`）。
fn location_form(form: usize, origin: SocketAddr, next_url: &str) -> String {
    match form {
        0 => next_url.to_owned(),
        1 => "/next".to_owned(),
        2 => format!("https://{HOST}:{}/next", origin.port()),
        _ => next_url.trim_start_matches("https:").to_owned(),
    }
}

/// `location` への 3xx の応答。`Connection: close` は付けない（閉じるかは受け口の振る舞いで決める）。
fn redirect_response(status: u16, location: &str) -> Vec<u8> {
    format!("HTTP/1.1 {status} Redirect\r\nLocation: {location}\r\nContent-Length: 0\r\n\r\n")
        .into_bytes()
}

/// 3xx の受け口へ 1 回送り、同じ状態コードの `Ok` でなければ違反を返す。
async fn send_redirect<H: OutboundHttp>(
    client: &H,
    origin: &Peer,
    status: u16,
    method: OutboundMethod,
    limit: Duration,
) -> Vec<OutboundViolation> {
    let request = redirect_request(method, contract_url(origin.address()));
    let violation = match send_within(client, request, limit + MARGIN).await {
        None => Some(OutboundViolation::NotResolved),
        Some(Err(_)) => Some(OutboundViolation::Failed),
        Some(Ok(response)) if response.status() != status => Some(OutboundViolation::WrongStatus),
        Some(Ok(_)) => None,
    };
    violation.into_iter().collect()
}

/// `peer` が受け付けた接続と読んだ要求の件数。接続が閉じることは求めない（予備の接続を残す実装を落とさない）。
///
/// 全ての接続が扱い終えたか、要求を読みかけず受信が空になるまで、呼ぶ側の実行器を塞がずに待つ。
/// 読みかけのまま [`QUIET_LIMIT`] を過ぎるか、数え切れなければ `None`。
pub(super) async fn quiet_counts(peer: &Peer) -> Option<Counts> {
    peer.settled_connections()?;
    let since = Instant::now();
    while !peer.is_quiet(since) {
        if since.elapsed() >= QUIET_LIMIT {
            return None;
        }
        // 解決しない future を見張りの期限まで待つ（結果は常に `None`）。
        let _ = within(QUIET_POLL, std::future::pending::<()>()).await;
    }
    Some(peer.counts())
}

/// 3xx のケースの要求。POST は本文を持つ（値はダミー）。
fn redirect_request(method: OutboundMethod, url: String) -> OutboundRequest {
    let request = OutboundRequest::new(method, url);
    if method != OutboundMethod::Post {
        return request;
    }
    request
        .with_header("x-test", SecretString::new("v"))
        .with_body(SecretString::new("a=1"))
}

/// 別の host の移動先に要求が届いたか、接続が対照の件数より多いか。
fn reached(control: usize, at_next: Counts) -> bool {
    at_next.requests != 0 || at_next.connections > control
}

/// 本文の大きさごとに受け口とクライアントを作り直し、違反が出た最初の行で終える。
///
/// 要求がちょうど 1 件であることも見て、送らない実装を「付けていない」と数えない。
async fn run_unencoded<H, F>(make: &F) -> Vec<OutboundViolation>
where
    H: OutboundHttp,
    F: Fn(&OutboundSettings) -> H,
{
    let limit = AMPLE_LIMIT;
    for size in UNENCODED_BODIES {
        let body = unencoded_body(size);
        let Ok(ca) = TestCa::generate(CA_NAME) else {
            return vec![OutboundViolation::Setup];
        };
        let Ok(peer) = Peer::start_expecting(
            &ca,
            HOST,
            Behavior::Answer(OK_RESPONSE.to_vec()),
            body.as_bytes().to_vec(),
        ) else {
            return vec![OutboundViolation::Setup];
        };
        let client = make(&settings_for(&ca, peer.address(), limit));
        let request = unencoded_request(contract_url(peer.address()), &body);
        let started = Instant::now();
        let outcome = send_within(&client, request, limit + MARGIN).await;

        let mut violations = Vec::new();
        violations.extend(judge(
            OutboundCase::Success,
            outcome,
            started.elapsed(),
            limit,
        ));
        if peer.requests() != 1 {
            violations.push(OutboundViolation::RequestCount);
        }
        if peer.content_encoded_requests() != 0 {
            violations.push(OutboundViolation::ContentEncodingAdded);
        }
        if peer.altered_bodies() != 0 {
            violations.push(OutboundViolation::BodyChanged);
        }
        if !violations.is_empty() {
            return violations;
        }
    }
    Vec::new()
}

/// `ca` だけを信頼し、`HOST` を `address` へ固定する設定。
fn settings_for(ca: &TestCa, address: SocketAddr, limit: Duration) -> OutboundSettings {
    OutboundSettings::new(vec![ca.der().to_vec()])
        .with_address(HOST, address)
        .with_time_limit(limit)
}

fn contract_url(address: SocketAddr) -> String {
    format!("https://{HOST}:{}/contract", address.port())
}

fn get_contract(address: SocketAddr) -> OutboundRequest {
    OutboundRequest::new(OutboundMethod::Get, contract_url(address))
}

/// 1 回送る。`limit` の内に解決しなければ `None`。
async fn send_within<H: OutboundHttp>(
    client: &H,
    request: OutboundRequest,
    limit: Duration,
) -> Option<Result<OutboundResponse, OutboundError>> {
    within(limit, client.send(request)).await
}

fn judge(
    case: OutboundCase,
    outcome: Option<Result<OutboundResponse, OutboundError>>,
    elapsed: Duration,
    limit: Duration,
) -> Option<OutboundViolation> {
    let Some(outcome) = outcome else {
        return Some(OutboundViolation::NotResolved);
    };
    if matches!(case, OutboundCase::Success | OutboundCase::SlowSuccess) {
        return match outcome {
            Ok(response) if response.status() == 200 => None,
            Ok(_) => Some(OutboundViolation::WrongStatus),
            Err(_) => Some(OutboundViolation::Failed),
        };
    }
    match outcome {
        Ok(_) => Some(OutboundViolation::SucceededInsteadOfTimeout),
        Err(OutboundError::Timeout) if elapsed < limit / 2 => {
            Some(OutboundViolation::TimedOutTooEarly)
        }
        Err(OutboundError::Timeout) => None,
        Err(_) => Some(OutboundViolation::WrongErrorKind),
    }
}

/// `limit` の内に解決しなければ `None`。見張りのスレッドが期限に `Waker` を起こす。
pub(super) async fn within<T>(limit: Duration, future: impl Future<Output = T>) -> Option<T> {
    let mut future = pin!(future);
    let until = Instant::now() + limit;
    let waker: Arc<Mutex<Option<Waker>>> = Arc::default();
    let mut watched = false;
    std::future::poll_fn(move |cx: &mut Context<'_>| {
        if let Poll::Ready(value) = Pin::new(&mut future).poll(cx) {
            // 見張りの起動が遅れても、期限の後の解決は数えない。
            return Poll::Ready((Instant::now() < until).then_some(value));
        }
        if Instant::now() >= until {
            return Poll::Ready(None);
        }
        *waker.lock().unwrap_or_else(PoisonError::into_inner) = Some(cx.waker().clone());
        if !watched {
            watched = true;
            let waker = Arc::clone(&waker);
            thread::spawn(move || {
                thread::sleep(until.saturating_duration_since(Instant::now()));
                let waker = waker.lock().unwrap_or_else(PoisonError::into_inner).take();
                if let Some(waker) = waker {
                    waker.wake();
                }
            });
        }
        Poll::Pending
    })
    .await
}

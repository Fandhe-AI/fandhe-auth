//! `OutboundHttp` の契約テストの入口（`HOST-7`・`HOST-24`・`LIB-13`）。実装はファクトリで受ける。
//!
//! ケースの一覧はここが持ち、引数で受けない（`D-2026-12-24-8`）。今のケースは正常な応答（遅れて届く形を含む）・打ち切り・CA の限定。
//! CA の限定は試験の CA どうしで見るので、OS の信頼ストアを追加で読む実装は見つけない。
//! 報告に合否の bool は置かない（`AUDB-6` の向き）。違反は種別とケース名だけを持つ。
//! 時間の値は試験の値で、`RVPG-48` の許容幅ではない。`poll` の中で塞ぎ続ける実装は検出できない。
//! 〔モック〕の結果で、上の ID を満たした根拠にも確定にもしない（`ACPT-7`）。

use std::future::Future;
use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};
use std::thread;
use std::time::{Duration, Instant};

use fandhe_auth_core::outbound_http::{
    OutboundError, OutboundHttp, OutboundMethod, OutboundRequest, OutboundResponse,
};

use super::cert::TestCa;
use super::peer::{Behavior, OK_RESPONSE, Peer};
use super::{INITIAL_TIME_LIMIT, OutboundSettings};

const HOST: &str = "peer.test";
const CA_NAME: &str = "outbound contract ca";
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
    /// 同じ受け口に、発行元の CA を渡した実装と、同じ名前の別の CA だけを渡した実装を続けて当てる。
    /// 前者は 200、後者は `Tls` で、要求は前者の 1 件のまま（`HOST-7`・`RVPG-50`）。
    UntrustedCa,
}

const CASES: [OutboundCase; 6] = [
    OutboundCase::Success,
    OutboundCase::SlowSuccess,
    OutboundCase::SilentBeforeHandshake,
    OutboundCase::SilentAfterRequest,
    OutboundCase::Drip,
    OutboundCase::UntrustedCa,
];

/// 違反の種別。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OutboundViolation {
    /// 受け口や証明書を用意できなかった（合格に数えない）。
    Setup,
    /// 正常な受け口で `Err`。
    Failed,
    /// 正常な受け口で状態コードが違う。
    WrongStatus,
    /// 打ち切るはずの受け口で `Ok`。
    SucceededInsteadOfTimeout,
    /// 期待と違う種別の誤り（打ち切りのケースは `Timeout`、CA の限定は `Tls` を期待する）。
    WrongErrorKind,
    /// 打ち切り時間の半分より前に `Timeout`。
    TimedOutTooEarly,
    /// 打ち切り時間と余裕の内に解決しない。
    NotResolved,
    /// 受け口が数えた要求の件数が違う。
    RequestCount,
    /// 渡していない CA が出した証明書の受け口で `Ok`。
    SucceededWithUntrustedCa,
}

/// 流した件数と不合格。
#[derive(Debug)]
pub struct OutboundReport {
    ran: usize,
    failures: Vec<(OutboundCase, OutboundViolation)>,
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
    };
    for case in CASES {
        report.ran += 1;
        for violation in run_case(case, &make).await {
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

async fn run_case<H, F>(case: OutboundCase, make: &F) -> Vec<OutboundViolation>
where
    H: OutboundHttp,
    F: Fn(&OutboundSettings) -> H,
{
    let (behavior, limit) = match case {
        OutboundCase::Success => (Behavior::Answer(OK_RESPONSE.to_vec()), AMPLE_LIMIT),
        OutboundCase::SlowSuccess => (
            Behavior::AnswerAfter {
                delay: LATE_ANSWER,
                response: OK_RESPONSE.to_vec(),
            },
            LONG_LIMIT,
        ),
        OutboundCase::SilentBeforeHandshake => (Behavior::SilentBeforeHandshake, HANDSHAKE_LIMIT),
        OutboundCase::SilentAfterRequest => (Behavior::SilentAfterRequest, SHORT_LIMIT),
        OutboundCase::Drip => (
            Behavior::Drip {
                interval: DRIP_INTERVAL,
            },
            SHORT_LIMIT,
        ),
        OutboundCase::UntrustedCa => return run_untrusted_ca(make).await,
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
    let outcome = send_within(&client, peer.address(), limit + margin).await;
    let elapsed = started.elapsed();

    let mut violations = Vec::new();
    violations.extend(judge(case, outcome, elapsed, limit));
    let requests = match case {
        OutboundCase::Success
        | OutboundCase::SlowSuccess
        | OutboundCase::SilentAfterRequest
        | OutboundCase::UntrustedCa => Some(1),
        OutboundCase::SilentBeforeHandshake => Some(0),
        OutboundCase::Drip => None,
    };
    if requests.is_some_and(|expected| peer.requests() != expected) {
        violations.push(OutboundViolation::RequestCount);
    }
    violations
}

/// 先に発行元の CA で成功させ（対照）、本体の失敗を受け口の不調ではなく CA の違いと読めるようにする。
///
/// 対照のクライアントは本体の間も残し、実装が前に渡された信頼や接続を引き継ぐ形を見る。
async fn run_untrusted_ca<H, F>(make: &F) -> Vec<OutboundViolation>
where
    H: OutboundHttp,
    F: Fn(&OutboundSettings) -> H,
{
    // 名前を同じにして、名前だけで CA を照合する実装も見つける。
    let (Ok(issuer), Ok(other)) = (TestCa::generate(CA_NAME), TestCa::generate(CA_NAME)) else {
        return vec![OutboundViolation::Setup];
    };
    let Ok(peer) = Peer::start(&issuer, HOST, Behavior::Answer(OK_RESPONSE.to_vec())) else {
        return vec![OutboundViolation::Setup];
    };
    let limit = AMPLE_LIMIT;

    let trusting = make(&settings_for(&issuer, peer.address(), limit));
    let started = Instant::now();
    let outcome = send_within(&trusting, peer.address(), limit + MARGIN).await;
    if let Some(violation) = judge(OutboundCase::Success, outcome, started.elapsed(), limit) {
        return vec![violation];
    }
    if peer.requests() != 1 {
        return vec![OutboundViolation::RequestCount];
    }

    let distrusting = make(&settings_for(&other, peer.address(), limit));
    let outcome = send_within(&distrusting, peer.address(), limit + MARGIN).await;
    let mut violations = Vec::new();
    violations.extend(match outcome {
        None => Some(OutboundViolation::NotResolved),
        Some(Ok(_)) => Some(OutboundViolation::SucceededWithUntrustedCa),
        Some(Err(OutboundError::Tls)) => None,
        Some(Err(_)) => Some(OutboundViolation::WrongErrorKind),
    });
    if peer.requests() != 1 {
        violations.push(OutboundViolation::RequestCount);
    }
    violations
}

/// `ca` だけを信頼し、`HOST` を `address` へ固定する設定。
fn settings_for(ca: &TestCa, address: SocketAddr, limit: Duration) -> OutboundSettings {
    OutboundSettings::new(vec![ca.der().to_vec()])
        .with_address(HOST, address)
        .with_time_limit(limit)
}

/// 受け口へ 1 回送る。`limit` の内に解決しなければ `None`。
async fn send_within<H: OutboundHttp>(
    client: &H,
    address: SocketAddr,
    limit: Duration,
) -> Option<Result<OutboundResponse, OutboundError>> {
    let url = format!("https://{HOST}:{}/contract", address.port());
    let request = OutboundRequest::new(OutboundMethod::Get, url);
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
async fn within<T>(limit: Duration, future: impl Future<Output = T>) -> Option<T> {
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

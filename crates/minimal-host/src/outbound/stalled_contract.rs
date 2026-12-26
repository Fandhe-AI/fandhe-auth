//! 応答しない受け口への送出の契約テストの入口（`HOST-7` の (3)。TASK-401 5/8）。
//!
//! 失効の通知の宛先に応答しない受け口が混じっても、全ての送出が打ち切り時間で切れ、正常な受け口への送出が
//! 遅れないことを見る。回数・件数・時間の値はここが持ち、引数で受けない（`D-2026-12-24-8`）。
//! 許容の幅と遅れの上限（`T_send`）は PoC の固定値を使う試験の値で、要件の値にするかは人が決める（〔提案〕）。
//! 1 回（ラウンド）ごとに CA・受け口・クライアントを作り直し、ラウンド内の全ての送出を 1 つのクライアントに通す。
//! 測る時間は呼ぶ側の実行器の中の値で、本番の実測ではない。`poll` の中で塞ぎ続ける実装は検出できない。
//! 〔モック〕の結果で、上の ID を満たした根拠にも確定にもしない（`ACPT-7`）。

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use fandhe_auth_core::outbound_http::{OutboundError, OutboundHttp, OutboundResponse};

use super::cert::TestCa;
use super::contract::{unencoded_body, unencoded_request};
use super::peer::{Behavior, OK_RESPONSE, Peer};
use super::{INITIAL_TIME_LIMIT, OutboundSettings};

const STALLED_HOST: &str = "stalled.test";
const HEALTHY_HOST: &str = "peer.test";
const CA_NAME: &str = "stalled peer contract ca";
const BODY_SIZE: usize = 32;

const ROUNDS: usize = 20;
/// 1 ラウンドの失効の件数。失効 1 件ごとに、応答しない宛先と正常な宛先へ 1 回ずつ送る。
const REVOCATIONS: usize = 50;
/// 打ち切り時間（[`INITIAL_TIME_LIMIT`]）の前後の許容。
const CUTOFF_TOLERANCE: Duration = Duration::from_millis(250);
/// 失効の予定時刻から正常な受け口の応答が返るまでの上限（`T_send`）。
const HEALTHY_DELAY_LIMIT: Duration = Duration::from_secs(1);
/// 失効の間隔。
const STAGGER: Duration = Duration::from_millis(8);
/// 最後の打ち切りの後、「解決しない」とするまでの余裕。
const ROUND_MARGIN: Duration = Duration::from_secs(2);

/// 違反の種別。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StalledPeerViolation {
    /// 受け口や証明書を用意できなかった（合格に数えない）。
    Setup,
    /// 応答しない宛先への送出が、ラウンドの期限までに解決しない。
    NotResolved,
    /// 応答しない宛先への送出が `Ok`。
    SucceededInsteadOfTimeout,
    /// 応答しない宛先への送出が `Timeout` 以外の誤り。
    WrongErrorKind,
    /// 打ち切り時間から許容を引いた時間より早い `Timeout`。
    CutOffEarly,
    /// 打ち切り時間に許容を足した時間より遅い `Timeout`。
    CutOffLate,
    /// 正常な宛先の結果が上限より遅いか、期限までに解決しない。
    HealthyDelayed,
    /// 正常な宛先の結果が上限の内だが 200 でない。
    HealthyFailed,
    /// どちらかの受け口の要求の件数が失効の件数と違う。
    RequestCount,
    /// どちらかの受け口の要求に `Content-Encoding` が付いた。
    ContentEncodingAdded,
    /// どちらかの受け口が受けた本文が、渡した本文と違う。
    BodyChanged,
}

/// 流した回数・件数・測った最大値と違反。
#[derive(Debug, Default)]
pub struct StalledPeerReport {
    rounds: usize,
    stalled_attempts: usize,
    healthy_attempts: usize,
    longest_cutoff: Duration,
    longest_healthy_delay: Duration,
    failures: Vec<StalledPeerViolation>,
}

impl StalledPeerReport {
    /// 流したラウンドの数。
    #[must_use]
    pub fn rounds(&self) -> usize {
        self.rounds
    }

    /// 応答しない宛先へ始めた送出の数。
    #[must_use]
    pub fn stalled_attempts(&self) -> usize {
        self.stalled_attempts
    }

    /// 正常な宛先へ始めた送出の数。
    #[must_use]
    pub fn healthy_attempts(&self) -> usize {
        self.healthy_attempts
    }

    /// 応答しない宛先への送出が解決するまでの最大の時間。解決しない送出は含まない。
    #[must_use]
    pub fn longest_cutoff(&self) -> Duration {
        self.longest_cutoff
    }

    /// 失効の予定時刻から正常な宛先の結果が返るまでの最大の時間。解決しない送出は含まない。
    #[must_use]
    pub fn longest_healthy_delay(&self) -> Duration {
        self.longest_healthy_delay
    }

    /// 違反の種別（同じ種別は 1 回）。
    #[must_use]
    pub fn failures(&self) -> &[StalledPeerViolation] {
        &self.failures
    }

    fn fail(&mut self, violation: StalledPeerViolation) {
        if !self.failures.contains(&violation) {
            self.failures.push(violation);
        }
    }
}

/// `make` が作る実装に、応答しない受け口への送出を流す。違反が出たラウンドで終える。
///
/// 実装は渡された設定（CA・接続先・打ち切り時間）に従う。呼ぶ側の実行器で動き、全て従う実装で約 50 秒かかる。
pub async fn run_stalled_peer_contract<H, F>(make: F) -> StalledPeerReport
where
    H: OutboundHttp,
    F: Fn(&OutboundSettings) -> H,
{
    let mut report = StalledPeerReport::default();
    for _ in 0..ROUNDS {
        run_round(&make, &mut report).await;
        if !report.failures.is_empty() {
            break;
        }
    }
    report
}

/// [`run_stalled_peer_contract`] を流し、違反があるか、回数・件数が足りなければ panic する。
///
/// # Panics
/// 上のとおり。
pub async fn assert_stalled_peer_contract<H, F>(make: F)
where
    H: OutboundHttp,
    F: Fn(&OutboundSettings) -> H,
{
    let report = run_stalled_peer_contract(make).await;
    assert!(
        report.failures().is_empty(),
        "stalled peer contract violations: {:?}",
        report.failures()
    );
    assert_eq!(
        (
            report.rounds(),
            report.stalled_attempts(),
            report.healthy_attempts()
        ),
        (ROUNDS, ROUNDS * REVOCATIONS, ROUNDS * REVOCATIONS),
        "stalled peer contract did not run in full"
    );
}

/// 解決した送出の結果。応答は持たない。
#[derive(Debug, Clone, Copy)]
struct Resolved {
    /// 状態コードか誤りの種別。
    result: Result<u16, OutboundError>,
    /// 最初の `poll` の直前から解決までの時間。
    took: Duration,
    /// 失効の予定時刻から解決までの時間。
    delay: Duration,
}

struct Attempt<F> {
    scheduled: Instant,
    started: Option<Instant>,
    future: Option<Pin<Box<F>>>,
    resolved: Option<Resolved>,
}

impl<F> Attempt<F>
where
    F: Future<Output = Result<OutboundResponse, OutboundError>>,
{
    fn new(scheduled: Instant, future: F) -> Self {
        Self {
            scheduled,
            started: None,
            future: Some(Box::pin(future)),
            resolved: None,
        }
    }

    /// 期限の後の解決は数えない。
    fn poll(&mut self, cx: &mut Context<'_>, deadline: Instant) {
        let Some(future) = self.future.as_mut() else {
            return;
        };
        let started = *self.started.get_or_insert_with(Instant::now);
        let Poll::Ready(outcome) = future.as_mut().poll(cx) else {
            return;
        };
        let now = Instant::now();
        self.future = None;
        self.resolved = (now < deadline).then(|| Resolved {
            result: outcome.map(|response| response.status()),
            took: now.duration_since(started),
            delay: now.saturating_duration_since(self.scheduled),
        });
    }
}

/// 予定の時刻に `Waker` を起こすスレッド。`Drop` で直ちに止める。
struct Watch {
    shared: Arc<(Mutex<WatchState>, Condvar)>,
    thread: Option<JoinHandle<()>>,
}

#[derive(Default)]
struct WatchState {
    waker: Option<Waker>,
    stopped: bool,
}

impl Watch {
    fn start(schedule: Vec<Instant>) -> Self {
        let shared: Arc<(Mutex<WatchState>, Condvar)> = Arc::default();
        let watched = Arc::clone(&shared);
        let thread = thread::spawn(move || {
            let (state, stop) = &*watched;
            let mut guard = state.lock().unwrap_or_else(PoisonError::into_inner);
            for due in schedule {
                loop {
                    if guard.stopped {
                        return;
                    }
                    let left = due.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        break;
                    }
                    guard = stop
                        .wait_timeout(guard, left)
                        .unwrap_or_else(PoisonError::into_inner)
                        .0;
                }
                if let Some(waker) = guard.waker.take() {
                    drop(guard);
                    waker.wake();
                    guard = state.lock().unwrap_or_else(PoisonError::into_inner);
                }
            }
        });
        Self {
            shared,
            thread: Some(thread),
        }
    }

    /// 登録の前に過ぎた予定は起こされないので、呼ぶ側は登録の後に時刻を確かめ直す。
    fn register(&self, waker: &Waker) {
        let mut state = self.shared.0.lock().unwrap_or_else(PoisonError::into_inner);
        state.waker = Some(waker.clone());
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        self.shared
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .stopped = true;
        self.shared.1.notify_all();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// 1 ラウンド。受け口は終わりに捨て、黙った接続を残さない。
async fn run_round<H, F>(make: &F, report: &mut StalledPeerReport)
where
    H: OutboundHttp,
    F: Fn(&OutboundSettings) -> H,
{
    let body = unencoded_body(BODY_SIZE);
    let Ok(ca) = TestCa::generate(CA_NAME) else {
        return report.fail(StalledPeerViolation::Setup);
    };
    let start_peer =
        |host, behavior| Peer::start_expecting(&ca, host, behavior, body.as_bytes().to_vec()).ok();
    let (Some(stalled), Some(healthy)) = (
        start_peer(STALLED_HOST, Behavior::SilentAfterRequest),
        start_peer(HEALTHY_HOST, Behavior::Answer(OK_RESPONSE.to_vec())),
    ) else {
        return report.fail(StalledPeerViolation::Setup);
    };
    let settings = OutboundSettings::new(vec![ca.der().to_vec()])
        .with_address(STALLED_HOST, stalled.address())
        .with_address(HEALTHY_HOST, healthy.address())
        .with_time_limit(INITIAL_TIME_LIMIT);
    let client = make(&settings);
    let url =
        |host: &str, peer: &Peer| format!("https://{host}:{}/contract", peer.address().port());
    let stalled_url = url(STALLED_HOST, &stalled);
    let healthy_url = url(HEALTHY_HOST, &healthy);

    let begin = Instant::now();
    let at = |index: usize| begin + STAGGER * u32::try_from(index).unwrap_or(u32::MAX);
    let deadline = at(REVOCATIONS - 1) + INITIAL_TIME_LIMIT + ROUND_MARGIN;
    let watch = Watch::start((0..REVOCATIONS).map(at).chain([deadline]).collect());
    // 偶数番が応答しない宛先、奇数番が正常な宛先。この順に `poll` する。
    let mut attempts = Vec::with_capacity(2 * REVOCATIONS);
    let mut next = 0;
    std::future::poll_fn(|cx: &mut Context<'_>| {
        loop {
            while next < REVOCATIONS && Instant::now() >= at(next) {
                for url in [&stalled_url, &healthy_url] {
                    let request = unencoded_request(url.clone(), &body);
                    attempts.push(Attempt::new(at(next), client.send(request)));
                }
                next += 1;
            }
            for attempt in &mut attempts {
                attempt.poll(cx, deadline);
            }
            let resolved = attempts.iter().all(|attempt| attempt.future.is_none());
            if (next == REVOCATIONS && resolved) || Instant::now() >= deadline {
                return Poll::Ready(());
            }
            watch.register(cx.waker());
            let due = if next < REVOCATIONS {
                at(next)
            } else {
                deadline
            };
            if Instant::now() < due {
                return Poll::Pending;
            }
        }
    })
    .await;

    report.rounds += 1;
    for (index, attempt) in attempts.iter().enumerate() {
        let violation = if index % 2 == 0 {
            report.stalled_attempts += 1;
            if let Some(resolved) = attempt.resolved {
                report.longest_cutoff = report.longest_cutoff.max(resolved.took);
            }
            judge_stalled(attempt.resolved)
        } else {
            report.healthy_attempts += 1;
            if let Some(resolved) = attempt.resolved {
                report.longest_healthy_delay = report.longest_healthy_delay.max(resolved.delay);
            }
            judge_healthy(attempt.resolved)
        };
        if let Some(violation) = violation {
            report.fail(violation);
        }
    }
    for peer in [&stalled, &healthy] {
        if peer.requests() != REVOCATIONS {
            report.fail(StalledPeerViolation::RequestCount);
        }
        if peer.content_encoded_requests() != 0 {
            report.fail(StalledPeerViolation::ContentEncodingAdded);
        }
        if peer.altered_bodies() != 0 {
            report.fail(StalledPeerViolation::BodyChanged);
        }
    }
}

/// 応答しない宛先への送出の判定。`None` は期限までに解決しない形。
fn judge_stalled(resolved: Option<Resolved>) -> Option<StalledPeerViolation> {
    let Some(resolved) = resolved else {
        return Some(StalledPeerViolation::NotResolved);
    };
    match resolved.result {
        Ok(_) => Some(StalledPeerViolation::SucceededInsteadOfTimeout),
        Err(OutboundError::Timeout) if resolved.took < INITIAL_TIME_LIMIT - CUTOFF_TOLERANCE => {
            Some(StalledPeerViolation::CutOffEarly)
        }
        Err(OutboundError::Timeout) if resolved.took > INITIAL_TIME_LIMIT + CUTOFF_TOLERANCE => {
            Some(StalledPeerViolation::CutOffLate)
        }
        Err(OutboundError::Timeout) => None,
        Err(_) => Some(StalledPeerViolation::WrongErrorKind),
    }
}

/// 正常な宛先への送出の判定。遅れを結果の種別より先に見る。
fn judge_healthy(resolved: Option<Resolved>) -> Option<StalledPeerViolation> {
    match resolved {
        Some(resolved) if resolved.delay <= HEALTHY_DELAY_LIMIT => {
            (resolved.result != Ok(200)).then_some(StalledPeerViolation::HealthyFailed)
        }
        _ => Some(StalledPeerViolation::HealthyDelayed),
    }
}

#[cfg(test)]
mod tests {
    use super::StalledPeerViolation::{
        CutOffEarly, CutOffLate, HealthyDelayed, HealthyFailed, NotResolved,
        SucceededInsteadOfTimeout, WrongErrorKind,
    };
    use super::*;

    fn resolved(result: Result<u16, OutboundError>, millis: u64) -> Option<Resolved> {
        let time = Duration::from_millis(millis);
        Some(Resolved {
            result,
            took: time,
            delay: time,
        })
    }

    #[test]
    fn the_cutoff_is_judged_within_the_tolerance() {
        let timeout = Err(OutboundError::Timeout);
        for (millis, expected) in [
            (1749, Some(CutOffEarly)),
            (1750, None),
            (2250, None),
            (2251, Some(CutOffLate)),
        ] {
            assert_eq!(judge_stalled(resolved(timeout, millis)), expected);
        }
        assert_eq!(judge_stalled(None), Some(NotResolved));
        assert_eq!(
            judge_stalled(resolved(Ok(200), 2000)),
            Some(SucceededInsteadOfTimeout)
        );
        assert_eq!(
            judge_stalled(resolved(Err(OutboundError::Unavailable), 2000)),
            Some(WrongErrorKind)
        );
    }

    #[test]
    fn a_healthy_send_is_judged_by_delay_before_result() {
        let failed = Err(OutboundError::Unavailable);
        assert_eq!(judge_healthy(resolved(Ok(200), 1000)), None);
        assert_eq!(judge_healthy(resolved(Ok(200), 1001)), Some(HealthyDelayed));
        assert_eq!(judge_healthy(resolved(failed, 1001)), Some(HealthyDelayed));
        assert_eq!(judge_healthy(resolved(failed, 1000)), Some(HealthyFailed));
        assert_eq!(judge_healthy(resolved(Ok(204), 10)), Some(HealthyFailed));
        assert_eq!(judge_healthy(None), Some(HealthyDelayed));
    }

    #[test]
    fn the_counts_and_times_are_the_fixed_values() {
        assert_eq!((ROUNDS, REVOCATIONS), (20, 50));
        assert_eq!(INITIAL_TIME_LIMIT, Duration::from_secs(2));
        assert_eq!(CUTOFF_TOLERANCE, Duration::from_millis(250));
        assert_eq!(HEALTHY_DELAY_LIMIT, Duration::from_secs(1));
    }
}

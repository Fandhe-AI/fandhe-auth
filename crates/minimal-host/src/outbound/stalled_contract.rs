//! 応答しない受け口への送出の契約テストの入口（`HOST-7` の (3)。`TASK-401`）。
//!
//! 失効の通知の宛先に応答しない受け口が混じっても、全ての送出が打ち切り時間で切れ、正常な受け口への送出が
//! 遅れないことを見る。同じクライアントで 1 秒ごとに送る生存確認の到着の間隔と、1 ラウンド目の打ち切りの後の
//! 再送の到着の遅れも見る。再送は URL の末尾の番号で 1 件ずつ見分ける。回数・件数・時間の値はここが持ち、引数で受けない（`D-2026-12-24-8`）。
//! 許容・上限・間隔は PoC や TASK の値を使う試験の値で、要件の値にするかは人が決める（〔提案〕）。
//! 1 回（ラウンド）ごとに CA・受け口・クライアントを作り直し、ラウンド内の全ての送出を 1 つのクライアントに通す。
//! 測る時間は呼ぶ側の実行器の中の値で、本番の実測ではない。`poll` の中で塞ぎ続ける実装は検出できない。
//! 〔モック〕の結果で、上の ID を満たした根拠にも確定にもしない（`ACPT-7`）。

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use fandhe_auth_core::outbound_http::{
    OutboundError, OutboundHttp, OutboundMethod, OutboundRequest, OutboundResponse,
};

use super::cert::TestCa;
use super::contract::{unencoded_body, unencoded_request};
use super::peer::{Behavior, OK_RESPONSE, Peer};
use super::{INITIAL_TIME_LIMIT, OutboundSettings};

const STALLED_HOST: &str = "stalled.test";
const HEALTHY_HOST: &str = "peer.test";
const HEARTBEAT_HOST: &str = "heartbeat.test";
const CA_NAME: &str = "stalled peer contract ca";
const BODY_SIZE: usize = 32;

const ROUNDS: usize = 20;
/// 1 ラウンドの失効の件数。失効 1 件ごとに、応答しない宛先と正常な宛先へ 1 回ずつ送る。
const REVOCATIONS: usize = 50;
/// 打ち切り時間（[`INITIAL_TIME_LIMIT`]）の前後の許容。
const CUTOFF_TOLERANCE: Duration = Duration::from_millis(250);
/// 失効の予定時刻から正常な受け口の応答が返るまでの上限（`T_send`）。再送が予定から受け口に届くまでの上限にも使う。
const HEALTHY_DELAY_LIMIT: Duration = Duration::from_secs(1);
/// 失効の間隔。
const STAGGER: Duration = Duration::from_millis(8);
/// 最後の打ち切りの後、「解決しない」とするまでの余裕。
const ROUND_MARGIN: Duration = Duration::from_secs(2);
/// 生存確認の間隔（PoC の固定値）。
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(1);
/// 生存確認の到着の間隔が [`HEARTBEAT_INTERVAL`] を超えてよい幅。
const HEARTBEAT_TOLERANCE: Duration = Duration::from_millis(250);
/// 打ち切りから再送までの間隔（`TASK-390` の最初の間隔。ばらつきなし）。
const RESEND_INTERVAL: Duration = Duration::from_secs(1);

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
    /// 応答しない受け口か正常な受け口の要求の件数が、始めた送出の数と違う。
    RequestCount,
    /// どちらかの受け口の要求に `Content-Encoding` が付いた。
    ContentEncodingAdded,
    /// どちらかの受け口が受けた本文が、渡した本文と違う。
    BodyChanged,
    /// 生存確認が 200 以外か未解決、または受け口の件数が始めた数と違う。
    HeartbeatFailed,
    /// 生存確認の受け口への到着の間隔が上限を超えた。
    HeartbeatIntervalExceeded,
    /// 再送が予定から 1 秒より遅れて届いたか、届いていない再送がある。
    ResendDelayed,
}

/// 流した回数・件数・測った最大値と違反。
#[derive(Debug, Default)]
pub struct StalledPeerReport {
    rounds: usize,
    stalled_attempts: usize,
    healthy_attempts: usize,
    longest_cutoff: Duration,
    longest_healthy_delay: Duration,
    heartbeats: usize,
    longest_heartbeat_interval: Duration,
    resent_attempts: usize,
    longest_resend_delay: Duration,
    failures: Vec<StalledPeerViolation>,
}

impl StalledPeerReport {
    /// 流したラウンドの数。
    #[must_use]
    pub fn rounds(&self) -> usize {
        self.rounds
    }

    /// 応答しない宛先へ始めた最初の送出の数。再送は含まない。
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

    /// 始めた生存確認の数。
    #[must_use]
    pub fn heartbeats(&self) -> usize {
        self.heartbeats
    }

    /// 生存確認の到着の間隔の最大。ラウンドの開始と、失効の送出が全て解決した時刻との間も数える。
    #[must_use]
    pub fn longest_heartbeat_interval(&self) -> Duration {
        self.longest_heartbeat_interval
    }

    /// 応答しない宛先へ始めた再送の数。
    #[must_use]
    pub fn resent_attempts(&self) -> usize {
        self.resent_attempts
    }

    /// 再送ごとの、予定時刻から受け口に届くまでの時間の最大。届いていない再送があるときは数えない。
    #[must_use]
    pub fn longest_resend_delay(&self) -> Duration {
        self.longest_resend_delay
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

/// `make` が作る実装に、応答しない受け口への送出と生存確認を流す。違反が出たラウンドで終える。
/// 再送は、最初の送出に違反が無い 1 ラウンド目だけ流す。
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
            report.healthy_attempts(),
            report.resent_attempts()
        ),
        (
            ROUNDS,
            ROUNDS * REVOCATIONS,
            ROUNDS * REVOCATIONS,
            REVOCATIONS
        ),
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
    /// 送出（失効・生存確認・再送）の予定時刻から解決までの時間。
    delay: Duration,
    /// 解決した時刻。
    at: Instant,
}

/// 送出の種別。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Stalled,
    Healthy,
    Heartbeat,
    /// 値は再送の番号（予定の時刻順）。
    Resend(usize),
}

struct Attempt<F> {
    kind: Kind,
    scheduled: Instant,
    started: Option<Instant>,
    future: Option<Pin<Box<F>>>,
    resolved: Option<Resolved>,
}

impl<F> Attempt<F>
where
    F: Future<Output = Result<OutboundResponse, OutboundError>>,
{
    fn new(kind: Kind, scheduled: Instant, future: F) -> Self {
        Self {
            kind,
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
            at: now,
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

/// `sends`（時刻順）を予定の時刻に始め、全て解決するか `deadline` まで流す。
///
/// `sends` が残るか、生存確認以外の送出が未解決の間は、`beat` から 1 秒ごとに生存確認も始める。`beat` は次の予定で、次の呼び出しへ引き継ぐ。
async fn drive<F>(
    sends: &[(Instant, Kind)],
    deadline: Instant,
    beat: &mut Instant,
    attempts: &mut Vec<Attempt<F>>,
    send: &impl Fn(Kind) -> F,
) where
    F: Future<Output = Result<OutboundResponse, OutboundError>>,
{
    let beats = std::iter::successors(Some(*beat), |at| Some(*at + HEARTBEAT_INTERVAL))
        .take_while(|at| *at < deadline);
    let mut schedule: Vec<Instant> = sends
        .iter()
        .map(|(at, _)| *at)
        .chain(beats)
        .chain([deadline])
        .collect();
    schedule.sort_unstable();
    let watch = Watch::start(schedule);
    let mut next = 0;
    std::future::poll_fn(|cx: &mut Context<'_>| {
        loop {
            let beating = |next: usize, attempts: &[Attempt<F>]| {
                next < sends.len()
                    || attempts
                        .iter()
                        .any(|a| a.kind != Kind::Heartbeat && a.future.is_some())
            };
            if beating(next, attempts) {
                while *beat < deadline && Instant::now() >= *beat {
                    let kind = Kind::Heartbeat;
                    attempts.push(Attempt::new(kind, *beat, send(kind)));
                    *beat += HEARTBEAT_INTERVAL;
                }
            }
            while let Some(&(at, kind)) = sends.get(next) {
                if Instant::now() < at {
                    break;
                }
                attempts.push(Attempt::new(kind, at, send(kind)));
                next += 1;
            }
            for attempt in attempts.iter_mut() {
                attempt.poll(cx, deadline);
            }
            let resolved = attempts.iter().all(|attempt| attempt.future.is_none());
            if (next == sends.len() && resolved) || Instant::now() >= deadline {
                return Poll::Ready(());
            }
            watch.register(cx.waker());
            let due = sends
                .get(next)
                .map(|(at, _)| *at)
                .into_iter()
                .chain(beating(next, attempts).then_some(*beat))
                .fold(deadline, Instant::min);
            if Instant::now() < due {
                return Poll::Pending;
            }
        }
    })
    .await;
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
    let answer = || Behavior::Answer(OK_RESPONSE.to_vec());
    // 生存確認は本文を持たないので、件数の照合を分けるために受け口も分ける。
    let (Some(stalled), Some(healthy), Ok(heartbeat)) = (
        start_peer(STALLED_HOST, Behavior::SilentAfterRequest),
        start_peer(HEALTHY_HOST, answer()),
        Peer::start(&ca, HEARTBEAT_HOST, answer()),
    ) else {
        return report.fail(StalledPeerViolation::Setup);
    };
    let settings = OutboundSettings::new(vec![ca.der().to_vec()])
        .with_address(STALLED_HOST, stalled.address())
        .with_address(HEALTHY_HOST, healthy.address())
        .with_address(HEARTBEAT_HOST, heartbeat.address())
        .with_time_limit(INITIAL_TIME_LIMIT);
    let client = make(&settings);
    let url =
        |host: &str, peer: &Peer| format!("https://{host}:{}/contract", peer.address().port());
    let stalled_url = url(STALLED_HOST, &stalled);
    let healthy_url = url(HEALTHY_HOST, &healthy);
    let heartbeat_url = url(HEARTBEAT_HOST, &heartbeat);
    let send = |kind: Kind| {
        let request = match kind {
            Kind::Stalled => unencoded_request(stalled_url.clone(), &body),
            // 本文は受け口が照合するので変えず、URL の末尾の番号で見分ける。
            Kind::Resend(number) => unencoded_request(format!("{stalled_url}/{number}"), &body),
            Kind::Healthy => unencoded_request(healthy_url.clone(), &body),
            Kind::Heartbeat => OutboundRequest::new(OutboundMethod::Post, heartbeat_url.clone()),
        };
        client.send(request)
    };

    let begin = Instant::now();
    let at = |index: usize| begin + STAGGER * u32::try_from(index).unwrap_or(u32::MAX);
    let deadline = at(REVOCATIONS - 1) + INITIAL_TIME_LIMIT + ROUND_MARGIN;
    // 失効 1 件ごとに、応答しない宛先、正常な宛先の順。
    let sends: Vec<(Instant, Kind)> = (0..REVOCATIONS)
        .flat_map(|index| [(at(index), Kind::Stalled), (at(index), Kind::Healthy)])
        .collect();
    let mut beat = begin;
    let mut attempts = Vec::new();
    drive(&sends, deadline, &mut beat, &mut attempts, &send).await;

    report.rounds += 1;
    judge_attempts(&attempts, report);
    check_peer(&stalled, REVOCATIONS, report);
    check_peer(&healthy, REVOCATIONS, report);
    let end = window_end(&attempts, deadline);
    check_heartbeats(&heartbeat, &attempts, begin, end, report);
    if report.rounds != 1 || !report.failures.is_empty() {
        return;
    }

    // ここに来るのは、応答しない宛先の全てが打ち切りで解決したときだけ。
    let mut planned: Vec<Instant> = attempts
        .iter()
        .filter(|attempt| attempt.kind == Kind::Stalled)
        .filter_map(|attempt| attempt.resolved.map(|r| r.at + RESEND_INTERVAL))
        .collect();
    planned.sort_unstable();
    let resends: Vec<(Instant, Kind)> = planned
        .iter()
        .enumerate()
        .map(|(number, at)| (*at, Kind::Resend(number)))
        .collect();
    let deadline = planned.last().copied().unwrap_or(end) + INITIAL_TIME_LIMIT + ROUND_MARGIN;
    let first = attempts.len();
    drive(&resends, deadline, &mut beat, &mut attempts, &send).await;

    judge_attempts(&attempts[first..], report);
    check_peer(&stalled, 2 * REVOCATIONS, report);
    check_peer(&healthy, REVOCATIONS, report);
    let delay = longest_resend_delay(&planned, &stalled.numbered_arrivals());
    report.longest_resend_delay = report
        .longest_resend_delay
        .max(delay.unwrap_or(Duration::ZERO));
    if let Some(violation) = judge_resend_delay(delay) {
        report.fail(violation);
    }
    let end = window_end(&attempts[first..], deadline);
    check_heartbeats(&heartbeat, &attempts, begin, end, report);
}

/// 送出ごとの判定と件数の記録。生存確認の結果は [`check_heartbeats`] が見る。
fn judge_attempts<F>(attempts: &[Attempt<F>], report: &mut StalledPeerReport) {
    for attempt in attempts {
        let violation = match attempt.kind {
            Kind::Stalled | Kind::Resend(_) => {
                if attempt.kind == Kind::Stalled {
                    report.stalled_attempts += 1;
                } else {
                    report.resent_attempts += 1;
                }
                if let Some(resolved) = attempt.resolved {
                    report.longest_cutoff = report.longest_cutoff.max(resolved.took);
                }
                judge_stalled(attempt.resolved)
            }
            Kind::Healthy => {
                report.healthy_attempts += 1;
                if let Some(resolved) = attempt.resolved {
                    report.longest_healthy_delay = report.longest_healthy_delay.max(resolved.delay);
                }
                judge_healthy(attempt.resolved)
            }
            Kind::Heartbeat => {
                report.heartbeats += 1;
                None
            }
        };
        if let Some(violation) = violation {
            report.fail(violation);
        }
    }
}

fn check_peer(peer: &Peer, requests: usize, report: &mut StalledPeerReport) {
    if peer.requests() != requests {
        report.fail(StalledPeerViolation::RequestCount);
    }
    if peer.content_encoded_requests() != 0 {
        report.fail(StalledPeerViolation::ContentEncodingAdded);
    }
    if peer.altered_bodies() != 0 {
        report.fail(StalledPeerViolation::BodyChanged);
    }
}

/// 生存確認以外の送出が全て解決した時刻。解決しないものがあれば `deadline`。
fn window_end<F>(attempts: &[Attempt<F>], deadline: Instant) -> Instant {
    attempts
        .iter()
        .filter(|attempt| attempt.kind != Kind::Heartbeat)
        .map(|attempt| attempt.resolved.map_or(deadline, |resolved| resolved.at))
        .max()
        .unwrap_or(deadline)
}

/// `begin` から `end` までの生存確認を、結果・受け口の件数・到着の間隔で判定する。
fn check_heartbeats<F>(
    peer: &Peer,
    attempts: &[Attempt<F>],
    begin: Instant,
    end: Instant,
    report: &mut StalledPeerReport,
) {
    let mut beats = attempts
        .iter()
        .filter(|attempt| attempt.kind == Kind::Heartbeat);
    let failed = beats.any(|a| a.resolved.is_none_or(|r| r.result != Ok(200)));
    if failed || peer.requests() != count_heartbeats(attempts) {
        report.fail(StalledPeerViolation::HeartbeatFailed);
    }
    let gap = longest_gap(begin, &peer.arrivals(), end);
    report.longest_heartbeat_interval = report.longest_heartbeat_interval.max(gap);
    if let Some(violation) = judge_heartbeat_gap(gap) {
        report.fail(violation);
    }
}

/// このラウンドで始めた生存確認の数。
fn count_heartbeats<F>(attempts: &[Attempt<F>]) -> usize {
    attempts
        .iter()
        .filter(|attempt| attempt.kind == Kind::Heartbeat)
        .count()
}

/// `begin`、各到着、`end` の隣り合う差の最大。`end` より後の到着は `end` に丸める。
fn longest_gap(begin: Instant, arrivals: &[Instant], end: Instant) -> Duration {
    let mut last = begin;
    let mut longest = Duration::ZERO;
    for at in arrivals.iter().map(|at| (*at).min(end)).chain([end]) {
        longest = longest.max(at.saturating_duration_since(last));
        last = last.max(at);
    }
    longest
}

/// 番号が同じ予定と到着の差の最大。件数が違うか、到着の無い番号があれば `None`。
fn longest_resend_delay(planned: &[Instant], arrived: &[(usize, Instant)]) -> Option<Duration> {
    if planned.len() != arrived.len() {
        return None;
    }
    planned
        .iter()
        .enumerate()
        .try_fold(Duration::ZERO, |longest, (number, planned)| {
            let (_, at) = arrived.iter().find(|(found, _)| *found == number)?;
            Some(longest.max(at.saturating_duration_since(*planned)))
        })
}

fn judge_heartbeat_gap(gap: Duration) -> Option<StalledPeerViolation> {
    (gap > HEARTBEAT_INTERVAL + HEARTBEAT_TOLERANCE)
        .then_some(StalledPeerViolation::HeartbeatIntervalExceeded)
}

/// `None` は予定と到着の件数が揃わない形で、違反にする。
fn judge_resend_delay(delay: Option<Duration>) -> Option<StalledPeerViolation> {
    delay
        .is_none_or(|delay| delay > HEALTHY_DELAY_LIMIT)
        .then_some(StalledPeerViolation::ResendDelayed)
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
        CutOffEarly, CutOffLate, HealthyDelayed, HealthyFailed, HeartbeatIntervalExceeded,
        NotResolved, ResendDelayed, SucceededInsteadOfTimeout, WrongErrorKind,
    };
    use super::*;

    fn resolved(result: Result<u16, OutboundError>, millis: u64) -> Option<Resolved> {
        let time = Duration::from_millis(millis);
        Some(Resolved {
            result,
            took: time,
            delay: time,
            at: Instant::now(),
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

    fn after(begin: Instant, millis: &[u64]) -> Vec<Instant> {
        millis
            .iter()
            .map(|millis| begin + Duration::from_millis(*millis))
            .collect()
    }

    #[test]
    fn the_heartbeat_gap_counts_both_ends_of_the_window() {
        let begin = Instant::now();
        for (arrivals, end, expected) in [
            (&[0, 1000, 2000][..], 2400, 1000),
            (&[0, 1250], 1300, 1250),
            (&[0, 1251], 1300, 1251),
            // 到着が無い、先頭だけ遅い、末尾が空く。
            (&[], 2400, 2400),
            (&[1500, 2000], 2400, 1500),
            (&[0, 100], 2400, 2300),
            // 終わりより後の到着は終わりに丸める。
            (&[0, 5000, 5100], 2400, 2400),
        ] {
            let arrivals = after(begin, arrivals);
            let end = begin + Duration::from_millis(end);
            assert_eq!(
                longest_gap(begin, &arrivals, end),
                Duration::from_millis(expected)
            );
        }
    }

    #[test]
    fn the_resend_delay_pairs_plans_and_arrivals() {
        let begin = Instant::now();
        let planned = after(begin, &[1000, 1010]);
        for (arrived, expected) in [
            (&[(0, 1000), (1, 1010)][..], Some(0)),
            (&[(0, 2000), (1, 2011)], Some(1001)),
            (&[(0, 990), (1, 1500)], Some(490)),
            // 早い予定の 1 件だけが遅い。届いた順ではなく番号で対にする。
            (&[(1, 1010), (0, 2300)], Some(1300)),
            (&[(0, 1000)], None),
            (&[(0, 1000), (1, 1010), (2, 1020)], None),
            // 件数は同じでも、同じ番号が重なれば到着の無い番号がある。
            (&[(0, 1000), (0, 1010)], None),
        ] {
            let arrived: Vec<(usize, Instant)> = arrived
                .iter()
                .map(|(number, millis)| (*number, begin + Duration::from_millis(*millis)))
                .collect();
            assert_eq!(
                longest_resend_delay(&planned, &arrived),
                expected.map(Duration::from_millis)
            );
        }
    }

    #[test]
    fn the_heartbeat_gap_and_the_resend_delay_are_judged_at_the_limits() {
        let millis = Duration::from_millis;
        assert_eq!(judge_heartbeat_gap(millis(1250)), None);
        assert_eq!(
            judge_heartbeat_gap(millis(1251)),
            Some(HeartbeatIntervalExceeded)
        );
        assert_eq!(judge_resend_delay(Some(millis(1000))), None);
        assert_eq!(judge_resend_delay(Some(millis(1001))), Some(ResendDelayed));
        assert_eq!(judge_resend_delay(None), Some(ResendDelayed));
    }

    #[test]
    fn the_counts_and_times_are_the_fixed_values() {
        assert_eq!((ROUNDS, REVOCATIONS), (20, 50));
        assert_eq!(INITIAL_TIME_LIMIT, Duration::from_secs(2));
        assert_eq!(CUTOFF_TOLERANCE, Duration::from_millis(250));
        assert_eq!(HEALTHY_DELAY_LIMIT, Duration::from_secs(1));
        assert_eq!(HEARTBEAT_INTERVAL, Duration::from_secs(1));
        assert_eq!(HEARTBEAT_TOLERANCE, Duration::from_millis(250));
        assert_eq!(RESEND_INTERVAL, Duration::from_secs(1));
    }
}

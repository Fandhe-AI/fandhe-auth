//! 応答しない受け口への送出の契約テストを、試験専用クライアントと変異に当てる（`HOST-7` の (3)。TASK-401）。
//!
//! 時間を測るので、ほかの試験と並走しない別のバイナリにする。この中では、変異と誤りを見る試験を 1 件ずつ流し、
//! それらと受け口・クライアントを共有しない全件の合格の試験（[`a_conforming_client_passes_the_stalled_peer_contract`]）
//! だけを並べて流す。
//! 〔モック〕の試験で、確定に数えない（`ACPT-7`）。

use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};
use std::time::Duration;

use fandhe_auth_core::outbound_http::{
    OutboundError, OutboundHttp, OutboundRequest, OutboundResponse,
};
use fandhe_auth_minimal_host::{
    OutboundSettings, StalledPeerReport, StalledPeerViolation, TestOutboundClient,
    assert_stalled_peer_contract, run_stalled_peer_contract,
};
use fandhe_auth_secret::SecretString;

/// 応答しない宛先の URL の先頭。変異はこれで宛先を見分ける。
const STALLED_PREFIX: &str = "https://stalled.test:";
const HEALTHY_PREFIX: &str = "https://peer.test:";
const HEARTBEAT_PREFIX: &str = "https://heartbeat.test:";

struct Unpark(Thread);

impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

fn block_on<T>(future: impl Future<Output = T>) -> T {
    let mut future = pin!(future);
    let waker = Waker::from(Arc::new(Unpark(thread::current())));
    loop {
        if let Poll::Ready(value) = future.as_mut().poll(&mut Context::from_waker(&waker)) {
            return value;
        }
        thread::park();
    }
}

/// 時間の測定を並走させない。
fn serial() -> MutexGuard<'static, ()> {
    static SERIAL: Mutex<()> = Mutex::new(());
    SERIAL.lock().unwrap_or_else(PoisonError::into_inner)
}

fn run<H: OutboundHttp>(make: impl Fn(&OutboundSettings) -> H) -> StalledPeerReport {
    let _serial = serial();
    block_on(run_stalled_peer_contract(make))
}

fn client(settings: &OutboundSettings) -> TestOutboundClient {
    TestOutboundClient::new(settings).expect("client")
}

/// 試験用クライアントは `OutboundHttp` を実装しないので、入口に渡すときに包む。
struct Port(TestOutboundClient);

impl OutboundHttp for Port {
    async fn send(&self, req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        self.0.send(req).await
    }
}

#[derive(Default)]
struct Gate {
    held: usize,
    waiting: Vec<Waker>,
}

/// スレッドを塞がずに待つ小さな枠。`held` が 0 になるまで待たせる。
#[derive(Clone, Default)]
struct Slots(Arc<Mutex<Gate>>);

impl Slots {
    fn hold(&self) -> Held {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).held += 1;
        Held(self.clone())
    }

    async fn wait_until_free(&self) {
        std::future::poll_fn(|cx| {
            let mut gate = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            if gate.held == 0 {
                Poll::Ready(())
            } else {
                gate.waiting.push(cx.waker().clone());
                Poll::Pending
            }
        })
        .await;
    }

    /// 1 本の枠を取る。取れるまで待つ。
    async fn acquire(&self) -> Held {
        std::future::poll_fn(|cx| {
            let mut gate = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            if gate.held == 0 {
                gate.held = 1;
                Poll::Ready(Held(self.clone()))
            } else {
                gate.waiting.push(cx.waker().clone());
                Poll::Pending
            }
        })
        .await
    }
}

struct Held(Slots);

impl Drop for Held {
    fn drop(&mut self) {
        let waiting = {
            let mut gate = self.0.0.lock().unwrap_or_else(PoisonError::into_inner);
            gate.held -= 1;
            std::mem::take(&mut gate.waiting)
        };
        for waker in waiting {
            waker.wake();
        }
    }
}

#[derive(Clone)]
enum Mutation {
    TimeoutAsSuccess,
    TimeoutAsOtherKind,
    HoldsHealthyWhileStalledRemain(Slots),
    HoldsHeartbeatWhileStalledRemain(Slots),
    LosesHeartbeatResult,
    SkipsHeartbeat,
    SendsOneAtATime(Slots),
    ResendsOnTimeout,
    AddsContentEncoding,
    ReplacesBody,
}

/// 同じ方法・ヘッダ・本文の要求。
fn copy_of(req: &OutboundRequest) -> OutboundRequest {
    let mut copy = OutboundRequest::new(req.method(), req.url());
    for (name, value) in req.headers() {
        copy = copy.with_header(name.clone(), SecretString::new(value.expose()));
    }
    match req.body() {
        Some(body) => copy.with_body(SecretString::new(body.expose())),
        None => copy,
    }
}

/// 応答しない宛先への送出は枠を持ち、`held_back` で始まる宛先は枠が空くまで待たせる。
async fn hold_back(slots: &Slots, req: &OutboundRequest, held_back: &str) -> Option<Held> {
    if req.url().starts_with(STALLED_PREFIX) {
        return Some(slots.hold());
    }
    if req.url().starts_with(held_back) {
        slots.wait_until_free().await;
    }
    None
}

struct Mutant {
    inner: TestOutboundClient,
    mutation: Mutation,
}

impl OutboundHttp for Mutant {
    async fn send(&self, req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        match &self.mutation {
            Mutation::TimeoutAsSuccess => match self.inner.send(req).await {
                Err(OutboundError::Timeout) => Ok(OutboundResponse::new(
                    200,
                    Vec::new(),
                    SecretString::new(""),
                )),
                other => other,
            },
            Mutation::TimeoutAsOtherKind => match self.inner.send(req).await {
                Err(OutboundError::Timeout) => Err(OutboundError::Unavailable),
                other => other,
            },
            Mutation::HoldsHealthyWhileStalledRemain(slots) => {
                let _held = hold_back(slots, &req, HEALTHY_PREFIX).await;
                self.inner.send(req).await
            }
            Mutation::HoldsHeartbeatWhileStalledRemain(slots) => {
                let _held = hold_back(slots, &req, HEARTBEAT_PREFIX).await;
                self.inner.send(req).await
            }
            Mutation::LosesHeartbeatResult => {
                let heartbeat = req.url().starts_with(HEARTBEAT_PREFIX);
                let result = self.inner.send(req).await;
                if heartbeat {
                    Err(OutboundError::Unavailable)
                } else {
                    result
                }
            }
            Mutation::SkipsHeartbeat => {
                if req.url().starts_with(HEARTBEAT_PREFIX) {
                    Ok(OutboundResponse::new(
                        200,
                        Vec::new(),
                        SecretString::new(""),
                    ))
                } else {
                    self.inner.send(req).await
                }
            }
            Mutation::SendsOneAtATime(slots) => {
                let _held = slots.acquire().await;
                self.inner.send(req).await
            }
            // `inner` の打ち切り時間を半分にしてあり、2 回の合計が設定の時間になる。
            Mutation::ResendsOnTimeout => {
                let again = copy_of(&req);
                match self.inner.send(req).await {
                    Err(OutboundError::Timeout) => self.inner.send(again).await,
                    other => other,
                }
            }
            Mutation::AddsContentEncoding => {
                let req = req.with_header("Content-Encoding", SecretString::new("identity"));
                self.inner.send(req).await
            }
            Mutation::ReplacesBody => {
                let req = req.with_body(SecretString::new("replaced"));
                self.inner.send(req).await
            }
        }
    }
}

fn run_mutant(mutation: &Mutation) -> StalledPeerReport {
    run(|settings| {
        let settings = match mutation {
            Mutation::ResendsOnTimeout => {
                settings.clone().with_time_limit(settings.time_limit() / 2)
            }
            _ => settings.clone(),
        };
        Mutant {
            inner: client(&settings),
            mutation: mutation.clone(),
        }
    })
}

/// 打ち切り時間の設定だけを変えた実装を流す。
fn run_with_limit(limit: fn(Duration) -> Duration) -> StalledPeerReport {
    run(|settings| {
        Port(client(
            &settings
                .clone()
                .with_time_limit(limit(settings.time_limit())),
        ))
    })
}

/// `HOST-7` の (3): 20 回 × 失効 50 件の全てが打ち切りの許容の内で切れ、正常な宛先は遅れない。
/// 回数と件数の照合は入口が行う。値の固定は入口の側の単体試験が見る。
/// 最も長いので、名前の順で先に始まるようにし、[`serial`] を取らない。
#[test]
fn a_conforming_client_passes_the_stalled_peer_contract() {
    block_on(assert_stalled_peer_contract(|settings| {
        Port(client(settings))
    }));
}

#[test]
#[should_panic(expected = "stalled peer contract violations")]
fn the_assert_entry_panics_on_a_violation() {
    let _serial = serial();
    block_on(assert_stalled_peer_contract(|settings| {
        Port(client(
            &settings.clone().with_time_limit(settings.time_limit() / 2),
        ))
    }));
}

#[test]
fn not_cutting_off_is_detected() {
    let report = run_with_limit(|_| Duration::from_secs(30));
    assert_eq!(report.failures(), [StalledPeerViolation::NotResolved]);
}

#[test]
fn cutting_off_late_is_detected() {
    let report = run_with_limit(|limit| limit + Duration::from_secs(1));
    assert_eq!(report.failures(), [StalledPeerViolation::CutOffLate]);
}

#[test]
fn cutting_off_early_is_detected() {
    let report = run_with_limit(|limit| limit / 2);
    assert_eq!(report.failures(), [StalledPeerViolation::CutOffEarly]);
}

#[test]
fn another_result_than_timeout_is_detected() {
    for (mutation, violation) in [
        (
            Mutation::TimeoutAsSuccess,
            StalledPeerViolation::SucceededInsteadOfTimeout,
        ),
        (
            Mutation::TimeoutAsOtherKind,
            StalledPeerViolation::WrongErrorKind,
        ),
    ] {
        assert_eq!(run_mutant(&mutation).failures(), [violation]);
    }
}

#[test]
fn holding_healthy_sends_behind_stalled_ones_is_detected() {
    let mutation = Mutation::HoldsHealthyWhileStalledRemain(Slots::default());
    assert_eq!(
        run_mutant(&mutation).failures(),
        [StalledPeerViolation::HealthyDelayed]
    );
}

#[test]
fn sending_one_at_a_time_is_detected() {
    let report = run_mutant(&Mutation::SendsOneAtATime(Slots::default()));
    assert!(
        report
            .failures()
            .contains(&StalledPeerViolation::HealthyDelayed)
    );
}

#[test]
fn resending_on_timeout_is_detected() {
    assert_eq!(
        run_mutant(&Mutation::ResendsOnTimeout).failures(),
        [StalledPeerViolation::RequestCount]
    );
}

#[test]
fn encoding_or_replacing_the_body_is_detected() {
    for (mutation, violation) in [
        (
            Mutation::AddsContentEncoding,
            StalledPeerViolation::ContentEncodingAdded,
        ),
        (Mutation::ReplacesBody, StalledPeerViolation::BodyChanged),
    ] {
        assert_eq!(run_mutant(&mutation).failures(), [violation]);
    }
}

#[test]
fn holding_heartbeats_behind_stalled_sends_is_detected() {
    let mutation = Mutation::HoldsHeartbeatWhileStalledRemain(Slots::default());
    assert_eq!(
        run_mutant(&mutation).failures(),
        [StalledPeerViolation::HeartbeatIntervalExceeded]
    );
}

#[test]
fn a_heartbeat_without_a_successful_result_is_detected() {
    assert_eq!(
        run_mutant(&Mutation::LosesHeartbeatResult).failures(),
        [StalledPeerViolation::HeartbeatFailed]
    );
    let skipped = run_mutant(&Mutation::SkipsHeartbeat);
    assert_eq!(skipped.failures().len(), 2);
    for violation in [
        StalledPeerViolation::HeartbeatFailed,
        StalledPeerViolation::HeartbeatIntervalExceeded,
    ] {
        assert!(skipped.failures().contains(&violation));
    }
}

/// 応答しない宛先への通算の番号が `delays` に当たる送出（1 ラウンド目の再送は 50 番から）を 1.25 秒待たせ、
/// 残りの 0.75 秒で打ち切る。打ち切りまでの時間は設定のままになる。
struct LateResend {
    usual: TestOutboundClient,
    short: TestOutboundClient,
    stalled_sends: Arc<AtomicUsize>,
    delays: fn(usize) -> bool,
}

impl OutboundHttp for LateResend {
    async fn send(&self, req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        let late = req.url().starts_with(STALLED_PREFIX)
            && (self.delays)(self.stalled_sends.fetch_add(1, Ordering::SeqCst));
        if !late {
            return self.usual.send(req).await;
        }
        let slots = Slots::default();
        let held = slots.hold();
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(1250));
            drop(held);
        });
        slots.wait_until_free().await;
        self.short.send(req).await
    }
}

fn run_late_resend(delays: fn(usize) -> bool) -> StalledPeerReport {
    let stalled_sends = Arc::new(AtomicUsize::new(0));
    run(|settings| LateResend {
        usual: client(settings),
        short: client(&settings.clone().with_time_limit(Duration::from_millis(750))),
        stalled_sends: Arc::clone(&stalled_sends),
        delays,
    })
}

#[test]
fn delaying_the_resend_is_detected() {
    let report = run_late_resend(|sent| sent >= 50);
    assert_eq!(report.failures(), [StalledPeerViolation::ResendDelayed]);
    assert_eq!(report.resent_attempts(), 50);
}

/// 予定が最も早い再送の 1 件だけが遅れる形。到着を予定と順位で対にすると見逃す。
#[test]
fn delaying_only_one_resend_is_detected() {
    let report = run_late_resend(|sent| sent == 50);
    assert_eq!(report.failures(), [StalledPeerViolation::ResendDelayed]);
    assert_eq!(report.resent_attempts(), 50);
    assert!(report.longest_resend_delay() >= Duration::from_millis(1250));
}

/// 応答しない宛先への通算 150 件目の送出（2 ラウンド目の最後）だけ、長い打ち切り時間の実装に通す。
struct LateOnce {
    usual: TestOutboundClient,
    late: TestOutboundClient,
    stalled_sends: Arc<AtomicUsize>,
}

impl OutboundHttp for LateOnce {
    async fn send(&self, req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        let late = req.url().starts_with(STALLED_PREFIX)
            && self.stalled_sends.fetch_add(1, Ordering::SeqCst) == 149;
        let client = if late { &self.late } else { &self.usual };
        client.send(req).await
    }
}

/// 最初の 1 件や 1 ラウンドだけを見ていないこと。
#[test]
fn a_single_late_cutoff_in_a_later_round_is_detected() {
    let stalled_sends = Arc::new(AtomicUsize::new(0));
    let report = run(|settings| LateOnce {
        usual: client(settings),
        late: client(
            &settings
                .clone()
                .with_time_limit(settings.time_limit() + Duration::from_secs(1)),
        ),
        stalled_sends: Arc::clone(&stalled_sends),
    });
    assert_eq!(report.failures(), [StalledPeerViolation::CutOffLate]);
    assert_eq!(report.rounds(), 2);
}

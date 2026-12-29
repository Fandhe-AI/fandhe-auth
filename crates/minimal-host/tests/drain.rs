//! 進行中の流れを待つ停止の試験（TASK-716・#8208）。待つ上限と見張りの時間は試験の値で、要件の値ではない。
//! 結果は〔仮想〕〔モック〕で、確定に数えない（`ACPT-7`）。

use std::fmt;
use std::future::Future;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::task::{Context, Poll, Waker};
use std::thread;
use std::time::{Duration, Instant};

use fandhe_auth_minimal_host::{
    AcceptedFlow, Decision, FixedAuthorizer, FixedClock, FixedHttp, FixedRng, HostError, HostPorts,
    HostState, MemorySink, MinimalHost, SessionCallError, SessionCallOutcome, StubSecrets,
};

mod host_config;

/// 返らないことを見る時間と、時間切れにさせる上限。
const SHORT: Duration = Duration::from_millis(50);
/// 返るはずの呼び出しの見張り。
const WATCHDOG: Duration = Duration::from_secs(5);
/// 見張りより長い上限（流れを手放すまで待つことを見る）。
const LONG: Duration = Duration::from_secs(60);

fn ports() -> HostPorts {
    HostPorts::new(
        FixedClock::new(1_000_000),
        FixedRng::seeded(1),
        FixedHttp::new(Ok(200)),
        StubSecrets::new(Vec::new()),
        MemorySink::new(Ok(())),
        FixedAuthorizer::new(Ok(Decision::Deny)),
    )
}

fn built() -> MinimalHost {
    MinimalHost::new(&host_config::config(), ports()).expect("test config is valid")
}

fn started() -> Arc<MinimalHost> {
    let mut host = built();
    host.start().unwrap();
    Arc::new(host)
}

/// 別のスレッドで待ち、結果を channel で返す（上限が効かなくても試験は失敗で終わる）。
fn stop_in_thread(host: &Arc<MinimalHost>, limit: Duration) -> Receiver<Result<(), HostError>> {
    let (tx, rx) = channel();
    let host = Arc::clone(host);
    thread::spawn(move || {
        let result = host.stop_and_wait(limit);
        drop(host);
        let _ = tx.send(result);
    });
    rx
}

fn wait_draining(host: &MinimalHost) {
    let deadline = Instant::now() + WATCHDOG;
    while host.state() != HostState::Draining {
        assert!(Instant::now() < deadline, "stop did not begin");
        thread::yield_now();
    }
}

/// 1 回だけ `Pending` を返す。
struct YieldOnce(bool);

impl Future for YieldOnce {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            return Poll::Ready(());
        }
        self.0 = true;
        Poll::Pending
    }
}

fn poll<F: Future>(f: Pin<&mut F>) -> Poll<F::Output> {
    f.poll(&mut Context::from_waker(Waker::noop()))
}

#[test]
fn accepted_flow_continues_after_stop_begins() {
    let host = started();
    let flow = host.accept().unwrap();
    let shared = host.accept_shared().unwrap();
    host.begin_stop().unwrap();
    assert_eq!(host.state(), HostState::Draining);
    assert!(!host.is_accepting());
    assert_eq!(host.accept().err(), Some(HostError::Stopping));
    assert_eq!(host.accept_shared().err(), Some(HostError::Stopping));

    let call = flow.prepare_session_call().unwrap();
    assert_eq!(
        shared.authenticate_session_call(&call),
        SessionCallOutcome::Authenticated
    );
    // 受付から始める口は、新規として断る。
    assert_eq!(
        host.prepare_session_call().unwrap_err(),
        SessionCallError::NotAccepting
    );
    assert_eq!(
        host.authenticate_session_call(&call),
        SessionCallOutcome::Unavailable
    );
    assert_eq!(host.in_flight(), 2);
}

#[test]
fn start_is_rejected_while_draining() {
    let mut host = built();
    host.start().unwrap();
    host.begin_stop().unwrap();
    assert_eq!(host.start(), Err(HostError::Stopping));
    assert_eq!(host.state(), HostState::Draining);
}

#[test]
fn stop_returns_only_after_last_flow_is_dropped() {
    let host = started();
    let first = host.accept_shared().unwrap();
    let second = host.accept_shared().unwrap();
    let done = stop_in_thread(&host, LONG);
    wait_draining(&host);
    assert!(done.recv_timeout(SHORT).is_err());
    drop(first);
    assert!(done.recv_timeout(SHORT).is_err());
    drop(second);
    assert_eq!(done.recv_timeout(WATCHDOG), Ok(Ok(())));
    assert_eq!(host.state(), HostState::Stopped);
    assert_eq!(host.in_flight(), 0);
}

#[test]
fn timeout_is_not_success_and_wait_can_be_retried() {
    let host = started();
    let flow = host.accept_shared().unwrap();
    let done = stop_in_thread(&host, SHORT);
    assert_eq!(
        done.recv_timeout(WATCHDOG),
        Ok(Err(HostError::DrainTimedOut))
    );
    assert_eq!(host.state(), HostState::Draining);
    assert_eq!(host.accept().err(), Some(HostError::Stopping));
    drop(flow);
    assert_eq!(
        stop_in_thread(&host, SHORT).recv_timeout(WATCHDOG),
        Ok(Ok(()))
    );
    assert_eq!(host.state(), HostState::Stopped);
}

fn early_error(host: &MinimalHost) -> Result<(), ()> {
    let _flow = host.accept().map_err(|_| ())?;
    Err(())
}

async fn held_across_yield(_flow: AcceptedFlow<Arc<MinimalHost>>) {
    YieldOnce(false).await;
}

#[test]
fn failed_panicked_and_dropped_flows_are_released() {
    let host = started();
    assert!(early_error(&host).is_err());
    assert_eq!(host.in_flight(), 0);

    let flow = host.accept_shared().unwrap();
    let panicked = thread::spawn(move || {
        let _flow = flow;
        panic!("expected test panic");
    });
    assert!(panicked.join().is_err());
    assert_eq!(host.in_flight(), 0);

    {
        let mut future = pin!(held_across_yield(host.accept_shared().unwrap()));
        assert!(poll(future.as_mut()).is_pending());
        assert_eq!(host.in_flight(), 1);
    }
    assert_eq!(host.in_flight(), 0);

    assert_eq!(
        stop_in_thread(&host, LONG).recv_timeout(WATCHDOG),
        Ok(Ok(()))
    );
}

#[test]
fn flow_moved_between_threads_is_counted_until_completion() {
    fn assert_send_static<T: Send + 'static>(_: &T) {}

    let host = started();
    let flow = host.accept_shared().unwrap();
    let mut future = Box::pin(async move {
        YieldOnce(false).await;
        flow.prepare_session_call().map(|_| ())
    });
    assert_send_static(&future);
    assert!(poll(future.as_mut()).is_pending());

    let done = stop_in_thread(&host, LONG);
    wait_draining(&host);
    assert!(done.recv_timeout(SHORT).is_err());
    assert_eq!(host.in_flight(), 1);
    let result = thread::spawn(move || poll(future.as_mut())).join().unwrap();
    assert_eq!(result, Poll::Ready(Ok(())));
    assert_eq!(done.recv_timeout(WATCHDOG), Ok(Ok(())));
}

#[test]
fn accept_answers_while_stop_is_waiting() {
    let host = started();
    let flow = host.accept_shared().unwrap();
    let done = stop_in_thread(&host, LONG);
    wait_draining(&host);

    let (tx, rx) = channel();
    let other = Arc::clone(&host);
    thread::spawn(move || {
        let _ = tx.send(other.accept().err());
    });
    assert_eq!(rx.recv_timeout(WATCHDOG), Ok(Some(HostError::Stopping)));
    drop(flow);
    assert_eq!(done.recv_timeout(WATCHDOG), Ok(Ok(())));
}

#[test]
fn stop_before_start_and_after_stop() {
    let host = built();
    assert_eq!(host.begin_stop(), Err(HostError::NotStarted));
    assert_eq!(host.stop_and_wait(SHORT), Err(HostError::NotStarted));
    assert_eq!(host.state(), HostState::Built);

    let host = started();
    let flow = host.accept_shared().unwrap();
    let a = stop_in_thread(&host, LONG);
    let b = stop_in_thread(&host, LONG);
    wait_draining(&host);
    drop(flow);
    assert_eq!(a.recv_timeout(WATCHDOG), Ok(Ok(())));
    assert_eq!(b.recv_timeout(WATCHDOG), Ok(Ok(())));
    assert_eq!(host.begin_stop(), Ok(()));
    assert_eq!(host.stop_and_wait(Duration::ZERO), Ok(()));
    assert_eq!(host.accept().err(), Some(HostError::Stopped));
}

#[test]
fn no_flow_runs_after_stop_succeeds() {
    let host = started();
    let stopped = Arc::new(AtomicBool::new(false));
    let late = Arc::new(AtomicUsize::new(0));
    let served = Arc::new(AtomicUsize::new(0));
    let workers: Vec<_> = (0..4)
        .map(|_| {
            let (host, stopped) = (Arc::clone(&host), Arc::clone(&stopped));
            let (late, served) = (Arc::clone(&late), Arc::clone(&served));
            thread::spawn(move || {
                while let Ok(flow) = host.accept_shared() {
                    let before = stopped.load(Ordering::SeqCst);
                    // 受付の値を持つ間は停止し終わらない。確認と加算が分かれると破れうる。
                    assert_ne!(flow.state(), HostState::Stopped);
                    let ok = flow.prepare_session_call().is_ok();
                    assert_ne!(flow.state(), HostState::Stopped);
                    if before || stopped.load(Ordering::SeqCst) {
                        late.fetch_add(1, Ordering::SeqCst);
                    }
                    served.fetch_add(usize::from(ok), Ordering::SeqCst);
                }
            })
        })
        .collect();
    let deadline = Instant::now() + WATCHDOG;
    while served.load(Ordering::SeqCst) < 16 {
        assert!(Instant::now() < deadline, "workers did not run");
        thread::yield_now();
    }
    let done = stop_in_thread(&host, LONG);
    assert_eq!(done.recv_timeout(WATCHDOG), Ok(Ok(())));
    stopped.store(true, Ordering::SeqCst);
    for worker in workers {
        worker.join().unwrap();
    }
    assert_eq!(late.load(Ordering::SeqCst), 0);
    assert_eq!(host.in_flight(), 0);
}

#[test]
fn drained_host_is_not_shared_by_finished_flows() {
    let host = started();
    let flow = host.accept_shared().unwrap();
    let done = stop_in_thread(&host, LONG);
    wait_draining(&host);
    let worker = thread::spawn(move || drop(flow));
    assert_eq!(done.recv_timeout(WATCHDOG), Ok(Ok(())));
    assert_eq!(Arc::strong_count(&host), 1);
    worker.join().unwrap();
}

/// 表示に目印を持つ保存先。
struct Marked;

impl fmt::Debug for Marked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("STORE-MARKER")
    }
}

#[test]
fn display_shows_state_and_kind_only() {
    let mut host =
        MinimalHost::with_store(&host_config::config(), ports(), Marked).expect("valid config");
    host.start().unwrap();
    let flow = host.accept().unwrap();
    let shown = format!("{flow:?}");
    assert_eq!(shown, format!("{host:?}"));
    assert_eq!(shown, "MinimalHost { state: Accepting, .. }");
    assert!(!shown.contains("STORE-MARKER"));
    assert_eq!(HostError::Stopping.to_string(), "host is stopping");
    assert_eq!(HostError::DrainTimedOut.to_string(), "host drain timed out");
}

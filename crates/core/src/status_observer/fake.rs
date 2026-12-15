//! 状態の観測の代替アダプター（TASK-786 9/10。`RVPG-62`・`AVLB-39`・`HOST-24`・`LIB-7`）。
//!
//! 試験ビルドだけの module で、公開 API にも feature にも出さない（`DPOL-28`）。名前・置き場は〔提案〕で人の確認待ち。
//! 状態の口の呼び出しと実行中の数を数え、段ごとに止められる。〔モック〕の合格を確定に数えない（`ACPT-7`）。
//! `Default` を持たない。`SwitchSink` は `Mutex` の毒・帳簿の書き込み失敗を `Ok` に倒さない。
//! `MemoryStatusSource` の設定用の値は毒を取り込んで読み続ける（`PoisonError::into_inner`）。

use core::future::Future;
use core::task::Poll;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use super::probe::{StatusSource, StatusSourceError};
use super::{AppliedVersion, RevocationGeneration};
use crate::auth_event_sink::fake::Injected;
use crate::auth_event_sink::{AuthEvent, AuthEventSink, SinkError};
use crate::ports::Clock;

/// 状態の口の 3 つの段。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Stage {
    Db,
    Pending,
    Revocation,
}

pub(super) const ALL_STAGES: [Stage; 3] = [Stage::Db, Stage::Pending, Stage::Revocation];

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

struct SourceState {
    db: Mutex<Result<(), StatusSourceError>>,
    pending: Mutex<Result<u64, StatusSourceError>>,
    revocation: Mutex<Result<(u64, u64), StatusSourceError>>,
    /// 段ごとの門。`true` の間は future が解決しない。
    held: [AtomicBool; 3],
    calls: AtomicUsize,
    in_flight: AtomicUsize,
    max_in_flight: AtomicUsize,
}

/// 実行中の数を戻す。future の完了でも drop でも解放される。
struct InFlight(Arc<SourceState>);

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.in_flight.fetch_sub(1, Ordering::SeqCst);
    }
}

/// メモリ上の状態の口。初期値は 3 つとも成功。
#[derive(Clone)]
pub(super) struct MemoryStatusSource(Arc<SourceState>);

impl MemoryStatusSource {
    pub(super) fn new() -> Self {
        Self(Arc::new(SourceState {
            db: Mutex::new(Ok(())),
            pending: Mutex::new(Ok(3)),
            revocation: Mutex::new(Ok((7, 5))),
            held: [
                AtomicBool::new(false),
                AtomicBool::new(false),
                AtomicBool::new(false),
            ],
            calls: AtomicUsize::new(0),
            in_flight: AtomicUsize::new(0),
            max_in_flight: AtomicUsize::new(0),
        }))
    }

    pub(super) fn set_db(&self, v: Result<(), StatusSourceError>) {
        *lock(&self.0.db) = v;
    }

    pub(super) fn set_pending(&self, v: Result<u64, StatusSourceError>) {
        *lock(&self.0.pending) = v;
    }

    pub(super) fn set_revocation(&self, v: Result<(u64, u64), StatusSourceError>) {
        *lock(&self.0.revocation) = v;
    }

    /// 指定した段の状態の口を失敗させる。
    pub(super) fn fail(&self, stage: Stage, e: StatusSourceError) {
        match stage {
            Stage::Db => self.set_db(Err(e)),
            Stage::Pending => self.set_pending(Err(e)),
            Stage::Revocation => self.set_revocation(Err(e)),
        }
    }

    /// 段の門を閉じる（`true`）・開ける（`false`）。
    pub(super) fn hold(&self, stage: Stage, on: bool) {
        self.0.held[stage as usize].store(on, Ordering::SeqCst);
    }

    /// 3 つの口の呼び出しの合計。数えるのは future を作った時点。
    pub(super) fn calls(&self) -> usize {
        self.0.calls.load(Ordering::SeqCst)
    }

    pub(super) fn in_flight(&self) -> usize {
        self.0.in_flight.load(Ordering::SeqCst)
    }

    pub(super) fn max_in_flight(&self) -> usize {
        self.0.max_in_flight.load(Ordering::SeqCst)
    }

    fn start<T: Send>(
        &self,
        stage: Stage,
        value: Result<T, StatusSourceError>,
    ) -> impl Future<Output = Result<T, StatusSourceError>> + Send {
        let state = Arc::clone(&self.0);
        state.calls.fetch_add(1, Ordering::SeqCst);
        let now = state.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        state.max_in_flight.fetch_max(now, Ordering::SeqCst);
        let guard = InFlight(Arc::clone(&state));
        async move {
            let _guard = guard;
            core::future::poll_fn(|_| {
                if state.held[stage as usize].load(Ordering::SeqCst) {
                    Poll::Pending
                } else {
                    Poll::Ready(())
                }
            })
            .await;
            value
        }
    }
}

impl StatusSource for MemoryStatusSource {
    fn check_db(&self) -> impl Future<Output = Result<(), StatusSourceError>> + Send {
        let v = *lock(&self.0.db);
        self.start(Stage::Db, v)
    }

    fn count_pending_notices(&self) -> impl Future<Output = Result<u64, StatusSourceError>> + Send {
        let v = *lock(&self.0.pending);
        self.start(Stage::Pending, v)
    }

    fn read_revocation_state(
        &self,
    ) -> impl Future<Output = Result<(RevocationGeneration, AppliedVersion), StatusSourceError>> + Send
    {
        let v = (*lock(&self.0.revocation))
            .map(|(g, ver)| (RevocationGeneration::new(g), AppliedVersion::new(ver)));
        self.start(Stage::Revocation, v)
    }
}

/// 進められる時計。
#[derive(Clone)]
pub(super) struct StepClock(Arc<AtomicI64>);

impl StepClock {
    pub(super) fn new(now_ms: i64) -> Self {
        Self(Arc::new(AtomicI64::new(now_ms)))
    }

    pub(super) fn advance(&self, ms: i64) {
        self.0.fetch_add(ms, Ordering::SeqCst);
    }
}

impl Clock for StepClock {
    fn now(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct SinkState {
    mode: Mutex<Injected>,
    /// `Ok` を返した分だけ。
    stored: Mutex<Vec<AuthEvent>>,
}

/// 結果を実行時に切り替えられる `AuthEventSink`。書けないときは `Err` で、`Ok` に倒さない。
#[derive(Clone)]
pub(super) struct SwitchSink(Arc<SinkState>);

impl SwitchSink {
    pub(super) fn new(mode: Injected) -> Self {
        Self(Arc::new(SinkState {
            mode: Mutex::new(mode),
            stored: Mutex::new(Vec::new()),
        }))
    }

    pub(super) fn set(&self, mode: Injected) {
        *lock(&self.0.mode) = mode;
    }

    /// `Ok` を返した分。観測用で、毒のときは空。
    pub(super) fn stored(&self) -> Vec<AuthEvent> {
        self.0.stored.lock().map(|s| s.clone()).unwrap_or_default()
    }
}

impl AuthEventSink for SwitchSink {
    fn record(&self, ev: AuthEvent) -> impl Future<Output = Result<(), SinkError>> + Send {
        let mode = self
            .0
            .mode
            .lock()
            .map_or(Injected::Fail(SinkError::Unknown), |m| *m);
        // `true` は応答なし。guard は future を返す前に手放す（`HOST-25`）。
        let never: Result<bool, SinkError> = match mode {
            Injected::Accept => {
                self.0
                    .stored
                    .lock()
                    .map_err(|_| SinkError::Unknown)
                    .map(|mut s| {
                        s.push(ev);
                        false
                    })
            }
            Injected::Fail(e) => Err(e),
            Injected::NoResponse => Ok(true),
        };
        async move {
            if never? {
                core::future::pending::<()>().await;
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::pin::pin;
    use core::task::{Context, Waker};

    #[test]
    fn memory_adapter_counts_calls_and_in_flight() {
        let s = MemoryStatusSource::new();
        s.hold(Stage::Db, true);
        let mut cx = Context::from_waker(Waker::noop());
        let mut a = pin!(s.check_db());
        let b = s.check_db();
        assert_eq!((s.calls(), s.in_flight(), s.max_in_flight()), (2, 2, 2));
        assert!(a.as_mut().poll(&mut cx).is_pending());
        drop(b);
        assert_eq!(s.in_flight(), 1);
        s.hold(Stage::Db, false);
        assert!(matches!(a.as_mut().poll(&mut cx), Poll::Ready(Ok(()))));
        assert_eq!((s.in_flight(), s.max_in_flight()), (0, 2));
    }

    #[test]
    fn memory_adapter_in_flight_returns_to_zero_when_done() {
        let s = MemoryStatusSource::new();
        let mut cx = Context::from_waker(Waker::noop());
        for stage in ALL_STAGES {
            s.fail(stage, StatusSourceError::Timeout);
        }
        {
            let mut f = pin!(s.count_pending_notices());
            assert!(matches!(
                f.as_mut().poll(&mut cx),
                Poll::Ready(Err(StatusSourceError::Timeout))
            ));
        }
        assert_eq!((s.calls(), s.in_flight()), (1, 0));
    }

    #[test]
    fn switch_sink_stores_only_accepted_and_clock_steps() {
        let sink = SwitchSink::new(Injected::Fail(SinkError::Timeout));
        let mut cx = Context::from_waker(Waker::noop());
        let ev = || AuthEvent::Rejected {};
        let mut f = pin!(sink.record(ev()));
        assert!(matches!(
            f.as_mut().poll(&mut cx),
            Poll::Ready(Err(SinkError::Timeout))
        ));
        assert!(sink.stored().is_empty());
        sink.set(Injected::Accept);
        let mut f = pin!(sink.record(ev()));
        assert!(matches!(f.as_mut().poll(&mut cx), Poll::Ready(Ok(()))));
        assert_eq!(sink.stored().len(), 1);
        sink.set(Injected::NoResponse);
        let mut f = pin!(sink.record(ev()));
        assert!(f.as_mut().poll(&mut cx).is_pending());
        assert_eq!(sink.stored().len(), 1);
        let clock = StepClock::new(10);
        clock.advance(5);
        assert_eq!(clock.now(), 15);
    }
}

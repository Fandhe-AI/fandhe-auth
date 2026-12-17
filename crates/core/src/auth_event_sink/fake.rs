//! `AuthEventSink` の代替アダプター（TASK-724 8/10。HOST-10・HOST-12・HOST-24・LIB-7）。
//!
//! 成功（メモリに保管）と失敗（`SinkError` の 3 種・応答なし）を 1 つの型で受ける。
//! 試験ビルドだけの module で、公開 API にも feature にも出さない（DPOL-28）。名前・置き場は〔提案〕で人の確認待ち（ACPT-7）。
//! 〔モック〕の合格を確定に数えない。契約テストと変異は `contract_tests` が持つ。
//! `Default` を持たず、台本切れ・`Mutex` の毒・記録の書き込み失敗は `Ok` に倒さない。

use core::future::Future;
use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::{AuthEvent, AuthEventSink, SinkError};

/// 1 回の呼び出しで返す結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Injected {
    /// `Ok(())` を返し、イベントを保管する。
    Accept,
    /// `Err(error)` を返し、保管しない。
    Fail(SinkError),
    /// 解決しない future を返す（応答なし。HOST-24）。
    NoResponse,
}

/// 即座に返る失敗の全部。応答なしは同期で解決しないので含めない。
pub(crate) const ALL_FAILURES: [Injected; 3] = [
    Injected::Fail(SinkError::Retryable),
    Injected::Fail(SinkError::Unknown),
    Injected::Fail(SinkError::Timeout),
];

/// 台本どおりに結果を返す代替アダプター。
pub(crate) struct FakeAuthEventSink {
    script: Mutex<VecDeque<Injected>>,
    fallback: Injected,
    calls: AtomicUsize,
    /// 結果によらず受け取った全件。
    received: Mutex<Vec<AuthEvent>>,
    /// `Ok` を返した分だけ（記録が残ったものの写し）。
    stored: Mutex<Vec<AuthEvent>>,
}

impl FakeAuthEventSink {
    fn with(script: VecDeque<Injected>, fallback: Injected) -> Self {
        Self {
            script: Mutex::new(script),
            fallback,
            calls: AtomicUsize::new(0),
            received: Mutex::new(Vec::new()),
            stored: Mutex::new(Vec::new()),
        }
    }

    /// 毎回同じ結果を返す。
    pub(crate) fn always(outcome: Injected) -> Self {
        Self::with(VecDeque::new(), outcome)
    }

    /// 呼び出しごとに順に返す。尽きた後は `Unknown`（`Ok` に倒さない。種別は〔提案〕）。
    pub(crate) fn scripted(outcomes: impl IntoIterator<Item = Injected>) -> Self {
        Self::with(
            outcomes.into_iter().collect(),
            Injected::Fail(SinkError::Unknown),
        )
    }

    /// `record` が呼ばれた回数。
    pub(crate) fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    /// 受け取った全件。観測用で、毒のときは空。
    pub(crate) fn received(&self) -> Vec<AuthEvent> {
        self.received.lock().map(|r| r.clone()).unwrap_or_default()
    }

    /// `Ok` を返した分。観測用で、毒のときは空。
    pub(crate) fn stored(&self) -> Vec<AuthEvent> {
        self.stored.lock().map(|r| r.clone()).unwrap_or_default()
    }

    fn next(&self) -> Result<Injected, SinkError> {
        match self.script.lock() {
            Ok(mut s) => Ok(s.pop_front().unwrap_or(self.fallback)),
            Err(_) => Err(SinkError::Unknown),
        }
    }

    /// 帳簿付け。書けなかったときは `Err`（黙って捨てて `Ok` にしない）。
    fn book(&self, ev: AuthEvent, outcome: Injected) -> Result<(), SinkError> {
        self.received
            .lock()
            .map_err(|_| SinkError::Unknown)?
            .push(ev.clone());
        if outcome == Injected::Accept {
            self.stored.lock().map_err(|_| SinkError::Unknown)?.push(ev);
        }
        Ok(())
    }
}

impl AuthEventSink for FakeAuthEventSink {
    fn record(&self, ev: AuthEvent) -> impl Future<Output = Result<(), SinkError>> + Send {
        self.calls.fetch_add(1, Ordering::SeqCst);
        // guard は future を返す前に手放し、await の向こうへ持ち越さない（HOST-25）。
        let decided = self
            .next()
            .and_then(|outcome| self.book(ev, outcome).map(|()| outcome));
        async move {
            match decided? {
                Injected::Accept => Ok(()),
                Injected::Fail(e) => Err(e),
                Injected::NoResponse => core::future::pending().await,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::record_attempt;
    use super::*;
    use crate::uniform_failure::UniformFailure;
    use core::pin::pin;
    use core::task::{Context, Poll, Waker};

    fn run<T>(f: impl Future<Output = T>) -> T {
        let mut f = pin!(f);
        let mut cx = Context::from_waker(Waker::noop());
        match f.as_mut().poll(&mut cx) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("not ready"),
        }
    }

    fn events() -> [AuthEvent; 3] {
        [
            AuthEvent::Rejected {},
            AuthEvent::TotpRejected {},
            AuthEvent::IssuanceHaltStarted {
                detail: crate::auth_event_sink::HaltEventDetail::sample(),
            },
        ]
    }

    // 列挙子が増えたらここで落ち、ALL_FAILURES の見直しを強いる。
    fn covered(e: SinkError) -> bool {
        match e {
            SinkError::Retryable | SinkError::Unknown | SinkError::Timeout => {
                ALL_FAILURES.contains(&Injected::Fail(e))
            }
        }
    }

    #[test]
    fn host_10_accept_stores_event() {
        let s = FakeAuthEventSink::always(Injected::Accept);
        for e in events() {
            assert_eq!(run(s.record(e)), Ok(()));
        }
        assert_eq!(s.stored(), events());
        assert_eq!(s.received(), events());
    }

    #[test]
    fn host_12_every_sink_error_injected() {
        for e in [SinkError::Retryable, SinkError::Unknown, SinkError::Timeout] {
            assert!(covered(e));
            let s = FakeAuthEventSink::always(Injected::Fail(e));
            assert_eq!(run(s.record(AuthEvent::Rejected {})), Err(e));
            assert!(s.stored().is_empty());
            assert_eq!(s.received().len(), 1);
        }
    }

    #[test]
    fn host_24_no_response_stays_pending() {
        let s = FakeAuthEventSink::always(Injected::NoResponse);
        let mut cx = Context::from_waker(Waker::noop());
        let mut f = pin!(s.record(AuthEvent::Rejected {}));
        for _ in 0..3 {
            assert!(f.as_mut().poll(&mut cx).is_pending());
        }
        let mut g = pin!(record_attempt(
            &s,
            AuthEvent::Rejected {},
            UniformFailure::new()
        ));
        assert!(g.as_mut().poll(&mut cx).is_pending());
        assert!(s.stored().is_empty());
    }

    #[test]
    fn script_order_then_exhausted_fails_closed() {
        let s = FakeAuthEventSink::scripted([Injected::Accept, Injected::Fail(SinkError::Timeout)]);
        assert_eq!(run(s.record(AuthEvent::Rejected {})), Ok(()));
        assert_eq!(
            run(s.record(AuthEvent::Rejected {})),
            Err(SinkError::Timeout)
        );
        for _ in 0..3 {
            assert_eq!(
                run(s.record(AuthEvent::Rejected {})),
                Err(SinkError::Unknown)
            );
        }
        assert_eq!(s.stored().len(), 1);
    }

    #[test]
    fn poisoned_locks_fail_closed() {
        fn poison<T: Send>(m: &Mutex<T>) {
            std::thread::scope(|s| {
                let j = s.spawn(|| {
                    let _g = m.lock().unwrap();
                    panic!("poison");
                });
                assert!(j.join().is_err());
            });
        }
        let s = FakeAuthEventSink::always(Injected::Accept);
        poison(&s.script);
        assert_eq!(
            run(s.record(AuthEvent::Rejected {})),
            Err(SinkError::Unknown)
        );
        let s = FakeAuthEventSink::always(Injected::Accept);
        poison(&s.stored);
        assert_eq!(
            run(s.record(AuthEvent::Rejected {})),
            Err(SinkError::Unknown)
        );
        let s = FakeAuthEventSink::always(Injected::Accept);
        poison(&s.received);
        assert_eq!(
            run(s.record(AuthEvent::Rejected {})),
            Err(SinkError::Unknown)
        );
        assert!(s.received().is_empty() && s.stored().is_empty());
    }

    #[test]
    fn records_calls() {
        let s = FakeAuthEventSink::always(Injected::Accept);
        assert_eq!(s.calls(), 0);
        for e in events() {
            let _ = run(s.record(e));
        }
        assert_eq!(s.calls(), 3);
    }

    fn recorded_of<S: AuthEventSink>(s: &S) -> (String, Result<(), SinkError>) {
        let (refused, recorded) = run(record_attempt(
            s,
            AuthEvent::Rejected {},
            UniformFailure::new(),
        ))
        .into_parts();
        (format!("{refused:?}"), recorded)
    }

    #[test]
    fn plugs_into_record_attempt() {
        let (base, ok) = recorded_of(&FakeAuthEventSink::always(Injected::Accept));
        assert_eq!(ok, Ok(()));
        for f in ALL_FAILURES {
            let Injected::Fail(e) = f else { unreachable!() };
            let (shown, rec) = recorded_of(&FakeAuthEventSink::always(f));
            assert_eq!(rec, Err(e));
            assert_eq!(shown, base);
        }
    }

    #[test]
    fn host_25_send_sync() {
        fn assert_ss<T: Send + Sync>() {}
        fn assert_send<T: Send>(_: &T) {}
        assert_ss::<FakeAuthEventSink>();
        let s = FakeAuthEventSink::always(Injected::Accept);
        assert_send(&s.record(AuthEvent::Rejected {}));
    }
}

//! 試行の制限の口の代替実装（TASK-815 1/8。HOST-26）。
//!
//! 固定の答え・台本・応答なしを注入し、呼び出しを記録する。試験ビルドだけの module で、公開 API にも feature にも
//! 出さない（DPOL-28）。台本切れと `Mutex` の毒は拒否にする。

use core::future::Future;
use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::{AttemptDecision, AttemptGate, AttemptKind};
use crate::db_contract::PrincipalId;

/// 1 回の呼び出しで返す結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Injected {
    /// 答えを返す。
    Respond(AttemptDecision),
    /// 解決しない future を返す（応答なし）。
    NoResponse,
}

/// 受け取った呼び出しの記録。
pub(crate) type AdmitCall = (AttemptKind, Option<PrincipalId>);

const DENY: Injected = Injected::Respond(AttemptDecision::Deny);

/// 台本どおりに結果を返す代替実装。
pub(crate) struct FakeAttemptGate {
    script: Mutex<VecDeque<Injected>>,
    fallback: Injected,
    calls: AtomicUsize,
    requests: Mutex<Vec<AdmitCall>>,
}

impl FakeAttemptGate {
    /// 毎回同じ結果を返す。
    pub(crate) fn always(outcome: Injected) -> Self {
        Self::new(VecDeque::new(), outcome)
    }

    /// 呼び出しごとに順に返す。尽きた後は拒否。
    pub(crate) fn scripted(outcomes: impl IntoIterator<Item = Injected>) -> Self {
        Self::new(outcomes.into_iter().collect(), DENY)
    }

    fn new(script: VecDeque<Injected>, fallback: Injected) -> Self {
        Self {
            script: Mutex::new(script),
            fallback,
            calls: AtomicUsize::new(0),
            requests: Mutex::new(Vec::new()),
        }
    }

    /// `admit` が呼ばれた回数。
    pub(crate) fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    /// 受け取った引数の記録。
    pub(crate) fn requests(&self) -> Vec<AdmitCall> {
        self.requests.lock().map(|r| r.clone()).unwrap_or_default()
    }

    fn next(&self) -> Injected {
        match self.script.lock() {
            Ok(mut s) => s.pop_front().unwrap_or(self.fallback),
            Err(_) => DENY,
        }
    }
}

impl AttemptGate for FakeAttemptGate {
    fn admit(
        &self,
        kind: AttemptKind,
        principal: Option<&PrincipalId>,
    ) -> impl Future<Output = AttemptDecision> + Send {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut r) = self.requests.lock() {
            r.push((kind, principal.cloned()));
        }
        let outcome = self.next();
        async move {
            match outcome {
                Injected::Respond(d) => d,
                Injected::NoResponse => core::future::pending().await,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::pin::pin;
    use core::task::{Context, Poll, Waker};

    fn run<T>(f: impl Future<Output = T>) -> T {
        let mut f = pin!(f);
        match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("not ready"),
        }
    }

    #[test]
    fn host_26_records_kind_and_principal() {
        let id = PrincipalId::new(vec![1, 2]).unwrap();
        let gate = FakeAttemptGate::always(DENY);
        assert_eq!(gate.calls(), 0);
        let _ = run(gate.admit(AttemptKind::Invitation, None));
        let _ = run(gate.admit(AttemptKind::RecoveryCode, Some(&id)));
        assert_eq!(gate.calls(), 2);
        assert_eq!(
            gate.requests(),
            vec![
                (AttemptKind::Invitation, None),
                (AttemptKind::RecoveryCode, Some(id)),
            ]
        );
    }

    #[test]
    fn host_26_poisoned_script_fails_closed() {
        let gate = FakeAttemptGate::always(Injected::Respond(AttemptDecision::Allow));
        std::thread::scope(|s| {
            let j = s.spawn(|| {
                let _g = gate.script.lock().unwrap();
                panic!("poison");
            });
            assert!(j.join().is_err());
        });
        assert_eq!(
            run(gate.admit(AttemptKind::RecoveryCode, None)),
            AttemptDecision::Deny
        );
    }

    #[test]
    fn host_25_send_sync() {
        fn assert_ss<T: Send + Sync>() {}
        fn assert_send<T: Send>(_: &T) {}
        assert_ss::<FakeAttemptGate>();
        let gate = FakeAttemptGate::always(DENY);
        assert_send(&gate.admit(AttemptKind::Invitation, None));
    }
}

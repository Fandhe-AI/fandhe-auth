//! 組込み先の認可の代替アダプター（TASK-725 4/6。HOST-14・HOST-15・LIB-7）。
//!
//! 固定値（許可・拒否）と失敗の注入（応答なし・打ち切り・誤り）を 1 つの型で受ける。
//! 試験ビルドだけの module で、公開 API にも feature にも出さない（DPOL-28）。名前・置き場は〔提案〕で人の確認待ち（ACPT-7）。
//! 〔モック〕の合格を確定に数えない。契約テストは `contract_tests` が持つ。
//! `Default`・`From<bool>` を持たず、既定・台本切れ・`Mutex` の毒は許可に倒さない。

use core::future::Future;
use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::{ActorId, AdminAction, AuthorizeError, Decision, HostAuthorizer, ResourceId};

/// 1 回の呼び出しで返す結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Injected {
    /// `Ok(decision)` を返す。
    Respond(Decision),
    /// `Err(error)` を返す。
    Fail(AuthorizeError),
    /// 解決しない future を返す（応答なし）。
    NoResponse,
}

/// 即座に返る失敗の全部（許可でないもの）。応答なしは同期で解決しないので含めない。
pub(crate) const ALL_FAILURES: [Injected; 4] = [
    Injected::Respond(Decision::Deny),
    Injected::Fail(AuthorizeError::Unavailable),
    Injected::Fail(AuthorizeError::Timeout),
    Injected::Fail(AuthorizeError::Failed),
];

/// 受け取った呼び出しの記録。
pub(crate) type Request = (ActorId, AdminAction, ResourceId);

/// 台本どおりに結果を返す代替アダプター。
pub(crate) struct FakeHostAuthorizer {
    script: Mutex<VecDeque<Injected>>,
    fallback: Injected,
    calls: AtomicUsize,
    requests: Mutex<Vec<Request>>,
}

impl FakeHostAuthorizer {
    /// 毎回同じ結果を返す。
    pub(crate) fn always(outcome: Injected) -> Self {
        Self {
            script: Mutex::new(VecDeque::new()),
            fallback: outcome,
            calls: AtomicUsize::new(0),
            requests: Mutex::new(Vec::new()),
        }
    }

    /// 呼び出しごとに順に返す。尽きた後は `Failed`（許可に倒さない）。
    pub(crate) fn scripted(outcomes: impl IntoIterator<Item = Injected>) -> Self {
        Self {
            script: Mutex::new(outcomes.into_iter().collect()),
            fallback: Injected::Fail(AuthorizeError::Failed),
            calls: AtomicUsize::new(0),
            requests: Mutex::new(Vec::new()),
        }
    }

    /// `authorize` が呼ばれた回数。
    pub(crate) fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    /// 受け取った引数の記録。
    pub(crate) fn requests(&self) -> Vec<Request> {
        self.requests.lock().map(|r| r.clone()).unwrap_or_default()
    }

    fn next(&self) -> Injected {
        match self.script.lock() {
            Ok(mut s) => s.pop_front().unwrap_or(self.fallback),
            Err(_) => Injected::Fail(AuthorizeError::Failed),
        }
    }
}

impl HostAuthorizer for FakeHostAuthorizer {
    fn authorize(
        &self,
        actor: &ActorId,
        action: AdminAction,
        resource: &ResourceId,
    ) -> impl Future<Output = Result<Decision, AuthorizeError>> + Send {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut r) = self.requests.lock() {
            r.push((actor.clone(), action, resource.clone()));
        }
        let outcome = self.next();
        async move {
            match outcome {
                Injected::Respond(d) => Ok(d),
                Injected::Fail(e) => Err(e),
                Injected::NoResponse => core::future::pending().await,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::authorize_admin_action;
    use super::*;
    use core::pin::pin;
    use core::task::{Context, Poll, Waker};

    fn poll_once<T>(f: impl Future<Output = T>) -> Poll<T> {
        let mut f = pin!(f);
        let mut cx = Context::from_waker(Waker::noop());
        f.as_mut().poll(&mut cx)
    }

    fn run<T>(f: impl Future<Output = T>) -> T {
        match poll_once(f) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("not ready"),
        }
    }

    fn ids() -> (ActorId, ResourceId) {
        (
            ActorId::new("actor-1").unwrap(),
            ResourceId::new("res-1").unwrap(),
        )
    }

    fn assert_ss<T: Send + Sync>() {}
    fn assert_send<T: Send>(_: &T) {}

    // 列挙子が増えたらここで落ち、ALL_FAILURES の見直しを強いる。
    fn covered(e: AuthorizeError) -> bool {
        match e {
            AuthorizeError::Unavailable | AuthorizeError::Timeout | AuthorizeError::Failed => {
                ALL_FAILURES.contains(&Injected::Fail(e))
            }
        }
    }

    #[test]
    fn host_14_fixed_outcomes() {
        let (a, r) = ids();
        let h = FakeHostAuthorizer::always(Injected::Respond(Decision::Allow));
        assert_eq!(
            run(h.authorize(&a, AdminAction::Invite, &r)),
            Ok(Decision::Allow)
        );
        let h = FakeHostAuthorizer::always(Injected::Respond(Decision::Deny));
        assert_eq!(
            run(h.authorize(&a, AdminAction::Invite, &r)),
            Ok(Decision::Deny)
        );
    }

    #[test]
    fn host_15_every_error_injected() {
        let (a, r) = ids();
        for e in [
            AuthorizeError::Unavailable,
            AuthorizeError::Timeout,
            AuthorizeError::Failed,
        ] {
            assert!(covered(e));
            let h = FakeHostAuthorizer::always(Injected::Fail(e));
            assert_eq!(run(h.authorize(&a, AdminAction::Suspend, &r)), Err(e));
        }
    }

    #[test]
    fn host_15_no_response_stays_pending() {
        let (a, r) = ids();
        let h = FakeHostAuthorizer::always(Injected::NoResponse);
        let mut f = pin!(h.authorize(&a, AdminAction::Invite, &r));
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..3 {
            assert!(f.as_mut().poll(&mut cx).is_pending());
        }
        let mut g = pin!(authorize_admin_action(&h, &a, AdminAction::Invite, &r));
        assert!(g.as_mut().poll(&mut cx).is_pending());
    }

    #[test]
    fn host_14_script_exhausted_fails_closed() {
        let (a, r) = ids();
        let h = FakeHostAuthorizer::scripted([
            Injected::Respond(Decision::Allow),
            Injected::Respond(Decision::Deny),
        ]);
        assert_eq!(
            run(h.authorize(&a, AdminAction::Invite, &r)),
            Ok(Decision::Allow)
        );
        assert_eq!(
            run(h.authorize(&a, AdminAction::Invite, &r)),
            Ok(Decision::Deny)
        );
        for _ in 0..3 {
            assert_eq!(
                run(h.authorize(&a, AdminAction::Invite, &r)),
                Err(AuthorizeError::Failed)
            );
        }
    }

    #[test]
    fn records_calls_and_arguments() {
        let (a, r) = ids();
        let h = FakeHostAuthorizer::always(Injected::Respond(Decision::Deny));
        assert_eq!(h.calls(), 0);
        let actions = [
            AdminAction::Invite,
            AdminAction::Reinvite,
            AdminAction::Suspend,
            AdminAction::IssueApiKey,
            AdminAction::RevokeApiKey,
            AdminAction::Resume,
            AdminAction::Delete,
            AdminAction::DelegateApiKeyScope,
            AdminAction::DeleteOwnPrincipal,
        ];
        for x in actions {
            let _ = run(h.authorize(&a, x, &r));
        }
        assert_eq!(h.calls(), 9);
        let got = h.requests();
        assert_eq!(got.len(), 9);
        for (g, x) in got.iter().zip(actions) {
            assert_eq!(g, &(a.clone(), x, r.clone()));
        }
    }

    fn admit<H: HostAuthorizer>(h: &H) -> bool {
        let (a, r) = ids();
        run(authorize_admin_action(h, &a, AdminAction::Invite, &r)).is_ok()
    }

    #[test]
    fn host_15_only_allow_admits_when_plugged_in() {
        assert!(admit(&FakeHostAuthorizer::always(Injected::Respond(
            Decision::Allow
        ))));
        for f in ALL_FAILURES {
            assert!(!admit(&FakeHostAuthorizer::always(f)));
        }
    }

    #[test]
    fn host_25_send_sync() {
        assert_ss::<FakeHostAuthorizer>();
        let (a, r) = ids();
        let h = FakeHostAuthorizer::always(Injected::Respond(Decision::Deny));
        assert_send(&h.authorize(&a, AdminAction::Invite, &r));
    }

    #[test]
    fn poisoned_script_fails_closed() {
        let (a, r) = ids();
        let h = FakeHostAuthorizer::always(Injected::Respond(Decision::Allow));
        std::thread::scope(|s| {
            let j = s.spawn(|| {
                let _g = h.script.lock().unwrap();
                panic!("poison");
            });
            assert!(j.join().is_err());
        });
        assert_eq!(
            run(h.authorize(&a, AdminAction::Invite, &r)),
            Err(AuthorizeError::Failed)
        );
    }
}

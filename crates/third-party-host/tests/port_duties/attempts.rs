//! 第三者の試行の制限の実装を [`AttemptLimitEnvironment`] で流す。許可と拒否の写しは 1 行（自己申告）。

use std::collections::HashMap;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::attempt_gate::{AttemptDecision, AttemptGate, AttemptKind};
use fandhe_auth_core::db_contract::PrincipalId;
use fandhe_auth_db_tests::suite::{
    AttemptFault, AttemptLimitEnvironment, AttemptReach, attempt_limit,
};

#[derive(Default)]
struct Counter {
    limit: u32,
    used: HashMap<u32, u32>,
    broken: bool,
}

/// 要求ごとの口。1 回だけ許可し、数えてから答える。
struct PerRequest {
    counter: Arc<Mutex<Counter>>,
    unit: u32,
    asked: AtomicBool,
}

impl PerRequest {
    /// 上限の確認と加算を 1 つの lock の中で行う。
    fn count(&self) -> bool {
        let Ok(mut counter) = self.counter.lock() else {
            return false;
        };
        let limit = counter.limit;
        let broken = counter.broken;
        let used = counter.used.entry(self.unit).or_default();
        if broken || *used >= limit {
            return false;
        }
        *used += 1;
        true
    }
}

/// 1 回だけ Pending を返す。
async fn yield_once() {
    let mut yielded = false;
    core::future::poll_fn(move |_| {
        if yielded {
            Poll::Ready(())
        } else {
            yielded = true;
            Poll::Pending
        }
    })
    .await;
}

impl AttemptGate for PerRequest {
    async fn admit(&self, _: AttemptKind, _: Option<&PrincipalId>) -> AttemptDecision {
        if self.asked.swap(true, Ordering::SeqCst) {
            return AttemptDecision::Deny;
        }
        if !self.count() {
            return AttemptDecision::Deny;
        }
        // 数えた後、答える前に 1 回譲る（通信の応答を待つ形の代わり）。
        yield_once().await;
        AttemptDecision::Allow
    }
}

struct Upstream;

fn call(request: &PerRequest, kind: AttemptKind, principal: Option<&PrincipalId>) -> AttemptReach {
    let mut admit = pin!(request.admit(kind, principal));
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..8 {
        if let Poll::Ready(decision) = admit.as_mut().poll(&mut cx) {
            return match decision {
                AttemptDecision::Allow => AttemptReach::Reached,
                AttemptDecision::Deny => AttemptReach::Stopped,
            };
        }
    }
    AttemptReach::NotReturned
}

impl AttemptLimitEnvironment for Upstream {
    type Limiter = Arc<Mutex<Counter>>;
    type Request = PerRequest;

    fn kinds(&self) -> Vec<AttemptKind> {
        vec![
            AttemptKind::Invitation,
            AttemptKind::RecoveryCode,
            AttemptKind::ClientAuthentication,
        ]
    }

    fn limiter(&self, limit: u32) -> Option<Self::Limiter> {
        Some(Arc::new(Mutex::new(Counter {
            limit,
            ..Counter::default()
        })))
    }

    fn request(&self, limiter: &Self::Limiter, unit: u32) -> PerRequest {
        PerRequest {
            counter: Arc::clone(limiter),
            unit,
            asked: AtomicBool::new(false),
        }
    }

    fn attempt(
        &self,
        request: &PerRequest,
        kind: AttemptKind,
        principal: Option<&PrincipalId>,
    ) -> AttemptReach {
        call(request, kind, principal)
    }

    // この模擬は、どの失敗も「数えられない」1 つの状態にまとまる。
    fn set_fault(&self, limiter: &Self::Limiter, _: AttemptFault) -> bool {
        limiter.lock().map(|mut c| c.broken = true).is_ok()
    }

    fn race(
        &self,
        requests: &[PerRequest],
        kind: AttemptKind,
        principal: Option<&PrincipalId>,
    ) -> Option<Vec<AttemptReach>> {
        let kind = &kind;
        std::thread::scope(|scope| {
            let threads: Vec<_> = requests
                .iter()
                .map(|r| scope.spawn(move || call(r, *kind, principal)))
                .collect();
            threads.into_iter().map(|t| t.join().ok()).collect()
        })
    }

    fn abandon(
        &self,
        request: &PerRequest,
        kind: AttemptKind,
        principal: Option<&PrincipalId>,
    ) -> bool {
        let mut admit = pin!(request.admit(kind, principal));
        // 1 回目の poll は数えた直後で止まる。抜けるときに future を捨てる。
        admit
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    }
}

#[test]
fn host_26_third_party_limiter_passes_the_port_duties() {
    attempt_limit("third party limiter", &Upstream);
}

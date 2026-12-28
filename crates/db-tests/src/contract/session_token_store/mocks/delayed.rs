//! 応答が遅いだけの模擬と、始まりの世代が 0 でない模擬（TASK-325）。
//! 排他の無い実装が応答の遅さで通らないことと、世代の始まりを決め打ちしないことを見る。

use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use fandhe_auth_client::refresh_coalesce::session_refresh::{
    RenewedTokens, SendMark, SessionTokenStore, StoreRenewed, StoredRefresh,
};
use fandhe_auth_client::refresh_coalesce::shared::SessionLock;

use super::super::harness::{Case, Cx, Drive, SLOW, run};
use super::super::{Verdict, poll_advance, store_cases};
use super::record::{MockError, RefreshId};
use super::subject::{Fault, FaultGuard, Subject};
use super::{ContractMockEnv, KEY, Probe, SECOND_KEY, failed_cases, yield_once};

/// 応答 1 回の上限（poll の回数）。
const BOUND: usize = 100;

/// 全ての非同期の操作を、譲る回数だけ遅らせる。
struct DelayedStore {
    inner: Subject,
    delay: usize,
    /// 効いた後（応答の前）に遅らせる。
    after: bool,
    /// 2 つ目の口は、最初の呼び出しだけを遅らせる。
    first_call_only: bool,
    /// まだ解けていない印を古い世代で解放する呼び出し（何も変えない）だけが応答しない。
    stuck_on_old_release: bool,
    /// 応答した解放の印。全部の口で共有する。
    answered: std::sync::Arc<std::sync::Mutex<Vec<SendMark>>>,
    port: usize,
    calls: AtomicUsize,
    ports: std::sync::Arc<AtomicUsize>,
}

impl DelayedStore {
    async fn late<T>(&self, op: impl Future<Output = T>) -> T {
        let call = self.calls.fetch_add(1, Ordering::SeqCst);
        let delay = match (self.first_call_only, self.port, call) {
            (false, ..) | (true, 2, 0) => self.delay,
            _ => 0,
        };
        let (before, after) = if self.after { (0, delay) } else { (delay, 0) };
        for _ in 0..before {
            yield_once().await;
        }
        let out = op.await;
        for _ in 0..after {
            yield_once().await;
        }
        out
    }
}

impl Probe for DelayedStore {
    fn revoke(&self, key: u32) {
        self.inner.revoke(key);
    }

    fn login_again(&self, key: u32, refresh: RefreshId) {
        self.inner.login_again(key, refresh);
    }

    fn pass_time(&self) {
        self.inner.pass_time();
    }

    fn second_instance(&self) -> Self {
        DelayedStore {
            inner: self.inner.second_instance(),
            delay: self.delay,
            after: self.after,
            first_call_only: self.first_call_only,
            stuck_on_old_release: self.stuck_on_old_release,
            answered: self.answered.clone(),
            port: self.ports.fetch_add(1, Ordering::SeqCst) + 1,
            calls: AtomicUsize::new(0),
            ports: self.ports.clone(),
        }
    }

    fn snapshot(&self, key: u32) -> (u64, RefreshId, RefreshId, bool) {
        self.inner.snapshot(key)
    }
}

impl SessionLock<u32> for DelayedStore {
    type Guard = FaultGuard;
    type Error = MockError;

    async fn generation(&self, key: &u32) -> Result<u64, MockError> {
        self.late(self.inner.generation(key)).await
    }

    async fn acquire(&self, key: &u32) -> Result<(FaultGuard, u64), MockError> {
        self.late(self.inner.acquire(key)).await
    }
}

impl SessionTokenStore<u32> for DelayedStore {
    async fn begin_refresh(&self, key: &u32, observed: u64) -> Result<StoredRefresh, MockError> {
        self.late(self.inner.begin_refresh(key, observed)).await
    }

    async fn release_mark(
        &self,
        key: &u32,
        observed: u64,
        mark: SendMark,
    ) -> Result<(), MockError> {
        let old = self.inner.record().generation_of(*key) != observed;
        let first = !self.answered.lock().expect("answered").contains(&mark);
        if self.stuck_on_old_release && old && first {
            std::future::pending::<()>().await;
        }
        self.answered.lock().expect("answered").push(mark);
        self.late(self.inner.release_mark(key, observed, mark))
            .await
    }

    async fn store_renewed(
        &self,
        key: &u32,
        observed: u64,
        tokens: &RenewedTokens,
    ) -> Result<StoreRenewed, MockError> {
        self.late(self.inner.store_renewed(key, observed, tokens))
            .await
    }
}

/// 待ちを判定する 2 件だけを流す。
fn exclusion_verdicts(
    fault: Option<Fault>,
    delay: usize,
    after: bool,
    first_call_only: bool,
) -> Vec<Verdict> {
    let mock = ContractMockEnv::new(move |a, b| DelayedStore {
        inner: Subject::new(fault, a, b),
        delay,
        after,
        first_call_only,
        stuck_on_old_release: false,
        answered: Default::default(),
        port: 0,
        calls: AtomicUsize::new(0),
        ports: Default::default(),
    });
    let cases: Vec<(&'static str, Case<ContractMockEnv<DelayedStore>>)> = store_cases()
        .into_iter()
        .filter(|(name, _)| matches!(*name, "exclusion" | "shared exclusion"))
        .collect();
    let cx = Cx {
        env: &mock,
        drive: Drive {
            advance: &poll_advance,
            limit: Duration::from_millis(BOUND as u64),
        },
    };
    let verdicts: Vec<_> = run(&cases, &cx).into_iter().map(|(_, v)| v).collect();
    assert_eq!(verdicts.len(), 2);
    verdicts
}

#[test]
fn a_slow_store_without_exclusion_never_passes() {
    let delays = [0, 16, 17, 50, 98, 99, 100, 101, 130, 399, 400, 500];
    for delay in delays {
        for after in [false, true] {
            let got = exclusion_verdicts(Some(Fault::NoExclusion), delay, after, false);
            assert!(
                got.iter().all(|v| matches!(v, Verdict::Failed(_))),
                "{delay} {after}: {got:?}"
            );
        }
    }
}

/// 同じ遅さでも、排他があり上限の内で応答する実装は通る。
#[test]
fn a_slow_store_within_the_limit_with_exclusion_passes() {
    for delay in [0, 17, 50, 90] {
        for after in [false, true] {
            let got = exclusion_verdicts(None, delay, after, false);
            assert_eq!(got, [Verdict::Passed; 2], "{delay} {after}");
        }
    }
}

/// 2 つ目の口の最初の呼び出しだけが遅くても、排他が無ければ落ちる。
#[test]
fn a_port_slow_only_at_first_does_not_hide_a_missing_exclusion() {
    for delay in [50, 99, 500] {
        let got = exclusion_verdicts(Some(Fault::NoExclusion), delay, false, true);
        assert!(matches!(got[1], Verdict::Failed(_)), "{delay}: {got:?}");
    }
}

/// 2 つの記録の始まりの世代が 0 でなく、互いに違っても、正しい実装は通る。
#[test]
fn generations_need_not_start_at_zero() {
    for (first, second) in [(5, 5), (7, 3), (3, 4), (4, 3)] {
        let failed = failed_cases(move |a, b| {
            let subject = Subject::new(None, a, b);
            for _ in 0..first {
                subject.record().advance(KEY);
            }
            for _ in 0..second {
                subject.record().advance(SECOND_KEY);
            }
            subject
        });
        assert_eq!(failed, [], "{first} {second}");
    }
}

/// 何も変えない解放だけが応答しない実装は、戻り値を見ない順の実行でも不合格になる。
#[test]
fn control_a_release_that_never_responds_fails_the_sequential_cases() {
    let mock = ContractMockEnv::new(|a, b| DelayedStore {
        inner: Subject::new(None, a, b),
        delay: 0,
        after: false,
        first_call_only: false,
        stuck_on_old_release: true,
        answered: Default::default(),
        port: 0,
        calls: AtomicUsize::new(0),
        ports: Default::default(),
    });
    let cases: Vec<(&'static str, Case<ContractMockEnv<DelayedStore>>)> = store_cases()
        .into_iter()
        .filter(|(name, _)| matches!(*name, "sequential calls" | "calls across instances"))
        .collect();
    let cx = Cx {
        env: &mock,
        drive: Drive {
            advance: &poll_advance,
            limit: Duration::from_millis(BOUND as u64),
        },
    };
    let verdicts: Vec<_> = run(&cases, &cx).into_iter().map(|(_, v)| v).collect();
    assert_eq!(verdicts, [Verdict::Failed(SLOW); 2]);
}

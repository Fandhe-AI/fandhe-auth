//! セッションの key で呼ぶ更新の入口の試験（TASK-325 1/8。OCL-56・AUDB-20・AUDB-19）。
//! 保存の口は `MemLock` に委ねる包み、Provider の口は `FakeProvider` の包みで表す。
//! 模擬の合格は OCL-56・AUDB-20 の根拠にならず、確定にしない（ACPT-7）。

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use fandhe_auth_client::refresh_coalesce::CoalesceError;
use fandhe_auth_client::refresh_coalesce::session_refresh::{
    RefreshRequestFailed, RefreshRequestPort, RenewedTokens, SessionRefreshError, SessionRefresher,
    SessionTokenStore,
};
use fandhe_auth_client::refresh_coalesce::shared::{SessionLock, SharedRefresh};
use fandhe_auth_secret::SecretString;

use crate::frame::{block_on, join_all, yield_once};
use crate::provider::{Exchange, FakeProvider, RefreshId};
use crate::shared::{MemGuard, MemLock, MockError};

const KEY: u32 = 1;
/// 合成のアクセストークンは、新しい refresh の番号にこれを足した数にする。
const ACCESS_OFFSET: u64 = 1_000;

#[derive(Default)]
struct Faults {
    load: AtomicBool,
    missing: AtomicBool,
    store: AtomicBool,
}

#[derive(Clone)]
struct Store {
    lock: MemLock,
    faults: Arc<Faults>,
}

impl SessionLock<u32> for Store {
    type Guard = MemGuard;
    type Error = MockError;

    fn generation(&self, key: &u32) -> impl Future<Output = Result<u64, MockError>> {
        self.lock.generation(key)
    }

    fn acquire(&self, key: &u32) -> impl Future<Output = Result<(MemGuard, u64), MockError>> {
        self.lock.acquire(key)
    }
}

impl SessionTokenStore<u32> for Store {
    fn load_refresh(
        &self,
        key: &u32,
    ) -> impl Future<Output = Result<Option<SecretString>, MockError>> {
        // 読み出しは排他を持つ間だけ。
        assert_eq!(self.lock.holders_of(*key), 1);
        std::future::ready(if self.faults.load.load(Ordering::SeqCst) {
            Err(MockError)
        } else if self.faults.missing.load(Ordering::SeqCst) {
            Ok(None)
        } else {
            Ok(Some(self.lock.read(*key).to_secret()))
        })
    }

    fn store_renewed(
        &self,
        key: &u32,
        tokens: &RenewedTokens,
    ) -> impl Future<Output = Result<(), MockError>> {
        // 保存は解放の前。
        assert_eq!(self.lock.holders_of(*key), 1);
        std::future::ready(if self.faults.store.load(Ordering::SeqCst) {
            Err(MockError)
        } else {
            self.lock
                .store(*key, RefreshId::from_secret(tokens.refresh_token()));
            Ok(())
        })
    }
}

#[derive(Clone, Copy)]
enum Answer<'a> {
    Provider(&'a FakeProvider),
    Fail(RefreshRequestFailed),
    Never,
    /// 提示された値から結果を決める（セッションの取り違えを見分ける）。
    Derive,
}

#[derive(Clone)]
struct Port<'a> {
    answer: Answer<'a>,
    calls: Arc<AtomicUsize>,
}

impl RefreshRequestPort for Port<'_> {
    fn request_refresh(
        &self,
        refresh: &SecretString,
    ) -> impl Future<Output = Result<RenewedTokens, RefreshRequestFailed>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let presented = RefreshId::from_secret(refresh);
        async move {
            match self.answer {
                Answer::Provider(p) => match p.exchange(presented).await {
                    Exchange::Renewed { next } => Ok(RenewedTokens::new(
                        SecretString::new((next.number() + ACCESS_OFFSET).to_string()),
                        next.to_secret(),
                    )),
                    Exchange::Rejected => Err(RefreshRequestFailed::Rejected),
                    Exchange::Transient => Err(RefreshRequestFailed::Unavailable),
                },
                // 同時の要求が重なるように 1 回譲る。
                Answer::Fail(f) => {
                    yield_once().await;
                    Err(f)
                }
                Answer::Never => std::future::pending().await,
                Answer::Derive => {
                    yield_once().await;
                    let next = presented.number() + 1;
                    Ok(RenewedTokens::new(
                        SecretString::new((next + ACCESS_OFFSET).to_string()),
                        SecretString::new(next.to_string()),
                    ))
                }
            }
        }
    }
}

type Entry<'a> = SessionRefresher<u32, Store, Port<'a>>;

#[derive(Debug, PartialEq, Eq)]
enum Got {
    Access(u64),
    Elsewhere,
    Failed(SessionRefreshError),
}

type Req<'a> = Pin<Box<dyn Future<Output = Got> + 'a>>;

fn view(result: Result<SharedRefresh<SecretString>, SessionRefreshError>) -> Got {
    match result {
        Ok(SharedRefresh::Renewed(access)) => Got::Access(RefreshId::from_secret(&access).number()),
        Ok(SharedRefresh::RenewedElsewhere) => Got::Elsewhere,
        Ok(_) => panic!("unknown variant"),
        Err(e) => Got::Failed(e),
    }
}

struct Fixture {
    store: Store,
    calls: Arc<AtomicUsize>,
    initial: RefreshId,
}

impl Fixture {
    fn new(initial: RefreshId) -> Self {
        Fixture {
            store: Store {
                lock: MemLock::new(initial),
                faults: Arc::default(),
            },
            calls: Arc::default(),
            initial,
        }
    }

    fn entry<'a>(&self, answer: Answer<'a>) -> Entry<'a> {
        SessionRefresher::new(
            self.store.clone(),
            Port {
                answer,
                calls: Arc::clone(&self.calls),
            },
        )
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    /// 保存中の refresh と世代が更新前のままで、排他も残っていない。
    fn assert_untouched(&self) {
        assert_eq!(self.store.lock.read(KEY), self.initial);
        assert_eq!(self.store.lock.generation_of(KEY), 0);
        assert_eq!(self.store.lock.held_now(), 0);
    }
}

fn req<'a, 'p: 'a>(entry: &'a Entry<'p>, key: u32, observed: u64) -> Req<'a> {
    Box::pin(async move { view(entry.run(key, observed).await) })
}

fn poll_once(fut: &mut Req<'_>) -> Option<Got> {
    let mut cx = Context::from_waker(Waker::noop());
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    }
}

#[test]
fn one_call_reads_sends_and_stores() {
    let provider = FakeProvider::new();
    let fx = Fixture::new(provider.initial());
    let entry = fx.entry(Answer::Provider(&provider));
    let got = block_on(req(&entry, KEY, 0));
    let stored = fx.store.lock.read(KEY);
    assert_eq!(got, Got::Access(stored.number() + ACCESS_OFFSET));
    assert!(stored != fx.initial && provider.is_valid(stored));
    assert_eq!((fx.calls(), provider.arrivals()), (1, 1));
    assert_eq!(fx.store.lock.generation_of(KEY), 1);
    assert_eq!(fx.store.lock.held_now(), 0);
}

#[test]
fn concurrent_calls_for_one_session_reach_the_provider_once() {
    for width in [2usize, 8] {
        let provider = FakeProvider::new();
        let fx = Fixture::new(provider.initial());
        let entry = fx.entry(Answer::Provider(&provider));
        let got = block_on(join_all((0..width).map(|_| req(&entry, KEY, 0)).collect()));
        let stored = fx.store.lock.read(KEY);
        assert_eq!(got.len(), width);
        assert!(
            got.iter()
                .all(|g| *g == Got::Access(stored.number() + ACCESS_OFFSET))
        );
        assert_eq!(provider.arrivals(), 1);
        assert!(provider.is_valid(stored));
    }
}

#[test]
fn a_stale_observation_does_not_refresh_again() {
    let provider = FakeProvider::new();
    let fx = Fixture::new(provider.initial());
    let entry = fx.entry(Answer::Provider(&provider));
    block_on(req(&entry, KEY, 0));
    assert_eq!(block_on(req(&entry, KEY, 0)), Got::Elsewhere);
    assert_eq!(provider.arrivals(), 1);
}

#[test]
fn two_instances_sharing_the_record_reach_the_provider_once() {
    let provider = FakeProvider::new();
    let fx = Fixture::new(provider.initial());
    let (a, b) = (
        fx.entry(Answer::Provider(&provider)),
        fx.entry(Answer::Provider(&provider)),
    );
    let got = block_on(join_all(vec![req(&a, KEY, 0), req(&b, KEY, 0)]));
    assert!(matches!(got[0], Got::Access(_)));
    assert_eq!(got[1], Got::Elsewhere);
    assert_eq!(provider.arrivals(), 1);
    assert_eq!(fx.store.lock.max_held(), 1);
}

#[test]
fn different_sessions_do_not_wait_for_each_other() {
    let fx = Fixture::new(FakeProvider::new().initial());
    let entry = fx.entry(Answer::Never);
    let (mut a, mut b) = (req(&entry, 1, 0), req(&entry, 2, 0));
    assert!(poll_once(&mut a).is_none());
    assert!(poll_once(&mut b).is_none());
    assert_eq!(fx.calls(), 2);
}

#[test]
fn different_sessions_do_not_share_results() {
    let fx = Fixture::new(FakeProvider::new().initial());
    let seed = RefreshId::from_secret(&secret(500));
    fx.store.lock.store(2, seed);
    let entry = fx.entry(Answer::Derive);
    let got = block_on(join_all(vec![req(&entry, 1, 0), req(&entry, 2, 1)]));
    let expected = [fx.initial.number() + 1, seed.number() + 1];
    let accesses: Vec<Got> = expected
        .into_iter()
        .map(|n| Got::Access(n + ACCESS_OFFSET))
        .collect();
    assert_eq!(got, accesses);
    assert_eq!(fx.store.lock.read(1).number(), expected[0]);
    assert_eq!(fx.store.lock.read(2).number(), expected[1]);
    assert_eq!(fx.calls(), 2);
}

#[test]
fn failures_before_sending_never_reach_the_provider() {
    for (set, expected) in [
        (
            (|f: &Fixture| f.store.lock.fail_next_acquire()) as fn(&Fixture),
            SessionRefreshError::Coalesce(CoalesceError::SharedLockFailed),
        ),
        (
            |f| f.store.faults.load.store(true, Ordering::SeqCst),
            SessionRefreshError::LoadFailed,
        ),
        (
            |f| f.store.faults.missing.store(true, Ordering::SeqCst),
            SessionRefreshError::NoStoredRefresh,
        ),
    ] {
        let provider = FakeProvider::new();
        let fx = Fixture::new(provider.initial());
        set(&fx);
        let entry = fx.entry(Answer::Provider(&provider));
        assert_eq!(block_on(req(&entry, KEY, 0)), Got::Failed(expected));
        assert_eq!(fx.calls(), 0);
        fx.assert_untouched();
    }
}

#[test]
fn provider_failures_are_shared_and_not_retried() {
    for (failure, expected) in [
        (
            RefreshRequestFailed::Rejected,
            SessionRefreshError::Rejected,
        ),
        (
            RefreshRequestFailed::Unavailable,
            SessionRefreshError::Unavailable,
        ),
    ] {
        let fx = Fixture::new(FakeProvider::new().initial());
        let entry = fx.entry(Answer::Fail(failure));
        let got = block_on(join_all(vec![req(&entry, KEY, 0), req(&entry, KEY, 0)]));
        assert!(got.iter().all(|g| *g == Got::Failed(expected)));
        assert_eq!(fx.calls(), 1);
        fx.assert_untouched();
    }
}

#[test]
fn store_failure_is_reported_without_a_second_send() {
    let provider = FakeProvider::new();
    let fx = Fixture::new(provider.initial());
    fx.store.faults.store.store(true, Ordering::SeqCst);
    let entry = fx.entry(Answer::Provider(&provider));
    let got = block_on(join_all(vec![req(&entry, KEY, 0), req(&entry, KEY, 0)]));
    assert!(
        got.iter()
            .all(|g| *g == Got::Failed(SessionRefreshError::StoreFailed))
    );
    assert_eq!(provider.arrivals(), 1);
    fx.assert_untouched();
}

#[test]
fn a_waiting_instance_sends_again_after_a_provider_failure() {
    for (failure, expected) in [
        (
            RefreshRequestFailed::Rejected,
            SessionRefreshError::Rejected,
        ),
        (
            RefreshRequestFailed::Unavailable,
            SessionRefreshError::Unavailable,
        ),
    ] {
        let fx = Fixture::new(FakeProvider::new().initial());
        let (a, b) = (
            fx.entry(Answer::Fail(failure)),
            fx.entry(Answer::Fail(failure)),
        );
        let got = block_on(join_all(vec![req(&a, KEY, 0), req(&b, KEY, 0)]));
        assert_eq!(got, vec![Got::Failed(expected), Got::Failed(expected)]);
        assert_eq!(fx.calls(), 2);
        assert_eq!(fx.store.lock.max_held(), 1);
        fx.assert_untouched();
    }
}

/// 回転後に保存できないと、待っていた側が消費済みの値を再提示して系列が失効する（AUDB-19）。
#[test]
fn a_waiting_instance_replays_the_consumed_refresh_after_a_store_failure() {
    let provider = FakeProvider::new();
    let fx = Fixture::new(provider.initial());
    fx.store.faults.store.store(true, Ordering::SeqCst);
    let (a, b) = (
        fx.entry(Answer::Provider(&provider)),
        fx.entry(Answer::Provider(&provider)),
    );
    let got = block_on(join_all(vec![req(&a, KEY, 0), req(&b, KEY, 0)]));
    assert_eq!(
        got,
        vec![
            Got::Failed(SessionRefreshError::StoreFailed),
            Got::Failed(SessionRefreshError::Rejected),
        ]
    );
    assert_eq!((fx.calls(), provider.arrivals()), (2, 2));
    assert!(!provider.is_valid(fx.initial));
    assert_eq!(fx.store.lock.max_held(), 1);
    fx.assert_untouched();
}

#[test]
fn a_dropped_leader_releases_the_exclusion_and_abandons_followers() {
    let fx = Fixture::new(FakeProvider::new().initial());
    let entry = fx.entry(Answer::Never);
    let (mut lead, mut follower) = (req(&entry, KEY, 0), req(&entry, KEY, 0));
    assert!(poll_once(&mut lead).is_none());
    assert!(poll_once(&mut follower).is_none());
    assert_eq!(fx.store.lock.held_now(), 1);
    drop(lead);
    assert_eq!(
        poll_once(&mut follower),
        Some(Got::Failed(SessionRefreshError::Coalesce(
            CoalesceError::LeaderAbandoned
        )))
    );
    assert_eq!(fx.calls(), 1);
    fx.assert_untouched();
}

#[test]
fn debug_and_display_never_carry_values() {
    let tokens = RenewedTokens::new(secret(7), secret(8));
    assert_eq!(format!("{tokens:?}"), "RenewedTokens([REDACTED])");
    assert_eq!(format!("{tokens:#?}"), "RenewedTokens([REDACTED])");
    assert_eq!(
        format!("{:?}", SessionRefreshError::StoreFailed),
        "StoreFailed"
    );
    assert_eq!(
        SessionRefreshError::StoreFailed.to_string(),
        "renewed tokens could not be stored"
    );
}

fn secret(n: u64) -> SecretString {
    SecretString::new(n.to_string())
}

#[test]
fn the_refresh_future_is_send_when_the_ports_are() {
    fn assert_send<T: Send>(_: &T) {}
    let provider = FakeProvider::new();
    let fx = Fixture::new(provider.initial());
    let entry = fx.entry(Answer::Provider(&provider));
    assert_send(&entry.run(KEY, 0));
}

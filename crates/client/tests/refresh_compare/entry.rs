//! セッションの key で呼ぶ更新の入口の試験（TASK-325 1/8。OCL-56・AUDB-20・AUDB-19）。
//! 保存の口は `MemLock` に委ねる包み、Provider の口は `FakeProvider` の包みで表す。
//! 模擬の合格は OCL-56・AUDB-20 の根拠にならず、確定にしない（ACPT-7）。

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use fandhe_auth_client::refresh_coalesce::CoalesceError;
use fandhe_auth_client::refresh_coalesce::session_refresh::{
    RefreshRequestFailed, RefreshRequestPort, RefreshRevocationFailed, RefreshRevocationPort,
    RenewedTokens, SendMark, SessionRefreshError, SessionRefresher, SessionTokenStore,
    StoreRenewed, StoredRefresh,
};
use fandhe_auth_client::refresh_coalesce::shared::{SessionLock, SharedRefresh};
use fandhe_auth_secret::SecretString;

use crate::frame::{block_on, join_all, yield_once};
use crate::provider::{Exchange, FakeProvider, RefreshId};
use crate::shared::{MemGuard, MemLock, MockError};

mod bundled;
mod instances;
mod logout;
mod relogin;
mod revocation;
mod sharing;
mod store_contract;
mod two_instances;
mod unbundled;

const KEY: u32 = 1;
/// 合成のアクセストークンは、新しい refresh の番号にこれを足した数にする。
const ACCESS_OFFSET: u64 = 1_000;

#[derive(Default)]
struct Faults {
    load: AtomicBool,
    /// 印を置いた後に、送信の開始が失敗を返す。
    load_after_mark: AtomicBool,
    missing: AtomicBool,
    /// ログアウトの失効が確定した後に、失敗を返す。
    revoke_after_commit: AtomicBool,
    store: AtomicBool,
    /// 保存が確定した後、応答を返す前に 1 回譲る。
    yield_after_store: AtomicBool,
    /// 最初の保存だけ、書かずに失敗する。
    store_once: AtomicBool,
    /// 最初の保存の間に失効し、書かずに失敗する。
    revoke_on_store: AtomicBool,
    /// 保存の口を呼んだ回数。
    stores: AtomicUsize,
    /// 保存して世代を進めた後に失敗を返す。
    error_after_store: AtomicBool,
    /// 陰性対照: 世代も記録の有無も見ずに書く保存先。
    unconditional: AtomicBool,
    /// 排他の取得と読み取りの間に、別の書き手が書き換える。
    rewrite_before_load: AtomicBool,
    /// 排他の取得と読み取りの間に失効する。
    revoke_before_load: AtomicBool,
    /// 陰性対照: 世代を見ない読み取り。
    blind_load: AtomicBool,
    /// 陰性対照: 送信前の印を持たない保存先。
    ignore_mark: AtomicBool,
    /// 印の解放が失敗する（解けない）。
    release: AtomicBool,
    /// ログアウトの記録の失効が、何も変えずに失敗する。
    revoke: AtomicBool,
    /// 最後に解放した印の番号。
    released: AtomicUsize,
    /// 貸出の期限切れ（排他が重なる）を許す。
    lease_expired: AtomicBool,
}

#[derive(Clone)]
struct Store {
    lock: MemLock,
    faults: Arc<Faults>,
}

impl Store {
    fn assert_held(&self, key: u32) {
        let holders = self.lock.holders_of(key);
        let overlapped = self.faults.lease_expired.load(Ordering::SeqCst) && holders > 1;
        assert!(holders == 1 || overlapped);
    }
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
    fn release_mark(
        &self,
        key: &u32,
        observed: u64,
        mark: SendMark,
    ) -> impl Future<Output = Result<(), MockError>> {
        // 解放は排他を持つ間。
        self.assert_held(*key);
        self.faults
            .released
            .store(mark.number() as usize, Ordering::SeqCst);
        std::future::ready(if self.faults.release.load(Ordering::SeqCst) {
            Err(MockError)
        } else {
            self.lock.release_mark(*key, observed, mark);
            Ok(())
        })
    }

    fn begin_refresh(
        &self,
        key: &u32,
        observed: u64,
    ) -> impl Future<Output = Result<StoredRefresh, MockError>> {
        // 読み出しは排他を持つ間だけ。
        self.assert_held(*key);
        if self.faults.rewrite_before_load.load(Ordering::SeqCst) {
            write_elsewhere(&self.lock);
        }
        if self.faults.revoke_before_load.load(Ordering::SeqCst) {
            revoke_record(&self.lock);
        }
        std::future::ready(if self.faults.load.load(Ordering::SeqCst) {
            Err(MockError)
        } else if self.faults.load_after_mark.swap(false, Ordering::SeqCst) {
            let _ = self.lock.begin_at(*key, observed);
            Err(MockError)
        } else if self.faults.missing.load(Ordering::SeqCst) {
            Ok(StoredRefresh::Missing)
        } else if self.faults.ignore_mark.load(Ordering::SeqCst) {
            Ok(StoredRefresh::Current {
                refresh: self.lock.read(*key).to_secret(),
                mark: SendMark::new(0),
            })
        } else if self.faults.blind_load.load(Ordering::SeqCst) {
            Ok(self.lock.begin_at(*key, self.lock.generation_of(*key)))
        } else {
            Ok(self.lock.begin_at(*key, observed))
        })
    }

    fn store_renewed(
        &self,
        key: &u32,
        observed: u64,
        tokens: &RenewedTokens,
    ) -> impl Future<Output = Result<StoreRenewed, MockError>> {
        // 保存は解放の前。
        self.assert_held(*key);
        self.faults.stores.fetch_add(1, Ordering::SeqCst);
        let fail_once = self.faults.store_once.swap(false, Ordering::SeqCst);
        let revoke = self.faults.revoke_on_store.swap(false, Ordering::SeqCst);
        if revoke {
            revoke_record(&self.lock);
        }
        let result = if self.faults.store.load(Ordering::SeqCst) || fail_once || revoke {
            Err(MockError)
        } else {
            let next = RefreshId::from_secret(tokens.refresh_token());
            if self.faults.unconditional.load(Ordering::SeqCst) {
                self.lock.store(*key, next);
                Ok(StoreRenewed::Stored)
            } else if self.lock.store_if(*key, observed, next) {
                if self.faults.error_after_store.load(Ordering::SeqCst) {
                    Err(MockError)
                } else {
                    Ok(StoreRenewed::Stored)
                }
            } else {
                Ok(StoreRenewed::Superseded)
            }
        };
        // 書き込みはこの時点で確定している。
        let pause = self.faults.yield_after_store.load(Ordering::SeqCst);
        async move {
            if pause {
                yield_once().await;
            }
            result
        }
    }
}

#[derive(Clone, Copy)]
enum Answer<'a> {
    Provider(&'a FakeProvider),
    Fail(RefreshRequestFailed),
    Never,
    /// 提示された値から結果を決める（セッションの取り違えを見分ける）。
    Derive,
    /// Provider は回転したが、応答が届かない。
    LostResponse(&'a FakeProvider),
    /// Provider で回転した後、応答を返す前に共有の記録へ別の書き手が割り込む。
    Interfere(&'a FakeProvider, &'a MemLock, fn(&MemLock)),
    /// Provider に届いたが消費されず、口が `NotConsumed` を返す。
    StoppedBeforeConsumption(&'a FakeProvider),
    /// 陰性対照: Provider は回転したのに、口が `NotConsumed` を返す。
    MisreportConsumed(&'a FakeProvider),
}

/// 失効の口に渡された値の記録と、応答の指定。
#[derive(Default)]
struct Revocations {
    seen: Mutex<Vec<u64>>,
    /// 失効せずに失敗を返す。
    fail: AtomicBool,
    /// 応答を返さない。
    hang: AtomicBool,
}

#[derive(Clone)]
struct Port<'a> {
    answer: Answer<'a>,
    calls: Arc<AtomicUsize>,
    revocations: Arc<Revocations>,
}

impl RefreshRevocationPort for Port<'_> {
    async fn revoke_refresh(&self, refresh: &SecretString) -> Result<(), RefreshRevocationFailed> {
        let presented = RefreshId::from_secret(refresh);
        self.revocations
            .seen
            .lock()
            .expect("revocations")
            .push(presented.number());
        if self.revocations.hang.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        if self.revocations.fail.load(Ordering::SeqCst) {
            return Err(RefreshRevocationFailed::NotConfirmed);
        }
        match self.answer {
            Answer::Provider(p)
            | Answer::Interfere(p, _, _)
            | Answer::LostResponse(p)
            | Answer::StoppedBeforeConsumption(p)
            | Answer::MisreportConsumed(p) => p.revoke(presented),
            Answer::Fail(_) | Answer::Never | Answer::Derive => {}
        }
        Ok(())
    }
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
                Answer::Provider(p) => exchange(p, presented).await,
                Answer::Interfere(p, record, act) => {
                    let result = exchange(p, presented).await;
                    act(record);
                    result
                }
                // 同時の要求が重なるように 1 回譲る。
                Answer::Fail(f) => {
                    yield_once().await;
                    Err(f)
                }
                Answer::LostResponse(p) => {
                    exchange(p, presented).await?;
                    Err(RefreshRequestFailed::Unavailable)
                }
                Answer::StoppedBeforeConsumption(p) => {
                    p.fail_next_exchange();
                    let failed = exchange(p, presented).await;
                    assert!(failed.is_err());
                    Err(RefreshRequestFailed::NotConsumed)
                }
                Answer::MisreportConsumed(p) => {
                    exchange(p, presented).await?;
                    Err(RefreshRequestFailed::NotConsumed)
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

async fn exchange(
    provider: &FakeProvider,
    presented: RefreshId,
) -> Result<RenewedTokens, RefreshRequestFailed> {
    match provider.exchange(presented).await {
        Exchange::Renewed { next } => Ok(RenewedTokens::new(
            SecretString::new((next.number() + ACCESS_OFFSET).to_string()),
            next.to_secret(),
        )),
        Exchange::Rejected => Err(RefreshRequestFailed::Rejected),
        Exchange::Transient => Err(RefreshRequestFailed::Unavailable),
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
    revocations: Arc<Revocations>,
    initial: RefreshId,
}

impl Fixture {
    fn new(initial: RefreshId) -> Self {
        Self::with_lock(MemLock::new(initial), initial)
    }

    fn with_lock(lock: MemLock, initial: RefreshId) -> Self {
        Fixture {
            store: Store {
                lock,
                faults: Arc::default(),
            },
            calls: Arc::default(),
            revocations: Arc::default(),
            initial,
        }
    }

    fn entry<'a>(&self, answer: Answer<'a>) -> Entry<'a> {
        SessionRefresher::new(
            self.store.clone(),
            Port {
                answer,
                calls: Arc::clone(&self.calls),
                revocations: Arc::clone(&self.revocations),
            },
        )
    }

    fn stores(&self) -> usize {
        self.store.faults.stores.load(Ordering::SeqCst)
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    /// 失効の口に渡された番号の列。
    fn revoked(&self) -> Vec<u64> {
        self.revocations.seen.lock().expect("revocations").clone()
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
        assert!(!fx.store.lock.is_marked(KEY));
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
        (
            RefreshRequestFailed::NotConsumed,
            SessionRefreshError::NotConsumed,
        ),
    ] {
        let fx = Fixture::new(FakeProvider::new().initial());
        let entry = fx.entry(Answer::Fail(failure));
        let got = block_on(join_all(vec![req(&entry, KEY, 0), req(&entry, KEY, 0)]));
        assert!(got.iter().all(|g| *g == Got::Failed(expected)));
        assert_eq!(fx.calls(), 1);
        assert_eq!(
            fx.store.lock.is_marked(KEY),
            failure != RefreshRequestFailed::NotConsumed
        );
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
    assert_eq!((provider.arrivals(), fx.stores()), (1, 2));
    fx.assert_untouched();
}

#[test]
fn a_waiting_instance_does_not_send_after_an_unresolved_failure() {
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
        let unresolved = Got::Failed(SessionRefreshError::Unresolved);
        assert_eq!(got, vec![Got::Failed(expected), unresolved]);
        assert_eq!(fx.calls(), 1);
        // 同じインスタンスの後からの要求も出さない。
        assert_eq!(
            block_on(req(&a, KEY, 0)),
            Got::Failed(SessionRefreshError::Unresolved)
        );
        assert_eq!(fx.calls(), 1);
        assert_eq!(fx.store.lock.max_held(), 1);
        fx.assert_untouched();
    }
}

/// 回転後に保存できなくても、待っていた側は消費済みの値を再提示しない（AUDB-19）。
#[test]
fn a_waiting_instance_does_not_replay_after_a_store_failure() {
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
            Got::Failed(SessionRefreshError::Unresolved),
        ]
    );
    assert_eq!((fx.calls(), provider.arrivals(), fx.stores()), (1, 1, 2));
    // 系列は失効していない。
    assert!(provider.is_valid(RefreshId::from_secret(&secret(DISCARDED))));
    assert!(fx.store.lock.is_marked(KEY));
    fx.assert_untouched();
}

/// 陰性対照: 印を持たない保存先では、待っていた側が再提示して系列が失効する。
#[test]
fn control_a_store_without_marks_lets_the_waiting_instance_replay() {
    let provider = FakeProvider::new();
    let fx = Fixture::new(provider.initial());
    fx.store.faults.store.store(true, Ordering::SeqCst);
    fx.store.faults.ignore_mark.store(true, Ordering::SeqCst);
    let (a, b) = (
        fx.entry(Answer::Provider(&provider)),
        fx.entry(Answer::Provider(&provider)),
    );
    let got = block_on(join_all(vec![req(&a, KEY, 0), req(&b, KEY, 0)]));
    assert_eq!(got[1], Got::Failed(SessionRefreshError::Rejected));
    assert_eq!(provider.arrivals(), 2);
    assert!(!provider.is_valid(RefreshId::from_secret(&secret(DISCARDED))));
}

/// 模擬の Provider が最初の回転で出す番号。
const DISCARDED: u64 = 2;

#[test]
fn a_waiting_instance_succeeds_after_an_unconsumed_failure() {
    let provider = FakeProvider::new();
    let fx = Fixture::new(provider.initial());
    let (a, b) = (
        fx.entry(Answer::Fail(RefreshRequestFailed::NotConsumed)),
        fx.entry(Answer::Provider(&provider)),
    );
    let got = block_on(join_all(vec![req(&a, KEY, 0), req(&b, KEY, 0)]));
    let stored = fx.store.lock.read(KEY);
    assert_eq!(
        got,
        vec![
            Got::Failed(SessionRefreshError::NotConsumed),
            Got::Access(stored.number() + ACCESS_OFFSET),
        ]
    );
    assert!(stored != fx.initial && provider.is_valid(stored));
    assert_eq!((fx.calls(), provider.arrivals()), (2, 1));
    assert!(!fx.store.lock.is_marked(KEY));
}

#[test]
fn a_failed_release_keeps_the_mark_and_nothing_more_is_sent() {
    let provider = FakeProvider::new();
    let fx = Fixture::new(provider.initial());
    fx.store.faults.release.store(true, Ordering::SeqCst);
    let (a, b) = (
        fx.entry(Answer::Fail(RefreshRequestFailed::NotConsumed)),
        fx.entry(Answer::Provider(&provider)),
    );
    let got = block_on(join_all(vec![req(&a, KEY, 0), req(&b, KEY, 0)]));
    assert_eq!(
        got,
        vec![
            Got::Failed(SessionRefreshError::NotConsumed),
            Got::Failed(SessionRefreshError::Unresolved),
        ]
    );
    assert_eq!((fx.calls(), provider.arrivals()), (1, 0));
    assert!(fx.store.lock.is_marked(KEY));
}

#[test]
fn a_mark_left_by_a_failed_begin_keeps_the_refresh_unsent() {
    let provider = FakeProvider::new();
    let fx = Fixture::new(provider.initial());
    fx.store
        .faults
        .load_after_mark
        .store(true, Ordering::SeqCst);
    let entry = fx.entry(Answer::Provider(&provider));
    assert_eq!(
        block_on(req(&entry, KEY, 0)),
        Got::Failed(SessionRefreshError::LoadFailed)
    );
    assert_eq!(
        block_on(req(&entry, KEY, 0)),
        Got::Failed(SessionRefreshError::Unresolved)
    );
    assert_eq!((fx.calls(), provider.arrivals()), (0, 0));
    assert!(fx.store.lock.is_marked(KEY));
    fx.assert_untouched();
}

#[test]
fn a_late_or_repeated_release_does_not_remove_a_newer_mark() {
    let fx = Fixture::new(FakeProvider::new().initial());
    let first = fx.entry(Answer::Fail(RefreshRequestFailed::NotConsumed));
    block_on(req(&first, KEY, 0));
    let released = SendMark::new(fx.store.faults.released.load(Ordering::SeqCst) as u64);
    assert_eq!(released.number(), 1);
    assert!(!fx.store.lock.is_marked(KEY));
    // 同じ世代に、次の送信の印が置かれる。
    let second = fx.entry(Answer::Never);
    let mut sending = req(&second, KEY, 0);
    assert!(poll_once(&mut sending).is_none());
    fx.store.lock.release_mark(KEY, 0, released);
    assert!(fx.store.lock.is_marked(KEY));
}

#[test]
fn an_expired_lease_does_not_let_a_second_instance_send() {
    let provider = FakeProvider::new();
    let lock = MemLock::without_exclusion(provider.initial());
    let fx = Fixture::with_lock(lock, provider.initial());
    fx.store.faults.lease_expired.store(true, Ordering::SeqCst);
    let (a, b) = (
        fx.entry(Answer::Provider(&provider)),
        fx.entry(Answer::Provider(&provider)),
    );
    let mut first = req(&a, KEY, 0);
    assert!(poll_once(&mut first).is_none());
    assert_eq!(
        block_on(req(&b, KEY, 0)),
        Got::Failed(SessionRefreshError::Unresolved)
    );
    assert_eq!(fx.store.lock.max_held(), 2);
    assert!(matches!(block_on(first), Got::Access(_)));
    assert_eq!((fx.calls(), provider.arrivals()), (1, 1));
}

#[test]
fn a_revocation_or_a_new_login_clears_the_unresolved_state() {
    let fx = Fixture::new(FakeProvider::new().initial());
    let failing = fx.entry(Answer::Fail(RefreshRequestFailed::Unavailable));
    block_on(req(&failing, KEY, 0));
    assert!(fx.store.lock.is_marked(KEY));
    fx.store.lock.revoke(KEY);
    assert_eq!(
        block_on(req(&failing, KEY, 1)),
        Got::Failed(SessionRefreshError::NoStoredRefresh)
    );
    fx.store
        .lock
        .store(KEY, RefreshId::from_secret(&secret(OTHER)));
    let entry = fx.entry(Answer::Derive);
    assert_eq!(
        block_on(req(&entry, KEY, 2)),
        Got::Access(OTHER + 1 + ACCESS_OFFSET)
    );
}

#[test]
fn a_waiting_instance_does_not_replay_after_a_rotated_response_is_lost() {
    let provider = FakeProvider::new();
    let fx = Fixture::new(provider.initial());
    let (a, b) = (
        fx.entry(Answer::LostResponse(&provider)),
        fx.entry(Answer::Provider(&provider)),
    );
    let got = block_on(join_all(vec![req(&a, KEY, 0), req(&b, KEY, 0)]));
    assert_eq!(
        got,
        vec![
            Got::Failed(SessionRefreshError::Unavailable),
            Got::Failed(SessionRefreshError::Unresolved),
        ]
    );
    assert_eq!((fx.calls(), provider.arrivals()), (1, 1));
    assert!(provider.is_valid(RefreshId::from_secret(&secret(DISCARDED))));
    fx.assert_untouched();
}

/// 比較: 再提示しなくても保存中の値は消費済みで、有効な値は誰も持たない（系列は失効していない）。
#[test]
fn without_a_replay_the_stored_refresh_is_already_consumed() {
    let provider = FakeProvider::new();
    let fx = Fixture::new(provider.initial());
    fx.store.faults.store.store(true, Ordering::SeqCst);
    let entry = fx.entry(Answer::Provider(&provider));
    assert_eq!(
        block_on(req(&entry, KEY, 0)),
        Got::Failed(SessionRefreshError::StoreFailed)
    );
    assert_eq!(provider.arrivals(), 1);
    assert!(!provider.is_valid(fx.store.lock.read(KEY)));
    assert!(provider.is_valid(RefreshId::from_secret(&secret(DISCARDED))));
    fx.assert_untouched();
}

#[test]
fn a_waiting_instance_does_not_send_after_an_error_from_a_completed_store() {
    let provider = FakeProvider::new();
    let fx = Fixture::new(provider.initial());
    fx.store
        .faults
        .error_after_store
        .store(true, Ordering::SeqCst);
    let (a, b) = (
        fx.entry(Answer::Provider(&provider)),
        fx.entry(Answer::Provider(&provider)),
    );
    let got = block_on(join_all(vec![req(&a, KEY, 0), req(&b, KEY, 0)]));
    assert_eq!(
        got,
        vec![
            Got::Failed(SessionRefreshError::StoreFailed),
            Got::Elsewhere,
        ]
    );
    // やり直しは 1 回目の確定と重なり、何も書かない。
    assert_eq!((fx.calls(), provider.arrivals(), fx.stores()), (1, 1, 2));
    assert!(provider.is_valid(fx.store.lock.read(KEY)));
    assert_eq!(fx.store.lock.generation_of(KEY), 1);
}

#[test]
fn a_transient_store_failure_is_recovered_without_a_second_send() {
    let provider = FakeProvider::new();
    let fx = Fixture::new(provider.initial());
    fx.store.faults.store_once.store(true, Ordering::SeqCst);
    let (a, b) = (
        fx.entry(Answer::Provider(&provider)),
        fx.entry(Answer::Provider(&provider)),
    );
    let got = block_on(join_all(vec![req(&a, KEY, 0), req(&b, KEY, 0)]));
    let stored = fx.store.lock.read(KEY);
    assert_eq!(
        got,
        vec![Got::Access(stored.number() + ACCESS_OFFSET), Got::Elsewhere]
    );
    assert_eq!((fx.calls(), provider.arrivals(), fx.stores()), (1, 1, 2));
    assert!(provider.is_valid(stored));
    assert_eq!(fx.store.lock.generation_of(KEY), 1);
}

#[test]
fn the_store_retry_does_not_write_a_record_revoked_meanwhile() {
    let provider = FakeProvider::new();
    let fx = Fixture::new(provider.initial());
    fx.store
        .faults
        .revoke_on_store
        .store(true, Ordering::SeqCst);
    let entry = fx.entry(Answer::Provider(&provider));
    assert_eq!(
        block_on(req(&entry, KEY, 0)),
        Got::Failed(SessionRefreshError::StoreFailed)
    );
    assert_eq!((provider.arrivals(), fx.stores()), (1, 2));
    assert_revoked_and_intact(&fx);
}

/// 2 回とも失敗を返した保存が後から確定したら、次の要求は記録の読み直しで進む。
#[test]
fn a_late_commit_after_two_store_failures_is_picked_up_by_rereading() {
    let provider = FakeProvider::new();
    let fx = Fixture::new(provider.initial());
    fx.store.faults.store.store(true, Ordering::SeqCst);
    let (a, b) = (
        fx.entry(Answer::Provider(&provider)),
        fx.entry(Answer::Provider(&provider)),
    );
    block_on(join_all(vec![req(&a, KEY, 0), req(&b, KEY, 0)]));
    let late = RefreshId::from_secret(&secret(DISCARDED));
    assert!(fx.store.lock.store_if(KEY, 0, late));
    assert_eq!(block_on(req(&b, KEY, 0)), Got::Elsewhere);
    assert!(provider.is_valid(late));
    fx.store.faults.store.store(false, Ordering::SeqCst);
    assert!(matches!(block_on(req(&b, KEY, 1)), Got::Access(_)));
    assert_eq!(provider.arrivals(), 2);
}

#[test]
fn revoking_after_a_rejection_stops_further_sends() {
    let provider = FakeProvider::new();
    let fx = Fixture::new(provider.initial());
    fx.store
        .lock
        .store(KEY, RefreshId::from_secret(&secret(OTHER)));
    let entry = fx.entry(Answer::Provider(&provider));
    let observed = block_on(entry.generation(&KEY)).expect("generation");
    assert_eq!(
        block_on(req(&entry, KEY, observed)),
        Got::Failed(SessionRefreshError::Rejected)
    );
    assert_eq!(provider.arrivals(), 1);
    // 呼び出し側の義務: `run` に渡した世代と一致するときだけ失効させる。
    assert!(fx.store.lock.revoke_if(KEY, observed));
    assert!(!fx.store.lock.is_present(KEY));
    let next = block_on(entry.generation(&KEY)).expect("generation");
    assert_eq!(
        block_on(req(&entry, KEY, next)),
        Got::Failed(SessionRefreshError::NoStoredRefresh)
    );
    assert_eq!(provider.arrivals(), 1);
}

#[test]
fn a_follower_with_a_newer_generation_does_not_receive_the_leaders_rejection() {
    let provider = FakeProvider::new();
    let fx = Fixture::new(provider.initial());
    fx.store
        .lock
        .store(KEY, RefreshId::from_secret(&secret(OTHER)));
    let entry = fx.entry(Answer::Provider(&provider));
    let mut lead = req(&entry, KEY, 1);
    assert!(poll_once(&mut lead).is_none());
    // 先頭が送信している間に、別の書き手が記録を書き換える。
    fx.store.lock.store(KEY, provider.initial());
    let (mut newer, mut same) = (req(&entry, KEY, 2), req(&entry, KEY, 1));
    assert!(poll_once(&mut newer).is_none());
    assert!(poll_once(&mut same).is_none());
    let rejected = Got::Failed(SessionRefreshError::Rejected);
    assert_eq!(poll_once(&mut lead), Some(rejected));
    assert_eq!(poll_once(&mut newer), Some(Got::Elsewhere));
    assert_eq!(
        poll_once(&mut same),
        Some(Got::Failed(SessionRefreshError::Rejected))
    );
    assert_eq!(provider.arrivals(), 1);
    assert!(fx.store.lock.is_present(KEY));
    assert_eq!(fx.store.lock.read(KEY), provider.initial());
    assert_eq!(fx.store.lock.generation_of(KEY), 2);
    assert!(matches!(block_on(req(&entry, KEY, 2)), Got::Access(_)));
    assert_eq!(provider.arrivals(), 2);
}

/// 先頭の保存が確定し、応答の前で止まるところまで進める。
fn lead_stopped_after_store<'a, 'p: 'a>(fx: &Fixture, entry: &'a Entry<'p>) -> Req<'a> {
    fx.store
        .faults
        .yield_after_store
        .store(true, Ordering::SeqCst);
    let mut lead = req(entry, KEY, 0);
    assert!(poll_once(&mut lead).is_none());
    assert!(poll_once(&mut lead).is_none());
    assert_eq!(fx.store.lock.generation_of(KEY), 1);
    lead
}

#[test]
fn a_logout_after_the_store_does_not_hand_the_token_to_a_newer_generation() {
    let fx = Fixture::new(FakeProvider::new().initial());
    let entry = fx.entry(Answer::Derive);
    let mut lead = lead_stopped_after_store(&fx, &entry);
    let mut same = req(&entry, KEY, 0);
    fx.store.lock.revoke(KEY);
    let observed = block_on(entry.generation(&KEY)).expect("generation");
    let mut newer = req(&entry, KEY, observed);
    assert!(poll_once(&mut same).is_none());
    assert!(poll_once(&mut newer).is_none());
    let access = Got::Access(fx.initial.number() + 1 + ACCESS_OFFSET);
    assert_eq!(poll_once(&mut lead), Some(access));
    assert_eq!(poll_once(&mut newer), Some(Got::Elsewhere));
    assert_eq!(
        poll_once(&mut same),
        Some(Got::Access(fx.initial.number() + 1 + ACCESS_OFFSET))
    );
    assert_eq!(
        block_on(req(&entry, KEY, observed)),
        Got::Failed(SessionRefreshError::NoStoredRefresh)
    );
    assert_eq!(fx.calls(), 1);
}

#[test]
fn a_new_login_does_not_receive_the_previous_logins_token() {
    let fx = Fixture::new(FakeProvider::new().initial());
    let entry = fx.entry(Answer::Derive);
    let mut lead = lead_stopped_after_store(&fx, &entry);
    fx.store.lock.revoke(KEY);
    fx.store
        .lock
        .store(KEY, RefreshId::from_secret(&secret(OTHER)));
    let observed = block_on(entry.generation(&KEY)).expect("generation");
    let mut newer = req(&entry, KEY, observed);
    assert!(poll_once(&mut newer).is_none());
    assert!(matches!(poll_once(&mut lead), Some(Got::Access(_))));
    assert_eq!(poll_once(&mut newer), Some(Got::Elsewhere));
    fx.store
        .faults
        .yield_after_store
        .store(false, Ordering::SeqCst);
    assert_eq!(
        block_on(req(&entry, KEY, observed)),
        Got::Access(OTHER + 1 + ACCESS_OFFSET)
    );
}

#[test]
fn a_conditional_revocation_keeps_a_record_written_after_the_rejection() {
    let provider = FakeProvider::new();
    let fx = Fixture::new(provider.initial());
    fx.store
        .lock
        .store(KEY, RefreshId::from_secret(&secret(OTHER)));
    let entry = fx.entry(Answer::Provider(&provider));
    let observed = block_on(entry.generation(&KEY)).expect("generation");
    assert_eq!(
        block_on(req(&entry, KEY, observed)),
        Got::Failed(SessionRefreshError::Rejected)
    );
    // 拒否を受けた後、失効させる前に別の書き手が書く。
    fx.store.lock.store(KEY, provider.initial());
    assert!(!fx.store.lock.revoke_if(KEY, observed));
    assert!(fx.store.lock.is_present(KEY));
    assert_eq!(fx.store.lock.read(KEY), provider.initial());
    let next = block_on(entry.generation(&KEY)).expect("generation");
    assert!(matches!(block_on(req(&entry, KEY, next)), Got::Access(_)));
}

#[test]
fn no_waiting_instance_replays_after_a_lost_response() {
    let provider = FakeProvider::new();
    let fx = Fixture::new(provider.initial());
    let (a, b, c) = (
        fx.entry(Answer::LostResponse(&provider)),
        fx.entry(Answer::Provider(&provider)),
        fx.entry(Answer::Provider(&provider)),
    );
    let got = block_on(join_all(vec![
        req(&a, KEY, 0),
        req(&b, KEY, 0),
        req(&c, KEY, 0),
    ]));
    let unresolved = Got::Failed(SessionRefreshError::Unresolved);
    assert_eq!(got[0], Got::Failed(SessionRefreshError::Unavailable));
    assert!(got[1..].iter().all(|g| *g == unresolved));
    assert_eq!((fx.calls(), provider.arrivals()), (1, 1));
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
    assert_eq!(
        block_on(req(&entry, KEY, 0)),
        Got::Failed(SessionRefreshError::Unresolved)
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
        "storing renewed tokens failed; outcome is unknown"
    );
}

/// 別の書き手が書いた値（模擬の Provider が出さない番号）。
const OTHER: u64 = 900;

fn revoke_record(record: &MemLock) {
    record.revoke(KEY);
}

fn remove_record(record: &MemLock) {
    record.remove_without_bump(KEY);
}

fn write_elsewhere(record: &MemLock) {
    record.store(KEY, RefreshId::from_secret(&secret(OTHER)));
}

fn leave_alone(_: &MemLock) {}

/// 割り込み `act` の下で、同じ世代を見た要求を `width` 件出す。
fn run_interfered(fx: &Fixture, act: fn(&MemLock), width: usize) -> Vec<Got> {
    let provider = FakeProvider::new();
    let entry = fx.entry(Answer::Interfere(&provider, &fx.store.lock, act));
    let got = block_on(join_all((0..width).map(|_| req(&entry, KEY, 0)).collect()));
    assert_eq!(provider.arrivals(), 1);
    assert_eq!(fx.store.lock.held_now(), 0);
    got
}

#[test]
fn a_record_removed_during_the_request_is_not_revived() {
    let fx = Fixture::new(FakeProvider::new().initial());
    let got = run_interfered(&fx, remove_record, 2);
    let superseded = Got::Failed(SessionRefreshError::Superseded);
    assert_eq!(got.len(), 2);
    assert!(got.iter().all(|g| *g == superseded));
    assert!(!fx.store.lock.is_present(KEY));
    assert_eq!(fx.store.lock.read(KEY), fx.initial);
    assert_eq!(fx.store.lock.generation_of(KEY), 0);
}

#[test]
fn a_record_revoked_during_the_request_is_not_stored() {
    let fx = Fixture::new(FakeProvider::new().initial());
    let got = run_interfered(&fx, revoke_record, 1);
    assert_eq!(got, vec![Got::Failed(SessionRefreshError::Superseded)]);
    assert!(!fx.store.lock.is_present(KEY));
    assert_eq!(fx.store.lock.read(KEY), fx.initial);
    assert_eq!(fx.store.lock.generation_of(KEY), 1);
}

#[test]
fn a_revoked_record_is_not_sent_with_the_new_generation() {
    let provider = FakeProvider::new();
    let fx = Fixture::new(provider.initial());
    fx.store.lock.revoke(KEY);
    let entry = fx.entry(Answer::Provider(&provider));
    let observed = block_on(entry.generation(&KEY)).expect("generation");
    assert_eq!(observed, 1);
    assert_eq!(
        block_on(req(&entry, KEY, observed)),
        Got::Failed(SessionRefreshError::NoStoredRefresh)
    );
    assert_eq!(provider.arrivals(), 0);
    assert_revoked_and_intact(&fx);
}

/// 失効の後、refresh の値と世代が失効の時点のままで、記録は戻っていない。
fn assert_revoked_and_intact(fx: &Fixture) {
    assert_eq!(fx.store.lock.read(KEY), fx.initial);
    assert_eq!(fx.store.lock.generation_of(KEY), 1);
    assert!(!fx.store.lock.is_present(KEY));
    assert_eq!(fx.store.lock.held_now(), 0);
}

#[test]
fn a_revocation_while_waiting_is_elsewhere_and_then_missing() {
    let provider = FakeProvider::new();
    let fx = Fixture::new(provider.initial());
    let entry = fx.entry(Answer::Provider(&provider));
    let (guard, observed) = block_on(fx.store.lock.acquire(&KEY)).expect("acquire");
    let mut waiting = req(&entry, KEY, observed);
    assert!(poll_once(&mut waiting).is_none());
    fx.store.lock.revoke(KEY);
    drop(guard);
    assert_eq!(poll_once(&mut waiting), Some(Got::Elsewhere));
    let observed = block_on(entry.generation(&KEY)).expect("generation");
    assert_eq!(
        block_on(req(&entry, KEY, observed)),
        Got::Failed(SessionRefreshError::NoStoredRefresh)
    );
    assert_eq!((fx.calls(), provider.arrivals()), (0, 0));
    assert_revoked_and_intact(&fx);
}

#[test]
fn a_revocation_before_the_read_is_not_sent() {
    let provider = FakeProvider::new();
    let fx = Fixture::new(provider.initial());
    fx.store
        .faults
        .revoke_before_load
        .store(true, Ordering::SeqCst);
    let entry = fx.entry(Answer::Provider(&provider));
    assert_eq!(
        block_on(req(&entry, KEY, 0)),
        Got::Failed(SessionRefreshError::NoStoredRefresh)
    );
    assert_eq!((fx.calls(), provider.arrivals()), (0, 0));
    assert_revoked_and_intact(&fx);
}

#[test]
fn a_record_rewritten_before_the_read_is_not_sent() {
    let provider = FakeProvider::new();
    let fx = Fixture::new(provider.initial());
    fx.store
        .faults
        .rewrite_before_load
        .store(true, Ordering::SeqCst);
    let entry = fx.entry(Answer::Provider(&provider));
    let got = block_on(join_all(vec![req(&entry, KEY, 0), req(&entry, KEY, 0)]));
    assert_eq!(got, vec![Got::Elsewhere, Got::Elsewhere]);
    assert_eq!((fx.calls(), provider.arrivals()), (0, 0));
    assert_eq!(fx.store.lock.read(KEY).number(), OTHER);
    assert_eq!(fx.store.lock.generation_of(KEY), 1);
    assert_eq!(fx.store.lock.held_now(), 0);
}

#[test]
fn control_a_read_ignoring_the_generation_reaches_the_provider() {
    let provider = FakeProvider::new();
    let fx = Fixture::new(provider.initial());
    fx.store
        .faults
        .rewrite_before_load
        .store(true, Ordering::SeqCst);
    fx.store.faults.blind_load.store(true, Ordering::SeqCst);
    let entry = fx.entry(Answer::Provider(&provider));
    block_on(req(&entry, KEY, 0));
    assert_eq!(provider.arrivals(), 1);
}

#[test]
fn a_record_rewritten_during_the_request_is_not_overwritten() {
    let fx = Fixture::new(FakeProvider::new().initial());
    let got = run_interfered(&fx, write_elsewhere, 1);
    assert_eq!(got, vec![Got::Failed(SessionRefreshError::Superseded)]);
    assert_eq!(fx.store.lock.read(KEY).number(), OTHER);
    assert_eq!(fx.store.lock.generation_of(KEY), 1);
}

#[test]
fn control_an_undisturbed_request_is_stored_once() {
    let fx = Fixture::new(FakeProvider::new().initial());
    let got = run_interfered(&fx, leave_alone, 1);
    let stored = fx.store.lock.read(KEY);
    assert_eq!(got, vec![Got::Access(stored.number() + ACCESS_OFFSET)]);
    assert!(stored != fx.initial && fx.store.lock.is_present(KEY));
    assert_eq!(fx.store.lock.generation_of(KEY), 1);
}

#[test]
fn control_an_unconditional_store_revives_and_overwrites() {
    for act in [
        remove_record as fn(&MemLock),
        revoke_record,
        write_elsewhere,
    ] {
        let fx = Fixture::new(FakeProvider::new().initial());
        fx.store.faults.unconditional.store(true, Ordering::SeqCst);
        let got = run_interfered(&fx, act, 1);
        assert!(matches!(got[0], Got::Access(_)));
        assert!(fx.store.lock.is_present(KEY));
        let stored = fx.store.lock.read(KEY);
        assert!(stored != fx.initial && stored.number() != OTHER);
    }
}

#[test]
fn generation_reads_the_same_record() {
    let provider = FakeProvider::new();
    let fx = Fixture::new(provider.initial());
    let entry = fx.entry(Answer::Provider(&provider));
    assert_eq!(block_on(entry.generation(&KEY)), Ok(0));
    block_on(req(&entry, KEY, 0));
    assert_eq!(block_on(entry.generation(&KEY)), Ok(1));
    fx.store.lock.fail_next_generation();
    assert_eq!(
        block_on(entry.generation(&KEY)),
        Err(SessionRefreshError::LoadFailed)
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
    assert_send(&entry.generation(&KEY));
}

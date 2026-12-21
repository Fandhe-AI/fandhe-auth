//! 共有の記録による排他と、インスタンスをまたぐ束ねの試験（TASK-597 3/6。OCL-56・AUDB-20・AUDB-19）。
//! 2 インスタンスは、1 つの記録・1 つの `FakeProvider` を共有する 2 つの束ねで表す。
//! 契約規模の合否は TASK-597 4/6、2 インスタンスの比較は 5/6 で扱う。模擬の合格は根拠にならない（ACPT-7）。

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use fandhe_auth_client::refresh_coalesce::shared::{
    SessionLock, SharedRefresh, SharedRefreshCoalescer,
};
use fandhe_auth_client::refresh_coalesce::{CoalesceError, SessionRefreshCoalescer};

use crate::frame::{Outcome, block_on, join_all, yield_once};
use crate::provider::{Exchange, FakeProvider};
use crate::shared::MemLock;

type Inst = SharedRefreshCoalescer<u32, Outcome, MemLock>;
type Res = Result<SharedRefresh<Outcome>, CoalesceError>;
type Req<'a> = Pin<Box<dyn Future<Output = Res> + 'a>>;

const KEY: u32 = 1;

/// 保存中の refresh は排他の後（`lead` の中）で読む。
pub(crate) async fn exchange_and_store(
    lock: &MemLock,
    provider: &FakeProvider,
    key: u32,
) -> Outcome {
    let presented = lock.read(key);
    yield_once().await;
    match provider.exchange(presented).await {
        Exchange::Renewed { next } => {
            lock.store(key, next);
            Outcome::Renewed
        }
        Exchange::Rejected => Outcome::Rejected,
        Exchange::Transient => Outcome::Failed,
    }
}

fn req<'a>(inst: &'a Inst, lock: &'a MemLock, provider: &'a FakeProvider, key: u32) -> Req<'a> {
    let observed = lock.generation_of(key);
    Box::pin(inst.run(key, observed, move || {
        exchange_and_store(lock, provider, key)
    }))
}

fn setup() -> (FakeProvider, MemLock) {
    let provider = FakeProvider::new();
    let lock = MemLock::new(provider.initial());
    (provider, lock)
}

fn relogin(provider: &FakeProvider, lock: &MemLock) -> bool {
    !provider.is_valid(lock.read(KEY))
}

fn poll_once<T>(fut: &mut Pin<Box<dyn Future<Output = T> + '_>>) -> Option<T> {
    let mut cx = Context::from_waker(Waker::noop());
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    }
}

fn two_instances(
    lock: &MemLock,
    width: usize,
    provider: &FakeProvider,
    a: &Inst,
    b: &Inst,
) -> Vec<Res> {
    let mut futs = Vec::new();
    for inst in [a, b] {
        for _ in 0..width {
            futs.push(req(inst, lock, provider, KEY));
        }
    }
    block_on(join_all(futs))
}

#[test]
fn the_shared_record_admits_one_holder_at_a_time() {
    let (provider, lock) = setup();
    let (a, b) = (Inst::new(lock.clone()), Inst::new(lock.clone()));
    let out = two_instances(&lock, 1, &provider, &a, &b);
    assert!(out.iter().all(Result::is_ok));
    assert_eq!(lock.max_held(), 1);
    assert_eq!(lock.held_now(), 0);
    assert_eq!(provider.arrivals(), 1);
}

#[test]
fn concurrent_refreshes_across_instances_reach_the_provider_once() {
    for width in [2usize, 8] {
        let (provider, lock) = setup();
        let (a, b) = (Inst::new(lock.clone()), Inst::new(lock.clone()));
        let out = two_instances(&lock, width, &provider, &a, &b);
        assert_eq!(out.len(), 2 * width);
        assert!(out.iter().all(Result::is_ok));
        let elsewhere = out
            .iter()
            .filter(|r| matches!(r, Ok(SharedRefresh::RenewedElsewhere)))
            .count();
        let renewed = out
            .iter()
            .filter(|r| matches!(r, Ok(SharedRefresh::Renewed(Outcome::Renewed))))
            .count();
        assert!(elsewhere > 0);
        assert_eq!(elsewhere + renewed, 2 * width);
        assert_eq!(provider.arrivals(), 1);
        assert!(!relogin(&provider, &lock));
        assert_eq!(lock.generation_of(KEY), 1);
        assert_eq!(lock.max_held(), 1);
    }
}

#[test]
fn a_waiter_runs_its_own_refresh_when_the_earlier_one_did_not_write() {
    let (provider, lock) = setup();
    provider.fail_next_exchange();
    let (a, b) = (Inst::new(lock.clone()), Inst::new(lock.clone()));
    let out = block_on(join_all(vec![
        req(&a, &lock, &provider, KEY),
        req(&b, &lock, &provider, KEY),
    ]));
    assert!(out[0] == Ok(SharedRefresh::Renewed(Outcome::Failed)));
    assert!(out[1] == Ok(SharedRefresh::Renewed(Outcome::Renewed)));
    assert_eq!(provider.arrivals(), 2);
    assert!(!relogin(&provider, &lock));
}

#[test]
fn control_without_exclusion_is_counted() {
    let provider = FakeProvider::new();
    let lock = MemLock::without_exclusion(provider.initial());
    let (a, b) = (Inst::new(lock.clone()), Inst::new(lock.clone()));
    let out = two_instances(&lock, 1, &provider, &a, &b);
    assert!(out.iter().all(Result::is_ok));
    assert_eq!(provider.arrivals(), 2);
    assert_eq!(lock.max_held(), 2);
    assert!(relogin(&provider, &lock));
}

#[test]
fn control_without_generation_bump_leaves_the_comparison_to_the_record() {
    let provider = FakeProvider::new();
    let lock = MemLock::without_generation_bump(provider.initial());
    let (a, b) = (Inst::new(lock.clone()), Inst::new(lock.clone()));
    let out = two_instances(&lock, 1, &provider, &a, &b);
    assert!(out.iter().all(Result::is_ok));
    assert_eq!(provider.arrivals(), 2);
    assert!(!relogin(&provider, &lock));
}

#[test]
fn control_without_a_shared_record_is_counted() {
    let (provider, lock) = setup();
    let (a, b): (SessionRefreshCoalescer<u32, Outcome>, _) = (
        SessionRefreshCoalescer::new(),
        SessionRefreshCoalescer::new(),
    );
    let futs: Vec<Pin<Box<dyn Future<Output = _>>>> = vec![
        Box::pin(a.run(KEY, || exchange_and_store(&lock, &provider, KEY))),
        Box::pin(b.run(KEY, || exchange_and_store(&lock, &provider, KEY))),
    ];
    let out = block_on(join_all(futs));
    assert!(out.iter().all(Result::is_ok));
    assert_eq!(provider.arrivals(), 2);
    assert!(relogin(&provider, &lock));
}

#[test]
fn acquire_failure_never_reaches_the_provider_and_is_not_retried() {
    let (provider, lock) = setup();
    lock.fail_next_acquire();
    let a = Inst::new(lock.clone());
    let out = [block_on(req(&a, &lock, &provider, KEY))];
    assert!(
        out.iter()
            .all(|r| *r == Err(CoalesceError::SharedLockFailed))
    );
    assert_eq!(provider.arrivals(), 0);
    assert_eq!(lock.acquires(), 1);
    assert_eq!(lock.held_now(), 0);
    // 失敗は 1 回で終わり、次の要求は新しく始まる。
    assert!(
        block_on(req(&a, &lock, &provider, KEY)) == Ok(SharedRefresh::Renewed(Outcome::Renewed))
    );
}

#[test]
fn generation_read_failure_is_reported_to_the_caller_before_run() {
    let (_provider, lock) = setup();
    lock.fail_next_generation();
    let a = Inst::new(lock.clone());
    // 世代は呼び出し側が読む。読めなければ run に入らず、排他も取らない。
    assert!(block_on(lock.generation(&KEY)).is_err());
    assert_eq!((lock.generations(), lock.acquires()), (1, 0));
    assert!(block_on(lock.generation(&KEY)).is_ok());
    let provider = FakeProvider::new();
    assert!(
        block_on(req(&a, &lock, &provider, KEY)) == Ok(SharedRefresh::Renewed(Outcome::Renewed))
    );
}

#[test]
fn acquire_failure_after_waiting_reaches_the_leader_and_same_instance_followers() {
    let (provider, lock) = setup();
    let (a, b) = (Inst::new(lock.clone()), Inst::new(lock.clone()));
    let mut holder = parked_leader(&b, KEY);
    assert!(poll_once(&mut holder).is_none());
    let mut lead = req(&a, &lock, &provider, KEY);
    let mut follower = req(&a, &lock, &provider, KEY);
    assert!(poll_once(&mut lead).is_none());
    assert!(poll_once(&mut follower).is_none());
    lock.fail_next_grant();
    drop(holder);
    assert!(poll_once(&mut lead) == Some(Err(CoalesceError::SharedLockFailed)));
    assert!(poll_once(&mut follower) == Some(Err(CoalesceError::SharedLockFailed)));
    assert_eq!(provider.arrivals(), 0);
    assert_eq!(lock.held_now(), 0);
}

#[test]
fn a_request_joining_between_store_and_release_does_not_refresh_again() {
    let (provider, lock) = setup();
    let (a, b) = (Inst::new(lock.clone()), Inst::new(lock.clone()));
    let next = provider.initial();
    // B は A が保存する前の世代で更新が要ると判断している。
    let mut waiter = req(&b, &lock, &provider, KEY);
    let l = lock.clone();
    let mut holder: Req<'_> = Box::pin(a.run(KEY, 0, move || async move {
        l.store(KEY, next);
        std::future::pending::<Outcome>().await
    }));
    assert!(poll_once(&mut holder).is_none());
    assert_eq!(lock.generation_of(KEY), 1);
    assert!(poll_once(&mut waiter).is_none());
    drop(holder);
    assert!(poll_once(&mut waiter) == Some(Ok(SharedRefresh::RenewedElsewhere)));
    assert_eq!(provider.arrivals(), 0);
}

/// 先頭が排他を持ったまま止まっている状態を作る。
fn parked_leader<'a>(inst: &'a Inst, key: u32) -> Req<'a> {
    Box::pin(async move { inst.run(key, 0, std::future::pending::<Outcome>).await })
}

#[test]
fn dropping_the_holding_leader_releases_and_abandons_followers() {
    let (provider, lock) = setup();
    let (a, b) = (Inst::new(lock.clone()), Inst::new(lock.clone()));
    let mut lead = parked_leader(&a, KEY);
    let mut follower = req(&a, &lock, &provider, KEY);
    let mut other = req(&b, &lock, &provider, KEY);
    assert!(poll_once(&mut lead).is_none());
    assert!(poll_once(&mut follower).is_none());
    assert!(poll_once(&mut other).is_none());
    assert_eq!(lock.held_now(), 1);
    drop(lead);
    assert_eq!(lock.held_now(), 0);
    assert!(poll_once(&mut follower) == Some(Err(CoalesceError::LeaderAbandoned)));
    let r = block_on(other);
    assert!(r == Ok(SharedRefresh::Renewed(Outcome::Renewed)));
    assert_eq!(provider.arrivals(), 1);
}

#[test]
fn a_panicking_lead_releases_the_exclusion() {
    let (provider, lock) = setup();
    let a = Inst::new(lock.clone());
    let mut lead: Req<'_> = Box::pin(a.run(KEY, 0, || async {
        yield_once().await;
        panic!("boom")
    }));
    let mut follower = req(&a, &lock, &provider, KEY);
    assert!(poll_once(&mut lead).is_none());
    assert!(poll_once(&mut follower).is_none());
    assert_eq!(lock.held_now(), 1);
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| poll_once(&mut lead)));
    assert!(r.is_err());
    assert_eq!(lock.held_now(), 0);
    assert!(poll_once(&mut follower) == Some(Err(CoalesceError::LeaderAbandoned)));
    assert_eq!(provider.arrivals(), 0);
}

#[test]
fn dropping_a_waiting_leader_leaves_the_queue_and_keeps_the_holder() {
    let (provider, lock) = setup();
    let (a, b) = (Inst::new(lock.clone()), Inst::new(lock.clone()));
    let mut holder = parked_leader(&a, KEY);
    let mut waiter = req(&b, &lock, &provider, KEY);
    assert!(poll_once(&mut holder).is_none());
    assert!(poll_once(&mut waiter).is_none());
    assert_eq!(lock.waiters(KEY), 1);
    drop(waiter);
    assert_eq!(lock.waiters(KEY), 0);
    assert_eq!(lock.held_now(), 1);
    drop(holder);
    assert_eq!(lock.held_now(), 0);
}

#[test]
fn different_keys_do_not_wait_for_each_other() {
    let (provider, lock) = setup();
    let (a, b) = (Inst::new(lock.clone()), Inst::new(lock.clone()));
    let mut holder = parked_leader(&a, KEY);
    assert!(poll_once(&mut holder).is_none());
    let r = block_on(req(&b, &lock, &provider, 2));
    assert!(r == Ok(SharedRefresh::Renewed(Outcome::Renewed)));
    assert_eq!(lock.held_now(), 1);
}

#[test]
fn run_is_send_when_the_lock_futures_are() {
    fn assert_send<T: Send>(_: &T) {}
    let lock = MemLock::new(FakeProvider::new().initial());
    let inst = Inst::new(lock);
    assert_send(&inst.run(KEY, 0, || async { Outcome::Renewed }));
}

#[test]
fn shared_lock_failure_display_is_fixed_english() {
    assert_eq!(
        CoalesceError::SharedLockFailed.to_string(),
        "shared refresh lock failed"
    );
}

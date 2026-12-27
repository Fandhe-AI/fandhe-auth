//! 共有の記録を介した 2 インスタンスの排他の試験（TASK-325 3/8。OCL-56・AUDB-20・AUDB-19）。
//! 貸出の期限切れは `MemLock::without_exclusion` で模す。模擬の合格は確定の根拠にしない（ACPT-7）。

use std::sync::{Barrier, Mutex};
use std::thread;

use super::sharing::{Gate, GatedPort, drive};
use super::*;

/// スレッドの試験の繰り返し回数（試験の条件で、要求値ではない）。
const ROUNDS: usize = 200;

#[test]
fn two_instances_on_threads_send_one_request() {
    const PER_INSTANCE: usize = 2;
    const WIDTH: usize = 2 * PER_INSTANCE;
    for _ in 0..ROUNDS {
        let provider = FakeProvider::new();
        let fx = Fixture::new(provider.initial());
        let gate = Gate {
            width: WIDTH,
            state: Mutex::default(),
        };
        let instances = [(), ()].map(|()| {
            SessionRefresher::new(
                fx.store.clone(),
                GatedPort {
                    provider: &provider,
                    gate: &gate,
                },
            )
        });
        let start = Barrier::new(WIDTH);
        let got: Vec<Vec<Got>> = thread::scope(|s| {
            let handles = instances.each_ref().map(|entry| {
                [(); PER_INSTANCE].map(|()| {
                    let (start, gate) = (&start, &gate);
                    s.spawn(move || {
                        start.wait();
                        let fut = Box::pin(async { view(entry.run(KEY, 0).await) });
                        drive(fut, || gate.arrive())
                    })
                })
            });
            handles
                .into_iter()
                .map(|hs| {
                    hs.into_iter()
                        .map(|h| h.join().expect("request thread"))
                        .collect()
                })
                .collect()
        });
        let stored = fx.store.lock.read(KEY);
        let access = Got::Access(stored.number() + ACCESS_OFFSET);
        let sent = usize::from(got[0][0] != access);
        assert!(got[sent].iter().all(|g| *g == access), "{got:?}");
        assert!(
            got[1 - sent].iter().all(|g| *g == Got::Elsewhere),
            "{got:?}"
        );
        assert_eq!((provider.arrivals(), fx.stores()), (1, 1));
        assert_eq!((fx.store.lock.acquires(), fx.store.lock.max_held()), (2, 1));
        assert!(provider.is_valid(stored));
    }
}

/// 貸出の期限が切れ、2 つ目のインスタンスも排他を取れる構成。
fn expiring_fixture(provider: &FakeProvider) -> Fixture {
    let lock = MemLock::without_exclusion(provider.initial());
    let fx = Fixture::with_lock(lock, provider.initial());
    fx.store.faults.lease_expired.store(true, Ordering::SeqCst);
    fx
}

/// 最初の保存が失敗し、やり直しの前で止まるところまで進める。
fn stopped_before_the_store_retry<'a, 'p: 'a>(fx: &Fixture, entry: &'a Entry<'p>) -> Req<'a> {
    fx.store.faults.store_once.store(true, Ordering::SeqCst);
    fx.store
        .faults
        .yield_after_store
        .store(true, Ordering::SeqCst);
    let mut first = req(entry, KEY, 0);
    assert!(poll_once(&mut first).is_none());
    assert!(poll_once(&mut first).is_none());
    assert_eq!((fx.stores(), fx.store.lock.generation_of(KEY)), (1, 0));
    first
}

#[test]
fn a_lease_expiring_before_the_store_retry_does_not_cause_a_second_send() {
    let provider = FakeProvider::new();
    let fx = expiring_fixture(&provider);
    let (a, b) = (
        fx.entry(Answer::Provider(&provider)),
        fx.entry(Answer::Provider(&provider)),
    );
    let first = stopped_before_the_store_retry(&fx, &a);
    assert_eq!(
        block_on(req(&b, KEY, 0)),
        Got::Failed(SessionRefreshError::Unresolved)
    );
    let got = block_on(first);
    let stored = fx.store.lock.read(KEY);
    assert_eq!(got, Got::Access(stored.number() + ACCESS_OFFSET));
    assert_eq!(block_on(req(&b, KEY, 0)), Got::Elsewhere);
    assert_eq!(fx.store.lock.max_held(), 2);
    assert_eq!((fx.calls(), provider.arrivals(), fx.stores()), (1, 1, 2));
    assert!(provider.is_valid(stored));
}

#[test]
fn a_store_retry_does_not_overwrite_a_new_login_made_after_the_lease_expired() {
    let provider = FakeProvider::new();
    let fx = expiring_fixture(&provider);
    let (a, b) = (
        fx.entry(Answer::Provider(&provider)),
        fx.entry(Answer::Provider(&provider)),
    );
    let first = stopped_before_the_store_retry(&fx, &a);
    assert_eq!(
        block_on(req(&b, KEY, 0)),
        Got::Failed(SessionRefreshError::Unresolved)
    );
    // B の側が打ち切って失効させ、再ログインする。
    assert!(fx.store.lock.revoke_if(KEY, 0));
    write_elsewhere(&fx.store.lock);
    assert_eq!(
        block_on(first),
        Got::Failed(SessionRefreshError::StoreFailed)
    );
    assert_eq!(fx.store.lock.read(KEY).number(), OTHER);
    assert_eq!(fx.store.lock.generation_of(KEY), 2);
    assert_eq!((provider.arrivals(), fx.stores()), (1, 2));
}

#[test]
fn a_lease_expiring_before_the_release_lets_the_next_instance_send_only_after_it() {
    let provider = FakeProvider::new();
    let fx = expiring_fixture(&provider);
    let (a, b) = (
        fx.entry(Answer::Fail(RefreshRequestFailed::NotConsumed)),
        fx.entry(Answer::Provider(&provider)),
    );
    let mut first = req(&a, KEY, 0);
    assert!(poll_once(&mut first).is_none());
    assert_eq!(
        block_on(req(&b, KEY, 0)),
        Got::Failed(SessionRefreshError::Unresolved)
    );
    assert_eq!(provider.arrivals(), 0);
    assert_eq!(
        block_on(first),
        Got::Failed(SessionRefreshError::NotConsumed)
    );
    assert!(matches!(block_on(req(&b, KEY, 0)), Got::Access(_)));
    assert_eq!(fx.store.lock.max_held(), 2);
    assert_eq!((fx.calls(), provider.arrivals()), (2, 1));
}

/// `NotConsumed` は応答の種類ではなく、消費より前に止まったかで決まる。
#[test]
fn a_request_stopped_before_consumption_can_be_sent_again() {
    let provider = FakeProvider::new();
    let fx = Fixture::new(provider.initial());
    let (a, b) = (
        fx.entry(Answer::StoppedBeforeConsumption(&provider)),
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
    assert_eq!(provider.arrivals(), 2);
    assert!(stored != fx.initial && provider.is_valid(stored));
}

/// 陰性対照: 消費した後に `NotConsumed` を返す口では、再提示で系列が失効する。
#[test]
fn control_reporting_a_consumed_refresh_as_not_consumed_replays_it() {
    let provider = FakeProvider::new();
    let fx = Fixture::new(provider.initial());
    let (a, b) = (
        fx.entry(Answer::MisreportConsumed(&provider)),
        fx.entry(Answer::Provider(&provider)),
    );
    let got = block_on(join_all(vec![req(&a, KEY, 0), req(&b, KEY, 0)]));
    assert_eq!(
        got,
        vec![
            Got::Failed(SessionRefreshError::NotConsumed),
            Got::Failed(SessionRefreshError::Rejected),
        ]
    );
    assert_eq!(provider.arrivals(), 2);
    assert!(!provider.is_valid(RefreshId::from_secret(&secret(DISCARDED))));
}

/// 保存しなかった新しい refresh は、失効の口へ渡り、Provider の側でも無効になる。
#[test]
fn a_discarded_refresh_is_revoked_at_the_provider() {
    let provider = FakeProvider::new();
    let fx = Fixture::new(provider.initial());
    let entry = fx.entry(Answer::Interfere(&provider, &fx.store.lock, revoke_record));
    assert_eq!(
        block_on(req(&entry, KEY, 0)),
        Got::Failed(SessionRefreshError::Superseded)
    );
    assert_revoked_and_intact(&fx);
    assert_eq!(fx.revoked(), vec![DISCARDED]);
    assert!(!provider.is_valid(RefreshId::from_secret(&secret(DISCARDED))));
}

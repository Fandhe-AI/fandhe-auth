//! ログアウトの口の試験（TASK-325。#8052）。順は「手元の記録の失効の後に Provider の失効」。
//! 模擬の合格は OCL-56・AUDB-20 の根拠にならず、確定にしない（ACPT-7）。

use std::sync::Mutex;

use fandhe_auth_client::refresh_coalesce::session_logout::{
    ProviderRevocation, SessionLogout, SessionLogoutError, SessionLogoutStore,
};

use super::*;

impl SessionLogoutStore<u32> for Store {
    fn revoke_session(
        &self,
        key: &u32,
    ) -> impl Future<Output = Result<Option<SecretString>, MockError>> {
        std::future::ready(if self.faults.revoke.load(Ordering::SeqCst) {
            Err(MockError)
        } else if self.faults.revoke_after_commit.load(Ordering::SeqCst) {
            self.lock.revoke_and_take(*key);
            Err(MockError)
        } else if self.faults.missing.load(Ordering::SeqCst) {
            Ok(None)
        } else {
            Ok(self.lock.revoke_and_take(*key).map(RefreshId::to_secret))
        })
    }
}

/// Provider の失効の口。呼ばれた時点で、記録が失効済みであることを確かめる。
struct Revoker<'a> {
    provider: &'a FakeProvider,
    record: MemLock,
    fail: Option<RefreshRevocationFailed>,
    sent: Arc<Mutex<Vec<u64>>>,
}

impl RefreshRevocationPort for Revoker<'_> {
    fn revoke_refresh(
        &self,
        refresh: &SecretString,
    ) -> impl Future<Output = Result<(), RefreshRevocationFailed>> {
        assert!(!self.record.is_present(KEY), "record must be revoked first");
        let presented = RefreshId::from_secret(refresh);
        self.sent.lock().expect("sent").push(presented.number());
        async move {
            match self.fail {
                Some(failed) => Err(failed),
                None => {
                    yield_once().await;
                    self.provider.revoke(presented);
                    Ok(())
                }
            }
        }
    }
}

/// 更新の Provider の口。応答を得てから 1 回譲り、保存の前にも割り込めるようにする。
struct SlowPort<'a>(&'a FakeProvider);

impl RefreshRequestPort for SlowPort<'_> {
    fn request_refresh(
        &self,
        refresh: &SecretString,
    ) -> impl Future<Output = Result<RenewedTokens, RefreshRequestFailed>> {
        let presented = RefreshId::from_secret(refresh);
        async move {
            let result = exchange(self.0, presented).await;
            yield_once().await;
            result
        }
    }
}

impl RefreshRevocationPort for SlowPort<'_> {
    fn revoke_refresh(
        &self,
        refresh: &SecretString,
    ) -> impl Future<Output = Result<(), RefreshRevocationFailed>> {
        self.0.revoke(RefreshId::from_secret(refresh));
        std::future::ready(Ok(()))
    }
}

type Logout<'a> = SessionLogout<Store, Revoker<'a>>;
type Outcome = Result<ProviderRevocation, SessionLogoutError>;

fn logout_of<'a>(
    fx: &Fixture,
    provider: &'a FakeProvider,
    fail: Option<RefreshRevocationFailed>,
) -> (Logout<'a>, Arc<Mutex<Vec<u64>>>) {
    let sent: Arc<Mutex<Vec<u64>>> = Arc::default();
    let port = Revoker {
        provider,
        record: fx.store.lock.clone(),
        fail,
        sent: Arc::clone(&sent),
    };
    (SessionLogout::new(fx.store.clone(), port), sent)
}

fn sent_values(sent: &Mutex<Vec<u64>>) -> Vec<u64> {
    sent.lock().expect("sent").clone()
}

fn logout_now(logout: &Logout<'_>) -> Outcome {
    block_on(logout.logout(&KEY))
}

#[test]
fn logout_revokes_the_record_then_the_provider() {
    let provider = FakeProvider::new();
    let fx = Fixture::new(provider.initial());
    let (logout, sent) = logout_of(&fx, &provider, None);
    assert_eq!(logout_now(&logout), Ok(ProviderRevocation::Accepted));
    assert_eq!(sent_values(&sent), vec![fx.initial.number()]);
    assert!(!fx.store.lock.is_present(KEY) && !fx.store.lock.is_marked(KEY));
    assert_eq!(fx.store.lock.generation_of(KEY), 1);
    assert!(!provider.is_live());
}

#[test]
fn a_record_that_cannot_be_revoked_fails_the_logout_without_reaching_the_provider() {
    let provider = FakeProvider::new();
    let fx = Fixture::new(provider.initial());
    fx.store.faults.revoke.store(true, Ordering::SeqCst);
    let (logout, sent) = logout_of(&fx, &provider, None);
    assert_eq!(
        logout_now(&logout),
        Err(SessionLogoutError::RecordNotRevoked)
    );
    assert!(sent_values(&sent).is_empty() && provider.is_live());
    fx.assert_untouched();
    fx.store.faults.revoke.store(false, Ordering::SeqCst);
    assert_eq!(logout_now(&logout), Ok(ProviderRevocation::Accepted));
}

/// 失効が確定して応答だけ失われても、呼び直しは残した refresh を Provider の失効に出す。
#[test]
fn a_retry_after_a_committed_but_failed_revocation_revokes_at_the_provider() {
    let provider = FakeProvider::new();
    let fx = Fixture::new(provider.initial());
    let (logout, sent) = logout_of(&fx, &provider, None);
    fx.store
        .faults
        .revoke_after_commit
        .store(true, Ordering::SeqCst);
    assert_eq!(
        logout_now(&logout),
        Err(SessionLogoutError::RecordNotRevoked)
    );
    assert!(!fx.store.lock.is_present(KEY));
    assert_eq!(fx.store.lock.generation_of(KEY), 1);
    fx.store
        .faults
        .revoke_after_commit
        .store(false, Ordering::SeqCst);
    assert_eq!(logout_now(&logout), Ok(ProviderRevocation::Accepted));
    assert!(sent_values(&sent).len() == 1 && !provider.is_live());
}

#[test]
fn a_provider_failure_is_returned_and_the_record_stays_revoked() {
    let failed = RefreshRevocationFailed::NotConfirmed;
    let provider = FakeProvider::new();
    let fx = Fixture::new(provider.initial());
    let (logout, sent) = logout_of(&fx, &provider, Some(failed));
    assert_eq!(logout_now(&logout), Ok(ProviderRevocation::Failed(failed)));
    assert_eq!(sent_values(&sent).len(), 1);
    assert!(!fx.store.lock.is_present(KEY));
    let entry = fx.entry(Answer::Provider(&provider));
    assert_eq!(
        block_on(req(&entry, KEY, 1)),
        Got::Failed(SessionRefreshError::NoStoredRefresh)
    );
    assert_eq!(provider.arrivals(), 0);
}

#[test]
fn without_a_refresh_to_revoke_nothing_is_sent() {
    let provider = FakeProvider::new();
    let fx = Fixture::new(provider.initial());
    let (logout, sent) = logout_of(&fx, &provider, None);
    fx.store.faults.missing.store(true, Ordering::SeqCst);
    assert_eq!(logout_now(&logout), Ok(ProviderRevocation::NotSent));
    fx.store.faults.missing.store(false, Ordering::SeqCst);
    revoke_record(&fx.store.lock);
    assert_eq!(logout_now(&logout), Ok(ProviderRevocation::NotSent));
    assert!(sent_values(&sent).is_empty());
}

#[test]
fn a_marked_record_is_still_logged_out_with_its_stored_refresh() {
    let provider = FakeProvider::new();
    let fx = Fixture::new(provider.initial());
    let entry = fx.entry(Answer::Fail(RefreshRequestFailed::Unavailable));
    block_on(req(&entry, KEY, 0));
    assert!(fx.store.lock.is_marked(KEY));
    let (logout, sent) = logout_of(&fx, &provider, None);
    assert_eq!(logout_now(&logout), Ok(ProviderRevocation::Accepted));
    assert_eq!(sent_values(&sent), vec![fx.initial.number()]);
    assert!(!fx.store.lock.is_marked(KEY));
}

#[test]
fn logout_does_not_wait_for_an_update_on_another_instance() {
    let provider = FakeProvider::new();
    let fx = Fixture::new(provider.initial());
    let other = fx.entry(Answer::Never);
    let mut update = req(&other, KEY, 0);
    assert_eq!(poll_once(&mut update), None);
    let (logout, _) = logout_of(&fx, &provider, None);
    assert_eq!(logout_now(&logout), Ok(ProviderRevocation::Accepted));
    assert_eq!(fx.store.lock.held_now(), 1);
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Side {
    Update,
    Logout,
}

/// 1 通りの重なりの後の状態。
struct Run {
    update: Got,
    logout: Outcome,
    sent: Vec<u64>,
    present: bool,
    stored: u64,
    live: bool,
    arrivals: usize,
}

#[derive(Clone, Copy, Default)]
struct Scenario {
    /// 最初の保存が失敗し、やり直しの前に譲る。
    store_retry: bool,
    /// 陰性対照: 条件を見ない保存先。
    unconditional: bool,
    /// 陰性対照: 消費済みの値では系列を失効しない Provider。
    keeps_family: bool,
}

/// `order` の順に poll し、尽きた後は残りを終わりまで流す。両方が残っていて順が尽きたら `None`。
fn replay(scenario: Scenario, order: &[Side], drain: bool) -> Option<Run> {
    let provider = if scenario.keeps_family {
        FakeProvider::without_consumed_revocation()
    } else {
        FakeProvider::new()
    };
    let fx = Fixture::new(provider.initial());
    let faults = &fx.store.faults;
    faults.yield_after_store.store(true, Ordering::SeqCst);
    faults
        .store_once
        .store(scenario.store_retry, Ordering::SeqCst);
    faults
        .unconditional
        .store(scenario.unconditional, Ordering::SeqCst);
    let entry = SessionRefresher::new(fx.store.clone(), SlowPort(&provider));
    let (logout, sent) = logout_of(&fx, &provider, None);
    let mut update: Req<'_> = Box::pin(async { view(entry.run(KEY, 0).await) });
    let mut out = Box::pin(logout.logout(&KEY));
    let mut cx = Context::from_waker(Waker::noop());
    let (mut got, mut done) = (None, None);
    let mut order = order.iter();
    for _ in 0..100 {
        if got.is_some() && done.is_some() {
            break;
        }
        let side = match order.next() {
            Some(side) => *side,
            None if got.is_some() => Side::Logout,
            None if done.is_some() => Side::Update,
            None if drain => Side::Update,
            None => return None,
        };
        match side {
            Side::Update if got.is_none() => got = poll_once(&mut update),
            Side::Logout if done.is_none() => {
                if let Poll::Ready(v) = out.as_mut().poll(&mut cx) {
                    done = Some(v);
                }
            }
            _ => {}
        }
    }
    Some(Run {
        update: got.expect("update completes"),
        logout: done.expect("logout completes"),
        sent: sent_values(&sent),
        present: fx.store.lock.is_present(KEY),
        stored: fx.store.lock.read(KEY).number(),
        live: provider.is_live(),
        arrivals: provider.arrivals(),
    })
}

/// 更新とログアウトの poll の順を全通り流す。
fn every_order(scenario: Scenario) -> Vec<Run> {
    let mut pending = vec![Vec::new()];
    let mut runs = Vec::new();
    while let Some(order) = pending.pop() {
        match replay(scenario, &order, false) {
            Some(run) => runs.push(run),
            None => {
                for side in [Side::Update, Side::Logout] {
                    let mut next: Vec<Side> = order.clone();
                    next.push(side);
                    pending.push(next);
                }
            }
        }
    }
    runs
}

// 重なりの順の数。0 通りで合格しないように固定する。
const ORDERS: usize = 12;
const ORDERS_WITH_RETRY: usize = 17;

#[test]
fn no_order_of_update_and_logout_revives_the_session() {
    for (store_retry, orders) in [(false, ORDERS), (true, ORDERS_WITH_RETRY)] {
        let runs = every_order(Scenario {
            store_retry,
            ..Scenario::default()
        });
        assert_eq!(runs.len(), orders);
        for run in runs {
            assert_eq!(run.logout, Ok(ProviderRevocation::Accepted));
            assert_eq!(run.sent.len(), 1);
            assert!(!run.present && !run.live);
        }
    }
}

#[test]
fn control_an_unconditional_store_revives_the_record_in_some_order() {
    let runs = every_order(Scenario {
        unconditional: true,
        ..Scenario::default()
    });
    assert!(runs.iter().any(|run| run.present));
}

/// 今の残り: 系列を失効しない Provider では、更新が失効を出さない `StoreFailed` の順で
/// 新しい refresh が有効なまま残る。保存を捨てた順（`Superseded`）は更新の側が失効させる。
#[test]
fn without_family_revocation_only_an_unconfirmed_store_leaves_a_live_refresh() {
    for store_retry in [false, true] {
        let runs = every_order(Scenario {
            keeps_family: true,
            store_retry,
            ..Scenario::default()
        });
        assert_eq!(runs.iter().any(|run| run.live), store_retry);
        assert!(
            runs.iter()
                .filter(|run| run.live)
                .all(|run| run.update == Got::Failed(SessionRefreshError::StoreFailed))
        );
    }
}

#[test]
fn logout_before_the_update_reads_the_record() {
    let run = replay(Scenario::default(), &[Side::Logout], true).expect("run");
    assert_eq!(run.update, Got::Elsewhere);
    assert_eq!((run.arrivals, run.present, run.live), (0, false, false));
}

#[test]
fn logout_between_the_provider_answer_and_the_store() {
    let order = [Side::Update, Side::Update, Side::Logout];
    let run = replay(Scenario::default(), &order, true).expect("run");
    assert_eq!(run.update, Got::Failed(SessionRefreshError::Superseded));
    assert_eq!(run.sent, vec![1]);
    assert_eq!((run.stored, run.present, run.live), (1, false, false));
}

#[test]
fn logout_after_the_store_revokes_the_new_refresh() {
    let order = [Side::Update; 4];
    let run = replay(Scenario::default(), &order, true).expect("run");
    assert_eq!(run.update, Got::Access(2 + ACCESS_OFFSET));
    assert_eq!(run.sent, vec![2]);
    assert!(!run.present && !run.live);
}

#[test]
fn logout_between_a_failed_store_and_its_retry() {
    let scenario = Scenario {
        store_retry: true,
        ..Scenario::default()
    };
    let order = [Side::Update, Side::Update, Side::Update, Side::Logout];
    let run = replay(scenario, &order, true).expect("run");
    assert_eq!(run.update, Got::Failed(SessionRefreshError::StoreFailed));
    assert_eq!((run.stored, run.present, run.live), (1, false, false));
}

#[test]
fn results_show_no_values() {
    assert_eq!(
        SessionLogoutError::RecordNotRevoked.to_string(),
        "session record could not be revoked"
    );
    assert_eq!(
        format!(
            "{:?}",
            ProviderRevocation::Failed(RefreshRevocationFailed::NotConfirmed)
        ),
        "Failed(NotConfirmed)"
    );
}

#[test]
fn the_logout_future_is_send() {
    fn assert_send<T: Send>(_: &T) {}
    let provider = FakeProvider::new();
    let fx = Fixture::new(provider.initial());
    let (logout, _) = logout_of(&fx, &provider, None);
    let future = logout.logout(&KEY);
    assert_send(&future);
}

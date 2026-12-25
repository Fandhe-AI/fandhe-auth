//! 2 つのタブの再認証の枠の自己試験（SESS-16。TASK-221 1/4）。
//! 偽の保存先だけで流し、DB は使わない。合格は組込み先の合格にも `SESS-16` の根拠にも数えない（ACPT-7）。

use fandhe_auth_core::db_contract::{
    AuthenticatedSession, PresentedSession, PrincipalId, PrincipalSessionSummary, Recorded,
    Rejection, SessionAuthentication, SessionId, SessionOriginRevocation, SessionReauthentication,
    SessionRecord, SessionRenewal, SessionRevocation, SessionScope, SessionScopeAssignment,
    SessionStore, SessionValueHash, StoreError,
};
use fandhe_auth_db_tests::contract::session::{
    DEFAULT_TAB_TRIALS, MAX_TAB_JITTER_MS, ReauthTab, SessionValueHashSource, TabDelay, TabJitter,
    TabOutcome, TabRace, TabRaceConfig, race_tabs_all, race_tabs_once,
};
use std::collections::BTreeSet;
use std::future::{Future, ready};
use std::hash::{DefaultHasher, Hasher};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};
use std::time::{Duration, Instant};

/// 全体の上限。完了しない future で止まり続けない。
const LIMIT: Duration = Duration::from_secs(30);

struct Unpark(Thread);

impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let waker = Waker::from(Arc::new(Unpark(thread::current())));
    let mut cx = Context::from_waker(&waker);
    let deadline = Instant::now() + LIMIT;
    loop {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
        assert!(Instant::now() < deadline, "future did not finish");
        thread::park_timeout(Duration::from_millis(50));
    }
}

/// 別のスレッドで眠ってから起こす待ち。poll したスレッドは止めない。
struct Sleep {
    deadline: Instant,
    armed: bool,
}

impl Future for Sleep {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if Instant::now() >= self.deadline {
            return Poll::Ready(());
        }
        if !self.armed {
            self.armed = true;
            let (deadline, waker) = (self.deadline, cx.waker().clone());
            thread::spawn(move || {
                thread::sleep(deadline.saturating_duration_since(Instant::now()));
                waker.wake();
            });
        }
        Poll::Pending
    }
}

struct ThreadDelay;

impl TabDelay for ThreadDelay {
    fn wait(&self, delay: Duration) -> impl Future<Output = ()> + Send {
        Sleep {
            deadline: Instant::now() + delay,
            armed: false,
        }
    }
}

/// 陰性対照: 待たずに返る。
struct NoDelay;

impl TabDelay for NoDelay {
    fn wait(&self, _: Duration) -> impl Future<Output = ()> + Send {
        ready(())
    }
}

/// 1 回だけ `Pending` を返す。
struct Yield(bool);

impl Future for Yield {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            return Poll::Ready(());
        }
        self.0 = true;
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Correct,
    InsertFails,
    Rejected,
    Retryable,
    Unknown,
}

struct Row {
    hash: [u8; 32],
    principal: Vec<u8>,
    expires: i64,
    scope: Option<SessionScope>,
}

/// 保存先に届いた入れ替えの呼び出し（到着順）。
#[derive(Clone, Copy)]
struct Arrival {
    old: [u8; 32],
    new: [u8; 32],
    at_ms: i64,
}

struct Fake {
    mode: Mode,
    rows: Mutex<Vec<Row>>,
    arrivals: Mutex<Vec<Arrival>>,
    running: AtomicUsize,
    max_running: AtomicUsize,
}

/// 試験専用のハッシュの代わりで、暗号用ではない。
fn fake_hash(presented: &PresentedSession) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (salt, chunk) in (0u8..).zip(out.chunks_mut(8)) {
        let mut h = DefaultHasher::new();
        h.write_u8(salt);
        h.write(presented.secret().expose().as_bytes());
        chunk.copy_from_slice(&h.finish().to_le_bytes());
    }
    out
}

/// 行の `SessionId`（偽の実装の中の対応づけ）。
fn id_of(hash: [u8; 32]) -> String {
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

impl Fake {
    fn new(mode: Mode) -> Self {
        Self {
            mode,
            rows: Mutex::default(),
            arrivals: Mutex::default(),
            running: AtomicUsize::new(0),
            max_running: AtomicUsize::new(0),
        }
    }

    fn arrivals(&self) -> Vec<Arrival> {
        self.arrivals.lock().unwrap().clone()
    }

    fn renew(&self, arrival: Arrival) -> Result<(), StoreError> {
        match self.mode {
            Mode::Rejected => return Err(StoreError::Rejected(Rejection::Expired)),
            Mode::Retryable => return Err(StoreError::Retryable),
            Mode::Unknown => return Err(StoreError::Unknown),
            Mode::Correct | Mode::InsertFails => {}
        }
        let mut rows = self.rows.lock().unwrap();
        let row = rows
            .iter_mut()
            .find(|r| r.hash == arrival.old && arrival.at_ms < r.expires)
            .ok_or(StoreError::Rejected(Rejection::Expired))?;
        row.hash = arrival.new;
        Ok(())
    }
}

impl SessionValueHashSource for Fake {
    fn session_value_hash(&self, presented: &PresentedSession) -> SessionValueHash {
        SessionValueHash::new(fake_hash(presented))
    }
}

impl SessionStore for Fake {
    fn insert_session(
        &self,
        record: Recorded<SessionRecord>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (r, _) = record.into_parts();
        if self.mode == Mode::InsertFails {
            return ready(Err(StoreError::Retryable));
        }
        self.rows.lock().unwrap().push(Row {
            hash: r.value_hash().expose(),
            principal: r.principal().as_bytes().to_vec(),
            expires: r.expires_at_ms(),
            scope: None,
        });
        ready(Ok(()))
    }

    fn renew_session_value(
        &self,
        presented: &PresentedSession,
        renewal: Recorded<SessionRenewal>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = renewal.into_parts();
        let arrival = Arrival {
            old: fake_hash(presented),
            new: change.value_hash().expose(),
            at_ms: change.at_ms(),
        };
        self.arrivals.lock().unwrap().push(arrival);
        async move {
            let now = self.running.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_running.fetch_max(now, Ordering::SeqCst);
            Yield(false).await;
            self.running.fetch_sub(1, Ordering::SeqCst);
            self.renew(arrival)
        }
    }

    fn authenticate_session(
        &self,
        presented: &PresentedSession,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<AuthenticatedSession>, StoreError>> + Send {
        let want = fake_hash(presented);
        let found = self
            .rows
            .lock()
            .unwrap()
            .iter()
            .find(|r| r.hash == want && now_ms < r.expires)
            .and_then(|r| {
                Some(AuthenticatedSession::new(
                    SessionId::new(id_of(r.hash))?,
                    PrincipalId::new(r.principal.clone())?,
                ))
            });
        ready(Ok(found))
    }

    fn assign_session_scope(
        &self,
        assignment: Recorded<SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = assignment.into_parts();
        let mut rows = self.rows.lock().unwrap();
        let out = rows
            .iter_mut()
            .find(|r| id_of(r.hash) == change.id().expose())
            .map(|r| r.scope = Some(change.scope()))
            .ok_or(StoreError::Rejected(Rejection::Expired));
        ready(out)
    }

    fn touch_session(
        &self,
        _: &SessionId,
        _: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn revoke_session(
        &self,
        _: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn record_session_reauthentication(
        &self,
        _: Recorded<SessionReauthentication>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn session_authentication(
        &self,
        _: &SessionId,
        _: i64,
    ) -> impl Future<Output = Result<Option<SessionAuthentication>, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn revoke_sessions_by_connection(
        &self,
        _: Recorded<SessionOriginRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn list_principal_sessions(
        &self,
        _: &PrincipalId,
        _: Option<&SessionId>,
        _: i64,
    ) -> impl Future<Output = Result<Vec<PrincipalSessionSummary>, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }
}

fn run_once(store: &Fake, first_ms: u8, second_ms: u8) -> TabRace {
    let jitter = TabJitter::new(first_ms, second_ms).expect("jitter in range");
    block_on(race_tabs_once(store, &ThreadDelay, 0, jitter)).expect("race runs")
}

fn hash_of(value: &PresentedSession) -> [u8; 32] {
    fake_hash(value)
}

#[test]
fn both_tabs_overlap_without_jitter() {
    let store = Fake::new(Mode::Correct);
    run_once(&store, 0, 0);
    assert_eq!(store.max_running.load(Ordering::SeqCst), 2);
}

#[test]
fn jitter_applies_to_the_named_tab() {
    for (first_ms, second_ms, earlier) in [(0, 5, 0), (5, 0, 1)] {
        let store = Fake::new(Mode::Correct);
        let race = run_once(&store, first_ms, second_ms);
        let arrivals = store.arrivals();
        assert_eq!(arrivals.len(), 2);
        let want = hash_of(race.attempts()[earlier].new_value());
        assert!(arrivals[0].new == want, "{first_ms}/{second_ms}");
    }
}

#[test]
fn both_tabs_present_the_same_old_value_with_distinct_changes() {
    let store = Fake::new(Mode::Correct);
    let race = run_once(&store, 0, 0);
    let arrivals = store.arrivals();
    assert_eq!(arrivals.len(), 2);
    let old = hash_of(race.old_value());
    assert!(arrivals.iter().all(|a| a.old == old));
    assert!(arrivals[0].new != arrivals[1].new);
    assert_ne!(arrivals[0].at_ms, arrivals[1].at_ms);
    let tabs = [ReauthTab::First, ReauthTab::Second];
    for (attempt, tab) in race.attempts().iter().zip(tabs) {
        assert_eq!((attempt.tab(), attempt.delay_ms()), (tab, 0));
        let new = hash_of(attempt.new_value());
        assert!(
            arrivals
                .iter()
                .any(|a| a.new == new && a.at_ms == attempt.at_ms())
        );
    }
}

#[test]
fn jitter_is_limited_to_five_ms() {
    assert_eq!(MAX_TAB_JITTER_MS, 5);
    assert!(TabJitter::new(6, 0).is_none());
    assert!(TabJitter::new(0, 6).is_none());
    assert!(TabJitter::new(5, 5).is_some());
}

#[test]
fn default_trials_cover_every_delay_and_both_orders() {
    let mut firsts = BTreeSet::new();
    let mut seconds = BTreeSet::new();
    let (mut same, mut first_earlier, mut second_earlier) = (0, 0, 0);
    for trial in 0..DEFAULT_TAB_TRIALS {
        let jitter = TabJitter::for_trial(trial);
        let a = jitter.delay_ms(ReauthTab::First);
        let b = jitter.delay_ms(ReauthTab::Second);
        firsts.insert(a);
        seconds.insert(b);
        match a.cmp(&b) {
            std::cmp::Ordering::Equal => same += 1,
            std::cmp::Ordering::Less => first_earlier += 1,
            std::cmp::Ordering::Greater => second_earlier += 1,
        }
    }
    let all: BTreeSet<u8> = (0..=MAX_TAB_JITTER_MS).collect();
    assert_eq!(firsts, all);
    assert_eq!(seconds, all);
    assert_eq!((same, first_earlier, second_earlier), (4, 8, 8));
}

#[test]
fn config_sets_the_number_of_trials() {
    let config = TabRaceConfig::new();
    assert_eq!(config.trials(), DEFAULT_TAB_TRIALS);
    assert_eq!(DEFAULT_TAB_TRIALS, 20);
    assert!(config.is_contract_scale());
    assert!(config.with_trials(0).is_none());
    let small = config.with_trials(19).expect("non-zero");
    assert!(!small.is_contract_scale());

    for config in [config, small] {
        let store = Fake::new(Mode::Correct);
        let races = block_on(race_tabs_all(&store, &ThreadDelay, config)).expect("races run");
        let trials: Vec<u32> = races.iter().map(TabRace::trial).collect();
        assert_eq!(trials, (0..config.trials()).collect::<Vec<_>>());
        assert_eq!(store.arrivals().len(), 2 * races.len());
    }
}

#[test]
fn a_delay_that_does_not_wait_is_rejected() {
    let store = Fake::new(Mode::Correct);
    let jitter = TabJitter::new(5, 5).expect("jitter in range");
    let err = block_on(race_tabs_once(&store, &NoDelay, 3, jitter)).expect_err("not applied");
    assert_eq!(err, "trial 3: delay not applied");
}

#[test]
fn outcomes_are_recorded_per_tab() {
    for (mode, want) in [
        (Mode::Rejected, TabOutcome::Rejected),
        (Mode::Retryable, TabOutcome::Failed),
        (Mode::Unknown, TabOutcome::Failed),
    ] {
        let race = run_once(&Fake::new(mode), 0, 0);
        assert!(race.attempts().iter().all(|a| a.outcome() == want));
    }
    // 偽の保存先は旧い値を 1 回だけ受ける。どちらが通るかの記録を確かめるだけで、枠の合否ではない。
    let race = run_once(&Fake::new(Mode::Correct), 0, 0);
    let outcomes = race.attempts().each_ref().map(|a| a.outcome());
    assert_eq!(outcomes, [TabOutcome::Renewed, TabOutcome::Rejected]);
}

#[test]
fn failures_and_debug_carry_no_values() {
    let store = Fake::new(Mode::InsertFails);
    let jitter = TabJitter::new(0, 0).expect("jitter in range");
    let err = block_on(race_tabs_once(&store, &ThreadDelay, 0, jitter)).expect_err("setup fails");
    assert_eq!(err, "trial 0: insert not ok");

    let race = run_once(&Fake::new(Mode::Correct), 0, 0);
    assert_eq!(format!("{race:?}"), "TabRace(<redacted>)");
    assert_eq!(
        format!("{:?}", race.attempts()[0]),
        "TabAttempt(<redacted>)"
    );
}

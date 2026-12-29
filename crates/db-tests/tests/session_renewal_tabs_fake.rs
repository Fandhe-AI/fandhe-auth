//! 2 つのタブの再認証の枠と判定の自己試験（SESS-16。TASK-221 1/4〜4/4）。
//! 偽の保存先だけで流し、DB は使わない。合格は組込み先の合格にも `SESS-16` の根拠にも数えない（ACPT-7）。

use fandhe_auth_core::db_contract::{
    AuthenticatedSession, PresentedSession, PrincipalId, PrincipalSessionSummary, Recorded,
    Rejection, SessionAuthentication, SessionId, SessionOriginRevocation, SessionReauthentication,
    SessionRecord, SessionRenewal, SessionRevocation, SessionScope, SessionScopeAssignment,
    SessionStore, SessionTouchInterval, SessionTouchOutcome, SessionValueHash, StoreError,
};
use fandhe_auth_db_tests::contract::session::{
    DEFAULT_TAB_TRIALS, MAX_TAB_JITTER_MS, ReauthTab, SessionStateReadBack, SessionStateSnapshot,
    SessionValueHashSource, TabDelay, TabJitter, TabOutcome, TabRace, TabRaceConfig, race_tabs_all,
    race_tabs_keep_confirmed_auth_time, race_tabs_keep_one_value, race_tabs_once,
    race_tabs_send_invalid_to_sign_in,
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
    // 以下は判定の自己試験の壊れた実装。
    OldStaysValid,
    OldStaysValidAtLastTrial,
    BothNewValid,
    NoneValid,
    CopyRow,
    RecreateRow,
    OverwriteByLater,
    SuccessWithoutChange,
    AuthUnknownAfterRenewal,
    OtherPrincipalAfterRenewal,
    ReadBackFailsAfterRenewal,
    // 以下は `auth_time` だけが壊れた実装（2/4 の判定は通る）。
    KeepsAuthTime,
    RejectedStampsAuthTime,
    KeepsAuthTimeAtLastTrial,
    // 以下は競合の後の次の要求だけが壊れた実装（3/4 の判定は通る）。
    RejectedRequestRevivesOld,
    RevivesOldAtLastTrial,
    RenewedValueWorksOnce,
    UnreadableOnFollowUp,
    // 条件付き更新でない入れ替え（読んでから、条件なしに書く）。
    SplitReadThenWrite,
}

struct Row {
    marker: u64,
    lineage: Vec<u8>,
    hash: [u8; 32],
    /// 壊れた実装が残す 2 つ目の有効な値のハッシュ。
    also: Option<[u8; 32]>,
    /// 入れ替えを受け付けた旧い値のハッシュ。
    replaced: Option<[u8; 32]>,
    principal: Vec<u8>,
    created: i64,
    auth_time: Option<i64>,
    last_active: i64,
    expires: i64,
    revoked: Option<i64>,
    scope: Option<SessionScope>,
    /// 入れ替え後の値で 1 回認証されたか。
    new_asked: bool,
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
            _ => {}
        }
        let rejected = Err(StoreError::Rejected(Rejection::Expired));
        let mut rows = self.rows.lock().unwrap();
        let next_marker = rows.iter().map(|r| r.marker).max().unwrap_or(0) + 1;
        let found = rows.iter().position(|r| {
            r.revoked.is_none()
                && arrival.at_ms < r.expires
                && (r.hash == arrival.old || r.replaced == Some(arrival.old))
        });
        let Some(row) = found.and_then(|i| rows.get_mut(i)) else {
            return rejected;
        };
        if row.replaced == Some(arrival.old) {
            // 後着。正しい実装は拒否する。
            match self.mode {
                Mode::OverwriteByLater => row.hash = arrival.new,
                Mode::BothNewValid => {
                    row.also = Some(arrival.new);
                    return rejected;
                }
                Mode::RejectedStampsAuthTime => {
                    row.auth_time = Some(arrival.at_ms);
                    return rejected;
                }
                _ => return rejected,
            }
            return Ok(());
        }
        row.replaced = Some(arrival.old);
        if self.mode == Mode::SuccessWithoutChange {
            return Ok(());
        }
        let keeps_auth_time = match self.mode {
            Mode::KeepsAuthTime => true,
            // 本人 ID の末尾は試行番号。
            Mode::KeepsAuthTimeAtLastTrial => {
                row.principal.last() == Some(&((DEFAULT_TAB_TRIALS - 1) as u8))
            }
            _ => false,
        };
        if !keeps_auth_time {
            row.auth_time = Some(arrival.at_ms);
        }
        row.hash = arrival.new;
        match self.mode {
            Mode::OldStaysValid => row.also = Some(arrival.old),
            // 本人 ID の末尾は試行番号。
            Mode::OldStaysValidAtLastTrial
                if row.principal.last() == Some(&((DEFAULT_TAB_TRIALS - 1) as u8)) =>
            {
                row.also = Some(arrival.old);
            }
            Mode::NoneValid => row.hash = [0; 32],
            Mode::RecreateRow => row.marker = next_marker,
            Mode::CopyRow => {
                // 旧い行は失効させ、新しい値は写した行に持たせる。
                row.hash = arrival.old;
                row.revoked = Some(arrival.at_ms);
                let copy = Row {
                    marker: next_marker,
                    lineage: row.lineage.clone(),
                    hash: arrival.new,
                    also: None,
                    replaced: Some(arrival.old),
                    principal: row.principal.clone(),
                    revoked: None,
                    ..*row
                };
                rows.push(copy);
            }
            _ => {}
        }
        Ok(())
    }

    /// `SplitReadThenWrite` の読み。
    fn is_renewable(&self, arrival: Arrival) -> bool {
        self.rows
            .lock()
            .unwrap()
            .iter()
            .any(|r| r.hash == arrival.old && r.revoked.is_none() && arrival.at_ms < r.expires)
    }

    /// `SplitReadThenWrite` の書き。読みの結果だけを見て、今の行の値を確かめずに書く。
    fn write_unconditionally(&self, arrival: Arrival, read: bool) -> Result<(), StoreError> {
        let mut rows = self.rows.lock().unwrap();
        let row = rows
            .iter_mut()
            .find(|r| read && (r.hash == arrival.old || r.replaced == Some(arrival.old)))
            .ok_or(StoreError::Rejected(Rejection::Expired))?;
        row.replaced = Some(arrival.old);
        row.hash = arrival.new;
        row.auth_time = Some(arrival.at_ms);
        Ok(())
    }

    /// 入れ替えが届いた後か（準備の段では壊さない）。
    fn renewal_arrived(&self) -> bool {
        !self.arrivals.lock().unwrap().is_empty()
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
        let mut rows = self.rows.lock().unwrap();
        let marker = rows.iter().map(|r| r.marker).max().unwrap_or(0) + 1;
        rows.push(Row {
            marker,
            lineage: r.lineage().as_bytes().to_vec(),
            hash: r.value_hash().expose(),
            also: None,
            replaced: None,
            principal: r.principal().as_bytes().to_vec(),
            created: r.created_at_ms(),
            auth_time: r.auth_time_ms(),
            last_active: r.last_active_at_ms(),
            expires: r.expires_at_ms(),
            revoked: r.revoked_at_ms(),
            scope: None,
            new_asked: false,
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
            let split = self.mode == Mode::SplitReadThenWrite;
            let read = split && self.is_renewable(arrival);
            Yield(false).await;
            self.running.fetch_sub(1, Ordering::SeqCst);
            if split {
                self.write_unconditionally(arrival, read)
            } else {
                self.renew(arrival)
            }
        }
    }

    fn authenticate_session(
        &self,
        presented: &PresentedSession,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<AuthenticatedSession>, StoreError>> + Send {
        let want = fake_hash(presented);
        let broken = self.renewal_arrived();
        if broken && self.mode == Mode::AuthUnknownAfterRenewal {
            return ready(Err(StoreError::Unknown));
        }
        let other = broken && self.mode == Mode::OtherPrincipalAfterRenewal;
        let mut rows = self.rows.lock().unwrap();
        for row in rows.iter_mut() {
            // 本人 ID の末尾は試行番号。
            let revives = self.mode == Mode::RejectedRequestRevivesOld
                || (self.mode == Mode::RevivesOldAtLastTrial
                    && row.principal.last() == Some(&((DEFAULT_TAB_TRIALS - 1) as u8)));
            // 旧い値の 1 回目は拒否し、その後は有効に戻す。
            if revives && row.replaced == Some(want) && row.also != Some(want) {
                row.also = Some(want);
                return ready(Ok(None));
            }
            if row.hash == want && row.replaced.is_some() {
                let again = std::mem::replace(&mut row.new_asked, true);
                if again && self.mode == Mode::RenewedValueWorksOnce {
                    return ready(Ok(None));
                }
                if again && self.mode == Mode::UnreadableOnFollowUp {
                    return ready(Err(StoreError::Unknown));
                }
            }
        }
        let found = rows
            .iter()
            .find(|r| {
                (r.hash == want || r.also == Some(want))
                    && r.revoked.is_none()
                    && now_ms < r.expires
            })
            .and_then(|r| {
                let principal = if other { vec![0] } else { r.principal.clone() };
                Some(AuthenticatedSession::new(
                    SessionId::new(id_of(r.hash))?,
                    PrincipalId::new(principal)?,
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
        _: SessionTouchInterval,
    ) -> impl Future<Output = Result<SessionTouchOutcome, StoreError>> + Send {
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

impl SessionStateReadBack for Fake {
    fn session_states(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<Vec<SessionStateSnapshot>, StoreError>> + Send {
        if self.mode == Mode::ReadBackFailsAfterRenewal && self.renewal_arrived() {
            return ready(Err(StoreError::Unknown));
        }
        let states = self
            .rows
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.principal == principal.as_bytes())
            .map(|r| {
                SessionStateSnapshot::new(
                    r.marker.to_be_bytes().to_vec(),
                    r.lineage.clone(),
                    r.created,
                    r.auth_time,
                    r.last_active,
                    r.expires,
                    r.revoked,
                )
            })
            .collect();
        ready(Ok(states))
    }
}

fn judge(store: &Fake) -> Result<Vec<TabRace>, String> {
    block_on(race_tabs_keep_one_value(
        store,
        &ThreadDelay,
        TabRaceConfig::new(),
    ))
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

#[test]
fn a_correct_store_keeps_one_value_in_every_trial() {
    let store = Fake::new(Mode::Correct);
    let races = judge(&store).expect("passes");
    assert_eq!(races.len(), 20);
    assert_eq!(store.arrivals().len(), 40);
}

#[test]
fn broken_stores_fail_at_the_named_stage() {
    for (mode, want) in [
        (Mode::OldStaysValid, "trial 0: valid values=2"),
        (Mode::BothNewValid, "trial 0: valid values=2"),
        (Mode::NoneValid, "trial 0: valid values=0"),
        (Mode::CopyRow, "trial 0: rows=2"),
        (Mode::RecreateRow, "trial 0: row differs"),
        (Mode::OverwriteByLater, "trial 0: renewed=2"),
        (
            Mode::SuccessWithoutChange,
            "trial 0: valid value is not the renewed one",
        ),
        (Mode::Rejected, "trial 0: renewed=0"),
        (Mode::Retryable, "trial 0: indeterminate outcome"),
        (Mode::Unknown, "trial 0: indeterminate outcome"),
        (Mode::AuthUnknownAfterRenewal, "trial 0: value unreadable"),
        (
            Mode::OtherPrincipalAfterRenewal,
            "trial 0: value of another principal",
        ),
        (Mode::ReadBackFailsAfterRenewal, "trial 0: read back failed"),
        (Mode::OldStaysValidAtLastTrial, "trial 19: valid values=2"),
        (Mode::SplitReadThenWrite, "trial 0: renewed=2"),
    ] {
        let err = judge(&Fake::new(mode)).expect_err(want);
        assert_eq!(err, want);
    }
}

#[test]
fn too_few_trials_are_rejected_before_touching_the_store() {
    let store = Fake::new(Mode::Correct);
    let config = TabRaceConfig::new().with_trials(19).expect("non-zero");
    let err = block_on(race_tabs_keep_one_value(&store, &ThreadDelay, config)).expect_err("small");
    assert_eq!(err, "tab race: too few trials");
    assert!(store.arrivals().is_empty());
    assert!(store.rows.lock().unwrap().is_empty());
}

fn judge_auth_time(store: &Fake) -> Result<Vec<TabRace>, String> {
    block_on(race_tabs_keep_confirmed_auth_time(
        store,
        &ThreadDelay,
        TabRaceConfig::new(),
    ))
}

#[test]
fn a_correct_store_keeps_the_confirmed_auth_time_in_every_trial() {
    let store = Fake::new(Mode::Correct);
    let races = judge_auth_time(&store).expect("passes");
    assert_eq!(races.len(), 20);
    let rows = store.rows.lock().unwrap();
    let mut rejected_later = 0;
    for race in &races {
        let [first, second] = race.attempts();
        let (winner, loser) = if first.outcome() == TabOutcome::Renewed {
            (first, second)
        } else {
            (second, first)
        };
        assert_eq!(winner.outcome(), TabOutcome::Renewed);
        assert_eq!(loser.outcome(), TabOutcome::Rejected);
        let row = rows
            .iter()
            .find(|r| r.principal == race.principal().as_bytes())
            .expect("row");
        assert_eq!(row.auth_time, Some(winner.at_ms()));
        assert_ne!(row.auth_time, Some(loser.at_ms()));
        rejected_later += usize::from(loser.at_ms() > winner.at_ms());
    }
    // 拒否された側の時刻が大きい試行が無いと、「大きい方」を書く実装と区別できない。
    assert!(rejected_later > 0);
}

#[test]
fn wrong_auth_time_fails_only_the_auth_time_judgement() {
    for (mode, want) in [
        (Mode::KeepsAuthTime, "trial 0: auth_time differs"),
        (Mode::RejectedStampsAuthTime, "trial 0: auth_time differs"),
        (
            Mode::KeepsAuthTimeAtLastTrial,
            "trial 19: auth_time differs",
        ),
    ] {
        // 1 つの保存先には 1 つの判定だけを流す。
        judge(&Fake::new(mode)).expect("one value judgement passes");
        let err = judge_auth_time(&Fake::new(mode)).expect_err(want);
        assert_eq!(err, want);
    }
}

#[test]
fn auth_time_judgement_keeps_the_one_value_stages() {
    let err = judge_auth_time(&Fake::new(Mode::OldStaysValid)).expect_err("broken");
    assert_eq!(err, "trial 0: valid values=2");
}

#[test]
fn auth_time_judgement_rejects_too_few_trials_before_touching_the_store() {
    let store = Fake::new(Mode::Correct);
    let config = TabRaceConfig::new().with_trials(19).expect("non-zero");
    let err = block_on(race_tabs_keep_confirmed_auth_time(
        &store,
        &ThreadDelay,
        config,
    ))
    .expect_err("small");
    assert_eq!(err, "tab race: too few trials");
    assert!(store.arrivals().is_empty());
    assert!(store.rows.lock().unwrap().is_empty());
}

fn judge_destinations(store: &Fake) -> Result<Vec<TabRace>, String> {
    block_on(race_tabs_send_invalid_to_sign_in(
        store,
        &ThreadDelay,
        TabRaceConfig::new(),
    ))
}

#[test]
fn a_correct_store_sends_the_invalid_tab_to_login_in_every_trial() {
    let races = judge_destinations(&Fake::new(Mode::Correct)).expect("passes");
    assert_eq!(races.len(), 20);
}

#[test]
fn broken_follow_up_fails_only_the_destination_judgement() {
    for (mode, want) in [
        (
            Mode::RejectedRequestRevivesOld,
            "trial 0: rejected tab not sent to login",
        ),
        (
            Mode::RevivesOldAtLastTrial,
            "trial 19: rejected tab not sent to login",
        ),
        (
            Mode::RenewedValueWorksOnce,
            "trial 0: renewed tab not rendered",
        ),
        (Mode::UnreadableOnFollowUp, "trial 0: value unreadable"),
    ] {
        // 1 つの保存先には 1 つの判定だけを流す。
        judge_auth_time(&Fake::new(mode)).expect("auth_time judgement passes");
        let err = judge_destinations(&Fake::new(mode)).expect_err(want);
        assert_eq!(err, want);
    }
}

#[test]
fn destination_judgement_keeps_the_earlier_stages() {
    for (mode, want) in [
        (Mode::OldStaysValid, "trial 0: valid values=2"),
        (Mode::KeepsAuthTime, "trial 0: auth_time differs"),
        (Mode::SplitReadThenWrite, "trial 0: renewed=2"),
    ] {
        let err = judge_destinations(&Fake::new(mode)).expect_err(want);
        assert_eq!(err, want);
    }
}

#[test]
fn destination_judgement_rejects_too_few_trials_before_touching_the_store() {
    let store = Fake::new(Mode::Correct);
    let config = TabRaceConfig::new().with_trials(19).expect("non-zero");
    let err = block_on(race_tabs_send_invalid_to_sign_in(
        &store,
        &ThreadDelay,
        config,
    ))
    .expect_err("small");
    assert_eq!(err, "tab race: too few trials");
    assert!(store.arrivals().is_empty());
    assert!(store.rows.lock().unwrap().is_empty());
}

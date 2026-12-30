//! 第三者の組込み先に見立てた保存の口の実装と、契約ケースの実行（TASK-325。OCL-56・AUDB-20・LIB-11）。
//!
//! - 本体の公開 API と std だけで書く。`client` は試験だけの依存なので、実装は `src/` に置かない。
//! - 保存先の役は 1 本のスレッドで、依頼 1 件が 1 つの原子的な操作に当たる。口は自分の接続だけを持つ。
//! - 割り込みの総当たり 3 件は poll の回数で進む模擬専用なので、流さない。
//! - `SessionLogoutStore` も実装するので、ログアウトの 15 件も流す（別の入口。#8248）。
//! - 接続に失敗と遅れを仕掛けて、遅れた確定の 5 件も流す（任意の入口。#8240）。
//! - 模擬の合格は確定の根拠にしない（ACPT-7）。手順は `docs/records/t325-store-usage.md`。

use std::collections::{HashMap, HashSet, VecDeque};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Sender, channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

use fandhe_auth_client::refresh_coalesce::session_logout::SessionLogoutStore;
use fandhe_auth_client::refresh_coalesce::session_refresh::{
    RenewedTokens, SendMark, SessionTokenStore, StoreRenewed, StoredRefresh,
};
use fandhe_auth_client::refresh_coalesce::shared::SessionLock;
use fandhe_auth_db_tests::contract::session_token_store::{
    EnvironmentFailed, KeySlot, LateCommit, LateOperation, SessionLateCommitEnvironment,
    SessionLogoutStoreEnvironment, SessionTokenStoreEnvironment, StoredRecord, Task, TimePassage,
    UnconfirmedReason,
};
use fandhe_auth_db_tests::suite::{
    SessionTokenStoreReport, Verdict, session_late_commit_store_report,
    session_logout_store_report, session_token_store_report,
};
use fandhe_auth_secret::SecretString;

/// 応答 1 回の上限。
const LIMIT: Duration = Duration::from_millis(500);

/// わざと入れる欠陥。1 つの実装につき 1 つだけ。
#[derive(Clone, Copy, PartialEq, Eq)]
enum Flaw {
    None,
    /// 排他を口ごとに持つ（別のインスタンスを待たせない）。
    ExclusionPerPort,
    /// 保存が世代を見ない。
    StoreIgnoringGeneration,
    /// 解放が、確認と印の消去を別の依頼にする。
    SplitRelease,
    /// 保存が、書き込みと印の消去を別の依頼にする。
    SplitStore,
    /// ログアウトが、refresh の読み取りと失効を別の依頼にする。
    SplitLogout,
    /// 失敗を返した保存が、後で送られるときだけ世代を見ない。
    LateWriteIgnoringGeneration,
    /// ログアウトが、残した refresh の期限を見ない。
    IgnoresExpiry,
}

#[derive(Default)]
struct Row {
    generation: u64,
    /// 一度も書いていない行は値を持たない。失効した行の `access` は持たない。`refresh` は、ログアウトが
    /// 失効させた行だけが期限まで持つ（`D-2026-12-30-3` の (3)(a)）。
    refresh: Option<SecretString>,
    access: Option<SecretString>,
    present: bool,
    mark: Option<SendMark>,
    /// 振った印の番号の数。解けた番号も使い直さない。
    marks: u64,
    /// 失効した行の元の期限が過ぎた。
    expired: bool,
}

impl Row {
    fn write(&mut self, tokens: &(SecretString, SecretString)) {
        self.access = Some(tokens.0.clone());
        self.refresh = Some(tokens.1.clone());
        self.generation += 1;
        self.mark = None;
        self.expired = false;
    }
}

fn owned(tokens: &RenewedTokens) -> (SecretString, SecretString) {
    (
        tokens.access_token().clone(),
        tokens.refresh_token().clone(),
    )
}

/// 排他の単位（範囲, key）。範囲は、欠陥が無ければ全ての口で同じ。
type LockKey = (u64, u64);
type Reply<T> = Arc<Mutex<(Option<T>, Option<Waker>)>>;
type Job = Box<dyn FnOnce(&mut Backend) + Send>;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn deliver<T>(reply: &Reply<T>, value: T) {
    let waker = {
        let mut slot = lock(reply);
        slot.0 = Some(value);
        slot.1.take()
    };
    if let Some(waker) = waker {
        waker.wake();
    }
}

/// 保存先のスレッドだけが触る状態。
struct Backend {
    rows: HashMap<u64, Row>,
    held: HashSet<LockKey>,
    waiting: HashMap<LockKey, VecDeque<Reply<(Guard, u64)>>>,
    jobs: Sender<Job>,
}

impl Backend {
    fn row(&mut self, key: u64) -> &mut Row {
        self.rows.entry(key).or_default()
    }

    /// 排他を渡す。待つ側が捨てられていれば、入れ物と一緒に `Guard` が落ちて解放される。
    fn grant(&mut self, unit: LockKey, reply: Reply<(Guard, u64)>) {
        self.held.insert(unit);
        let generation = self.row(unit.1).generation;
        let guard = Guard {
            jobs: self.jobs.clone(),
            unit,
        };
        deliver(&reply, (guard, generation));
    }

    fn release(&mut self, unit: LockKey) {
        self.held.remove(&unit);
        if let Some(next) = self.waiting.get_mut(&unit).and_then(VecDeque::pop_front) {
            self.grant(unit, next);
        }
    }
}

fn backend() -> Sender<Job> {
    let (jobs, requests) = channel::<Job>();
    let mut backend = Backend {
        rows: HashMap::new(),
        held: HashSet::new(),
        waiting: HashMap::new(),
        jobs: jobs.clone(),
    };
    std::thread::spawn(move || {
        for job in requests {
            job(&mut backend);
        }
    });
    jobs
}

struct Guard {
    jobs: Sender<Job>,
    unit: LockKey,
}

impl Drop for Guard {
    fn drop(&mut self) {
        let unit = self.unit;
        let _ = self
            .jobs
            .send(Box::new(move |backend: &mut Backend| backend.release(unit)));
    }
}

/// 保存先に届かない。内容を持たない。
struct StoreFailure;

/// 送らずに止めている書き込み。
type HeldWrite = Box<dyn FnOnce(&mut Row) + Send>;

/// 接続に仕掛ける失敗と遅れ。本番では保存先の手前の中継に当たり、試験の環境だけが仕掛ける。
#[derive(Default)]
struct Link {
    /// 次の保存を、送らずに `Err` にする。
    fail_next_store: bool,
    /// 送らずに止めている保存。
    held: Option<HeldWrite>,
}

/// 保存の口。本番の型に見立てる。
struct Port {
    jobs: Sender<Job>,
    scope: u64,
    flaw: Flaw,
    link: Mutex<Link>,
}

impl Port {
    /// 依頼を送り、保存先のスレッドが起こすまで待つ。
    ///
    /// 最初の poll は、応答が届いていても待ちを返す（自分を起こす）。重ねるケースが依頼と依頼の間で
    /// 必ず止められるようにするため。保存先は受けた順に処理するので、止めた間に流した依頼は間に入る。
    async fn request<T: Send + 'static>(
        &self,
        job: impl FnOnce(&mut Backend, Reply<T>) + Send + 'static,
    ) -> Result<T, StoreFailure> {
        let reply = Reply::<T>::default();
        let theirs = reply.clone();
        self.jobs
            .send(Box::new(move |backend: &mut Backend| job(backend, theirs)))
            .map_err(|_| StoreFailure)?;
        let mut yielded = false;
        Ok(std::future::poll_fn(move |cx| {
            if !yielded {
                yielded = true;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let mut slot = lock(&reply);
            match slot.0.take() {
                Some(value) => Poll::Ready(value),
                None => {
                    slot.1 = Some(cx.waker().clone());
                    Poll::Pending
                }
            }
        })
        .await)
    }

    /// `key` の行への 1 つの原子的な操作。
    async fn with<T: Send + 'static>(
        &self,
        key: u64,
        op: impl FnOnce(&mut Row) -> T + Send + 'static,
    ) -> Result<T, StoreFailure> {
        self.request(move |backend, reply| {
            let value = op(backend.row(key));
            deliver(&reply, value);
        })
        .await
    }
}

impl SessionLock<u64> for Port {
    type Guard = Guard;
    type Error = StoreFailure;

    async fn generation(&self, key: &u64) -> Result<u64, StoreFailure> {
        self.with(*key, |row| row.generation).await
    }

    async fn acquire(&self, key: &u64) -> Result<(Guard, u64), StoreFailure> {
        let unit = (self.scope, *key);
        self.request(move |backend, reply| {
            if backend.held.contains(&unit) {
                backend.waiting.entry(unit).or_default().push_back(reply);
            } else {
                backend.grant(unit, reply);
            }
        })
        .await
    }
}

impl SessionTokenStore<u64> for Port {
    async fn begin_refresh(&self, key: &u64, observed: u64) -> Result<StoredRefresh, StoreFailure> {
        self.with(*key, move |row| {
            let Some(refresh) = row.refresh.clone().filter(|_| row.present) else {
                return StoredRefresh::Missing;
            };
            if row.generation != observed {
                StoredRefresh::Superseded
            } else if row.mark.is_some() {
                StoredRefresh::Unresolved
            } else {
                row.marks += 1;
                let mark = SendMark::new(row.marks);
                row.mark = Some(mark);
                StoredRefresh::Current { refresh, mark }
            }
        })
        .await
    }

    async fn release_mark(
        &self,
        key: &u64,
        observed: u64,
        mark: SendMark,
    ) -> Result<(), StoreFailure> {
        let split = self.flaw == Flaw::SplitRelease;
        let matched = self
            .with(*key, move |row| {
                let matched = row.generation == observed && row.mark == Some(mark);
                if matched && !split {
                    row.mark = None;
                }
                matched
            })
            .await?;
        if split && matched {
            self.with(*key, |row| row.mark = None).await?;
        }
        Ok(())
    }

    async fn store_renewed(
        &self,
        key: &u64,
        observed: u64,
        tokens: &RenewedTokens,
    ) -> Result<StoreRenewed, StoreFailure> {
        let tokens = owned(tokens);
        let held = std::mem::take(&mut lock(&self.link).fail_next_store);
        let any_generation = self.flaw == Flaw::StoreIgnoringGeneration
            || (held && self.flaw == Flaw::LateWriteIgnoringGeneration);
        let split = self.flaw == Flaw::SplitStore;
        let write = move |row: &mut Row| {
            if !row.present || (!any_generation && row.generation != observed) {
                return StoreRenewed::Superseded;
            }
            let kept = row.mark;
            row.write(&tokens);
            if split {
                row.mark = kept;
            }
            StoreRenewed::Stored
        };
        if held {
            lock(&self.link).held = Some(Box::new(move |row| {
                write(row);
            }));
            return Err(StoreFailure);
        }
        let stored = self.with(*key, write).await?;
        if split && stored == StoreRenewed::Stored {
            self.with(*key, |row| row.mark = None).await?;
        }
        Ok(stored)
    }
}

impl SessionLogoutStore<u64> for Port {
    async fn revoke_session(&self, key: &u64) -> Result<Option<SecretString>, StoreFailure> {
        let split = self.flaw == Flaw::SplitLogout;
        let ignores_expiry = self.flaw == Flaw::IgnoresExpiry;
        let read = if split {
            // 割る欠陥だけを持たせる。先の読みも期限を見る。
            self.with(*key, |row| row.refresh.clone().filter(|_| !row.expired))
                .await?
        } else {
            None
        };
        let taken = self
            .with(*key, move |row| {
                // 元の期限の後は、返さずに消す。
                if row.expired && !ignores_expiry {
                    row.refresh = None;
                }
                // 一度も書いていない行は、失効させても何も返さない。
                row.present = false;
                row.generation += 1;
                row.mark = None;
                row.access = None;
                // `Err` の後の呼び直しで返せるように、値は期限まで残す。
                row.refresh.clone()
            })
            .await?;
        Ok(if split { read } else { taken })
    }
}

/// 試験用の環境。失効・再ログイン・読み戻しを持つので、口の型には実装しない。
struct Environment {
    jobs: Sender<Job>,
    flaw: Flaw,
    next_key: AtomicU64,
    next_port: AtomicU64,
    time: TimePassage,
}

fn environment(flaw: Flaw) -> Environment {
    Environment {
        jobs: backend(),
        flaw,
        next_key: AtomicU64::new(0),
        next_port: AtomicU64::new(1),
        time: TimePassage::Passed,
    }
}

fn failed(_: StoreFailure) -> EnvironmentFailed {
    EnvironmentFailed
}

impl SessionTokenStoreEnvironment for Environment {
    type Key = u64;
    /// この組の最初の key。続く 2 つが 2 件目と、書かない key。
    type Records = u64;
    type Store = Port;

    async fn new_records(
        &self,
        first: &RenewedTokens,
        second: &RenewedTokens,
    ) -> Result<u64, EnvironmentFailed> {
        let base = self.next_key.fetch_add(3, Ordering::Relaxed);
        let port = self.open(&base).await?;
        for (key, tokens) in [(base, first), (base + 1, second)] {
            let tokens = owned(tokens);
            port.with(key, move |row| {
                row.write(&tokens);
                row.present = true;
            })
            .await
            .map_err(failed)?;
        }
        Ok(base)
    }

    fn key(&self, base: &u64, slot: KeySlot) -> u64 {
        match slot {
            KeySlot::First => *base,
            KeySlot::Second => base + 1,
            KeySlot::Absent => base + 2,
        }
    }

    async fn open(&self, _: &u64) -> Result<Port, EnvironmentFailed> {
        let scope = match self.flaw {
            Flaw::ExclusionPerPort => self.next_port.fetch_add(1, Ordering::Relaxed),
            Flaw::None
            | Flaw::StoreIgnoringGeneration
            | Flaw::SplitRelease
            | Flaw::SplitStore
            | Flaw::SplitLogout
            | Flaw::LateWriteIgnoringGeneration
            | Flaw::IgnoresExpiry => 0,
        };
        Ok(Port {
            jobs: self.jobs.clone(),
            scope,
            flaw: self.flaw,
            link: Mutex::default(),
        })
    }

    async fn revoke(&self, store: &Port, key: &u64) -> Result<(), EnvironmentFailed> {
        store
            .with(*key, |row| {
                // 残しても契約には反しないが、失効した後まで秘密値を持たない。
                row.refresh = None;
                row.access = None;
                row.present = false;
                row.generation += 1;
                row.mark = None;
            })
            .await
            .map_err(failed)
    }

    async fn login_again(
        &self,
        store: &Port,
        key: &u64,
        tokens: &RenewedTokens,
    ) -> Result<(), EnvironmentFailed> {
        let tokens = owned(tokens);
        store
            .with(*key, move |row| {
                row.write(&tokens);
                row.present = true;
            })
            .await
            .map_err(failed)
    }

    async fn read_back(&self, store: &Port, key: &u64) -> Result<StoredRecord, EnvironmentFailed> {
        store
            .with(*key, |row| {
                StoredRecord::new(
                    row.generation,
                    row.refresh.clone(),
                    row.access.clone(),
                    row.present,
                )
            })
            .await
            .map_err(failed)
    }

    async fn pass_time(&self, store: &Port) -> Result<TimePassage, EnvironmentFailed> {
        // この保存先が持つ期限は、失効した記録の元の期限だけに見立てる。過ぎた印だけを立て、値を消すのは
        // 保存先の `revoke_session`。
        if self.time == TimePassage::Unsupported {
            return Ok(self.time);
        }
        store
            .request(|backend, reply| {
                for row in backend.rows.values_mut().filter(|row| !row.present) {
                    row.expired = true;
                }
                deliver(&reply, ());
            })
            .await
            .map_err(failed)?;
        Ok(TimePassage::Passed)
    }
}

impl SessionLogoutStoreEnvironment for Environment {
    async fn mark_remains(&self, store: &Port, key: &u64) -> Result<bool, EnvironmentFailed> {
        store
            .with(*key, |row| row.mark.is_some())
            .await
            .map_err(failed)
    }
}

impl SessionLateCommitEnvironment for Environment {
    async fn fail_next(
        &self,
        store: &Port,
        _: &u64,
        operation: LateOperation,
    ) -> Result<(), EnvironmentFailed> {
        // 知らない操作には何も仕掛けない。
        if operation == LateOperation::StoreRenewed {
            lock(&store.link).fail_next_store = true;
        }
        Ok(())
    }

    async fn commit_held(&self, store: &Port, key: &u64) -> Result<LateCommit, EnvironmentFailed> {
        let Some(write) = lock(&store.link).held.take() else {
            return Ok(LateCommit::NothingHeld);
        };
        store.with(*key, write).await.map_err(failed)?;
        Ok(LateCommit::Sent)
    }
}

struct Park(std::thread::Thread);

impl Wake for Park {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

/// future を、完了するか `limit` が過ぎるまで今のスレッドで進める。
fn advance(mut task: Task<'_>, limit: Duration) {
    let waker = Waker::from(Arc::new(Park(std::thread::current())));
    let mut cx = Context::from_waker(&waker);
    let deadline = Instant::now() + limit;
    while task.as_mut().poll(&mut cx).is_pending() {
        let now = Instant::now();
        if now >= deadline {
            return;
        }
        std::thread::park_timeout(deadline - now);
    }
}

/// 宣言なしで 29 件を流す。
fn report(name: &'static str, flaw: Flaw) -> SessionTokenStoreReport {
    session_token_store_report(name, &environment(flaw), advance, LIMIT, &[])
}

/// ログアウトの 15 件を流す。
fn logout_report(name: &'static str, flaw: Flaw) -> SessionTokenStoreReport {
    session_logout_store_report(name, &environment(flaw), advance, LIMIT, &[])
}

fn rejected(report: &SessionTokenStoreReport) -> bool {
    catch_unwind(AssertUnwindSafe(|| report.assert_clean())).is_err()
}

#[test]
fn a_third_party_store_passes_without_declarations() {
    let report = report("third-party", Flaw::None);
    report.assert_clean();
    // ログアウト向けの注は、29 件の報告に出さない。
    let text = report.to_string();
    let never: Vec<_> = text
        .lines()
        .filter(|l| l.contains("never paused"))
        .collect();
    assert!(!never.is_empty(), "{text}");
    assert!(never.iter().all(|l| !l.contains("logout cases")), "{text}");
    assert_ne!(report.executed(), 0);
    assert_eq!(report.unconfirmed(), 0);
}

#[test]
fn an_exclusion_per_instance_is_rejected() {
    let report = report("exclusion-per-instance", Flaw::ExclusionPerPort);
    let outcomes = report.outcomes();
    assert!(outcomes.contains(&(
        "shared exclusion",
        Verdict::Failed("two instances held the exclusion at once")
    )));
    // 同じ口の中の排他は壊していない。
    assert!(outcomes.contains(&("exclusion", Verdict::Passed)));
    assert!(rejected(&report));
}

#[test]
fn a_store_ignoring_the_generation_is_rejected() {
    let report = report("ignores-generation", Flaw::StoreIgnoringGeneration);
    assert!(report.outcomes().contains(&(
        "refused store",
        Verdict::Failed("another generation was accepted")
    )));
    assert!(rejected(&report));
}

/// 操作が 2 つの依頼に割れる実装は、別のスレッドが応答する保存先でも、違う操作を重ねるケースだけで
/// 落ちる。
#[test]
fn an_operation_split_into_two_requests_is_rejected_only_by_the_overlap_cases() {
    for (name, flaw, case) in [
        ("split-release", Flaw::SplitRelease, "overlap release"),
        ("split-store", Flaw::SplitStore, "overlap store"),
    ] {
        let report = report(name, flaw);
        let failed: Vec<_> = report
            .outcomes()
            .iter()
            .filter(|(_, v)| matches!(v, Verdict::Failed(_)))
            .map(|&(name, _)| name)
            .collect();
        assert_eq!(failed, [case]);
        assert!(rejected(&report));
        // どの組も 1 回目の poll で止められる（割れの間に挟めるかが、応答の速さに依らない）。数えの行は
        // 合格した重ねるケースだけが出すので、狙ったケース以外の 2 行になる。
        let text = report.to_string();
        let never: Vec<_> = text
            .lines()
            .filter(|l| l.contains("never paused"))
            .collect();
        assert_eq!(never.len(), 2, "{text}");
        assert!(never.iter().all(|l| l.contains(": 0 of ")), "{text}");
    }
}

#[test]
fn a_third_party_store_passes_the_logout_cases() {
    let report = logout_report("third-party", Flaw::None);
    report.assert_clean();
    assert_eq!((report.executed(), report.unconfirmed()), (15, 0));
    let text = report.to_string();
    let never: Vec<_> = text
        .lines()
        .filter(|l| l.contains("never paused"))
        .collect();
    assert_eq!(never.len(), 5, "{text}");
    assert!(never.iter().all(|l| l.contains(": 0 of ")), "{text}");
    let note = "(logout cases count runs ended during the first read-back)";
    assert!(never.iter().all(|l| l.ends_with(note)), "{text}");
}

/// 残した refresh の期限を見ないログアウトは、期限の後のケースだけで落ちる。
#[test]
fn a_logout_ignoring_the_expiry_is_rejected_only_after_expiry() {
    let report = logout_report("ignores-expiry", Flaw::IgnoresExpiry);
    let failed: Vec<_> = report
        .outcomes()
        .iter()
        .filter(|(_, v)| matches!(v, Verdict::Failed(_)))
        .map(|&(name, _)| name)
        .collect();
    assert_eq!(failed, ["logout after expiry"]);
    assert!(rejected(&report));
}

/// `pass_expiry` を上書きしない環境は、時間を進められなければ期限の後のケースで不合格になる。宣言も
/// できない。
#[test]
fn an_environment_that_cannot_pass_time_fails_the_expiry_case() {
    let mut mock = environment(Flaw::None);
    mock.time = TimePassage::Unsupported;
    let declared = [
        ("logout holds over time", UnconfirmedReason::TimeNotPassed),
        ("logout after expiry", UnconfirmedReason::TimeNotPassed),
    ];
    let report = session_logout_store_report("no-time", &mock, advance, LIMIT, &declared);
    assert_eq!((report.failed(), report.unconfirmed()), (1, 1));
    assert!(report.outcomes().contains(&(
        "logout after expiry",
        Verdict::Failed("the test environment failed")
    )));
    let text = report.to_string();
    assert!(
        text.contains("logout holds over time: TimeNotPassed, declared=true"),
        "{text}"
    );
    assert!(rejected(&report));
}

/// 取り出しと失効が 2 つの依頼に割れるログアウトは、ログアウトの重ねるケースで落ちる。
#[test]
fn a_split_logout_is_rejected_by_the_logout_cases() {
    let report = logout_report("split-logout", Flaw::SplitLogout);
    let failed: Vec<_> = report
        .outcomes()
        .iter()
        .filter(|(_, v)| matches!(v, Verdict::Failed(_)))
        .map(|&(name, _)| name)
        .collect();
    assert_eq!(failed, ["overlap logout"]);
    assert!(rejected(&report));
}

/// 遅れた確定の 5 件を流す。
fn late_report(name: &'static str, flaw: Flaw) -> SessionTokenStoreReport {
    session_late_commit_store_report(name, &environment(flaw), advance, LIMIT)
}

#[test]
fn a_third_party_store_passes_the_late_commit_cases() {
    let report = late_report("third-party", Flaw::None);
    report.assert_clean();
    assert_eq!((report.executed(), report.unconfirmed()), (5, 0));
    let line = "late write observed in late store alone (information only, not a verdict): 1 of 1";
    assert!(report.to_string().contains(line), "{report}");
}

/// 遅れて届く書き込みだけが世代を見ない実装は、任意の入口で落ちる。欠陥は止めた書き込みにだけ
/// 効くので、29 件の呼び出しは欠陥の無い形と同じになる（29 件は流し直さない）。
#[test]
fn a_late_write_ignoring_the_generation_is_rejected_by_the_late_commit_cases() {
    let report = late_report("late-write", Flaw::LateWriteIgnoringGeneration);
    let failed: Vec<_> = report
        .outcomes()
        .iter()
        .filter(|(_, v)| matches!(v, Verdict::Failed(_)))
        .map(|&(name, _)| name)
        .collect();
    assert_eq!(
        failed,
        [
            "late store after retry",
            "late store after newer store",
            "late store after login"
        ]
    );
    assert!(rejected(&report));
}

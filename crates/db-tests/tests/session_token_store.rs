//! TASK-325: 組込み先の側から公開の口だけで保存の口の契約ケースを流す。
//! 応答は別のスレッドが起こし、進める関数は標準ライブラリだけで書く。模擬の合格は確定の根拠に
//! しない（ACPT-7）。壊した形の対照は crate の中の試験にある。

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Sender, channel};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

use fandhe_auth_client::refresh_coalesce::session_refresh::{
    RenewedTokens, SendMark, SessionTokenStore, StoreRenewed, StoredRefresh,
};
use fandhe_auth_client::refresh_coalesce::shared::SessionLock;
use fandhe_auth_db_tests::contract::session_token_store::{
    EnvironmentFailed, KeySlot, SessionTokenStoreEnvironment, StoredRecord, Task, TimePassage,
};
use fandhe_auth_db_tests::suite::{Verdict, session_token_store, session_token_store_report};
use fandhe_auth_secret::SecretString;

/// 出力に現れてはならない目印。
const MARKER: &str = "leak-marker-8151";
const LIMIT: Duration = Duration::from_millis(500);

struct Park(std::thread::Thread);

impl Wake for Park {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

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

type Reply = (Arc<AtomicBool>, Waker);

/// 要求に別のスレッドから応答する。
fn server() -> Sender<Reply> {
    let (sender, requests) = channel::<Reply>();
    std::thread::spawn(move || {
        for (done, waker) in requests {
            done.store(true, Ordering::SeqCst);
            waker.wake();
        }
    });
    sender
}

fn respond(server: &Sender<Reply>) -> impl Future<Output = ()> {
    let server = server.clone();
    let done = Arc::new(AtomicBool::new(false));
    std::future::poll_fn(move |cx| {
        if done.load(Ordering::SeqCst) {
            return Poll::Ready(());
        }
        let sent = server.send((done.clone(), cx.waker().clone()));
        sent.expect("the server thread");
        Poll::Pending
    })
}

struct Key(u8);

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(MARKER)
    }
}

#[derive(Debug)]
struct StoreFailure(#[allow(dead_code)] &'static str);

#[derive(Default)]
struct Row {
    generation: u64,
    /// 一度も書いていない行は値を持たない。
    refresh: Option<SecretString>,
    access: Option<SecretString>,
    present: bool,
    mark: Option<SendMark>,
    marks: u64,
    held: bool,
    waiting: Vec<Waker>,
}

fn copy(value: &SecretString) -> SecretString {
    SecretString::new(value.expose().to_owned())
}

type Rows = Arc<Mutex<HashMap<u8, Row>>>;

struct Store {
    rows: Rows,
    server: Sender<Reply>,
    /// 保存が必ず失敗する。
    broken: bool,
}

struct Guard {
    rows: Rows,
    key: u8,
}

impl Drop for Guard {
    fn drop(&mut self) {
        let waiting = {
            let mut rows = self.rows.lock().expect("rows");
            let row = rows.entry(self.key).or_default();
            row.held = false;
            std::mem::take(&mut row.waiting)
        };
        waiting.into_iter().for_each(Waker::wake);
    }
}

impl Store {
    async fn with<T>(&self, key: &Key, op: impl FnOnce(&mut Row) -> T) -> T {
        respond(&self.server).await;
        op(self.rows.lock().expect("rows").entry(key.0).or_default())
    }
}

impl SessionLock<Key> for Store {
    type Guard = Guard;
    type Error = StoreFailure;

    async fn generation(&self, key: &Key) -> Result<u64, StoreFailure> {
        Ok(self.with(key, |row| row.generation).await)
    }

    async fn acquire(&self, key: &Key) -> Result<(Guard, u64), StoreFailure> {
        respond(&self.server).await;
        let generation = std::future::poll_fn(|cx| {
            let mut rows = self.rows.lock().expect("rows");
            let row = rows.entry(key.0).or_default();
            if row.held {
                row.waiting.push(cx.waker().clone());
                return Poll::Pending;
            }
            row.held = true;
            Poll::Ready(row.generation)
        })
        .await;
        let guard = Guard {
            rows: self.rows.clone(),
            key: key.0,
        };
        Ok((guard, generation))
    }
}

impl SessionTokenStore<Key> for Store {
    async fn begin_refresh(&self, key: &Key, observed: u64) -> Result<StoredRefresh, StoreFailure> {
        let begin = |row: &mut Row| {
            if !row.present {
                StoredRefresh::Missing
            } else if row.generation != observed {
                StoredRefresh::Superseded
            } else if row.mark.is_some() {
                StoredRefresh::Unresolved
            } else {
                row.marks += 1;
                let mark = SendMark::new(row.marks);
                row.mark = Some(mark);
                StoredRefresh::Current {
                    refresh: copy(row.refresh.as_ref().expect("a written row")),
                    mark,
                }
            }
        };
        Ok(self.with(key, begin).await)
    }

    async fn release_mark(
        &self,
        key: &Key,
        observed: u64,
        mark: SendMark,
    ) -> Result<(), StoreFailure> {
        let release = |row: &mut Row| {
            if row.generation == observed && row.mark == Some(mark) {
                row.mark = None;
            }
        };
        self.with(key, release).await;
        Ok(())
    }

    async fn store_renewed(
        &self,
        key: &Key,
        observed: u64,
        tokens: &RenewedTokens,
    ) -> Result<StoreRenewed, StoreFailure> {
        if self.broken {
            return Err(StoreFailure(MARKER));
        }
        let store = |row: &mut Row| {
            if !row.present || row.generation != observed {
                return StoreRenewed::Superseded;
            }
            row.refresh = Some(copy(tokens.refresh_token()));
            row.access = Some(copy(tokens.access_token()));
            row.generation += 1;
            row.mark = None;
            StoreRenewed::Stored
        };
        Ok(self.with(key, store).await)
    }
}

struct Environment {
    server: Sender<Reply>,
    broken: bool,
    /// 受け取った合成値（出力に現れないことを見る）。
    seen: Mutex<Vec<SecretString>>,
}

fn environment(broken: bool) -> Environment {
    Environment {
        server: server(),
        broken,
        seen: Mutex::default(),
    }
}

impl SessionTokenStoreEnvironment for Environment {
    type Key = Key;
    type Records = Rows;
    type Store = Store;

    async fn new_records(
        &self,
        first: &RenewedTokens,
        second: &RenewedTokens,
    ) -> Result<Rows, EnvironmentFailed> {
        let rows = Rows::default();
        for (key, tokens) in [(1, first), (2, second)] {
            let row = Row {
                refresh: Some(copy(tokens.refresh_token())),
                access: Some(copy(tokens.access_token())),
                present: true,
                ..Row::default()
            };
            let mut seen = self.seen.lock().expect("seen");
            seen.push(copy(tokens.refresh_token()));
            seen.push(copy(tokens.access_token()));
            rows.lock().expect("rows").insert(key, row);
        }
        Ok(rows)
    }

    fn key(&self, _: &Rows, slot: KeySlot) -> Key {
        Key(match slot {
            KeySlot::First => 1,
            KeySlot::Second => 2,
            KeySlot::Absent => 3,
        })
    }

    async fn open(&self, records: &Rows) -> Result<Store, EnvironmentFailed> {
        Ok(Store {
            rows: records.clone(),
            server: self.server.clone(),
            broken: self.broken,
        })
    }

    async fn revoke(&self, store: &Store, key: &Key) -> Result<(), EnvironmentFailed> {
        let revoke = |row: &mut Row| {
            row.present = false;
            row.generation += 1;
            row.mark = None;
        };
        store.with(key, revoke).await;
        Ok(())
    }

    async fn login_again(
        &self,
        store: &Store,
        key: &Key,
        tokens: &RenewedTokens,
    ) -> Result<(), EnvironmentFailed> {
        let login = |row: &mut Row| {
            row.refresh = Some(copy(tokens.refresh_token()));
            row.access = Some(copy(tokens.access_token()));
            row.present = true;
            row.generation += 1;
            row.mark = None;
        };
        store.with(key, login).await;
        Ok(())
    }

    async fn read_back(&self, store: &Store, key: &Key) -> Result<StoredRecord, EnvironmentFailed> {
        let read = |row: &mut Row| {
            StoredRecord::new(
                row.generation,
                row.refresh.as_ref().map(copy),
                row.access.as_ref().map(copy),
                row.present,
            )
        };
        Ok(store.with(key, read).await)
    }

    async fn pass_time(&self, _: &Store) -> Result<TimePassage, EnvironmentFailed> {
        // この実装は時刻を持たないので、どの期限を過ぎても記録は同じ。
        Ok(TimePassage::Passed)
    }
}

#[test]
fn a_store_woken_from_another_thread_runs_through_the_entry() {
    session_token_store("threaded", &environment(false), advance, LIMIT, &[]);
}

#[test]
fn reasons_and_reports_carry_no_values() {
    let environment = environment(true);
    let report = session_token_store_report("broken", &environment, advance, LIMIT, &[]);
    assert!(
        report
            .outcomes()
            .contains(&("generation per key", Verdict::Failed("store failed")))
    );
    let panic = std::panic::catch_unwind(|| report.assert_clean()).expect_err("must fail");
    let message = panic.downcast_ref::<String>().expect("a message");
    let seen = environment.seen.lock().expect("seen");
    assert!(!seen.is_empty());
    for text in [message.clone(), report.to_string(), format!("{report:?}")] {
        assert!(
            !text.contains(MARKER),
            "a key or an error reached the output"
        );
        assert!(
            seen.iter().all(|value| !text.contains(value.expose())),
            "a token value reached the output"
        );
    }
}

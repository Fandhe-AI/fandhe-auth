//! 子プロセスの組込み先を DB で試すときの親の側の補助（試験専用。TASK-716）。
//!
//! 秘密値を持つ型に `Debug` は実装しない（`SECR-23`）。失敗の表示に接続情報・値を出さない。

use std::time::{Duration, Instant};

use fandhe_auth_it_harness::{
    Database, DatabaseConfig, DatabaseEndpoint, Harness, HarnessConfig, RunningHarness,
};
use fandhe_auth_secret::SecretString;
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Postgres, Transaction};
use tokio::runtime::{Handle, Runtime};

use super::minimal_host::runtime;
use super::minimal_host_proc::{CHILD_APP, HostProc, WAIT};
use super::minimal_host_wire::Op;
use super::outbox_proc::connect_options;
use super::rand_secret;

/// 試験の時刻。
const NOW: i64 = 1_000;

/// 試験の 1 回分の秘密値（セッション値・保留の鍵・発行の seed）。
pub struct Value(pub SecretString);

impl Value {
    pub fn new() -> Self {
        Self(SecretString::new(rand_secret()))
    }

    fn secret(&self) -> SecretString {
        self.0.clone()
    }

    pub fn insert(&self) -> Op {
        let value = self.secret();
        Op::SessionInsert { value, now_ms: NOW }
    }

    pub fn authenticate(&self) -> Op {
        let value = self.secret();
        let now_ms = NOW + 1;
        Op::SessionAuthenticate { value, now_ms }
    }

    pub fn revoke(&self) -> Op {
        let value = self.secret();
        let now_ms = NOW + 1;
        Op::SessionRevoke { value, now_ms }
    }

    pub fn hold(&self) -> Op {
        let key = self.secret();
        Op::PendingHold { key, now_ms: NOW }
    }

    pub fn find(&self) -> Op {
        let key = self.secret();
        let now_ms = NOW + 1;
        Op::PendingFind { key, now_ms }
    }

    pub fn resume(&self) -> Op {
        let key = self.secret();
        let now_ms = NOW + 1;
        Op::PendingResume { key, now_ms }
    }

    pub fn park(&self) -> Op {
        let value = self.secret();
        Op::FlowPark { value, now_ms: NOW }
    }

    pub fn exchange(&self) -> Op {
        let seed = self.secret();
        Op::IssueExchange { seed }
    }

    pub fn rotate(&self) -> Op {
        let seed = self.secret();
        Op::IssueRotate { seed }
    }
}

/// 子が signal なし・終了コード 0 で終わることを確かめる。
pub fn assert_clean_exit(child: &mut HostProc) {
    let exit = child.finish().expect("child exits");
    assert_eq!((exit.code, exit.signal), (Some(0), None), "child exit");
}

/// 表の排他ロック。失敗の巻き戻りでも runtime の中で手放す（外で手放すと試験ごと異常終了し、DB が残る）。
pub struct TableLock {
    tx: Option<Transaction<'static, Postgres>>,
    rt: Handle,
}

impl Drop for TableLock {
    fn drop(&mut self) {
        let _context = self.rt.enter();
        drop(self.tx.take());
    }
}

/// 試験の DB と親の接続。
pub struct Db {
    pub rt: Runtime,
    pub pool: PgPool,
    ep: DatabaseEndpoint,
    running: RunningHarness,
}

impl Db {
    pub fn start() -> Self {
        let rt = runtime();
        let db = Database::new(DatabaseConfig::new());
        let handle = db.endpoint_handle();
        let running =
            Harness::start(HarnessConfig::new().with(Box::new(db))).expect("harness starts");
        let ep = handle.get().expect("endpoint");
        let options = connect_options(&ep.host, ep.port, &ep.user, &ep.dbname, &ep.password);
        let pool = rt
            .block_on(
                PgPoolOptions::new()
                    .max_connections(2)
                    .connect_with(options),
            )
            .unwrap_or_else(|_| panic!("connect"));
        Self {
            rt,
            pool,
            ep,
            running,
        }
    }

    pub fn child(&self, child_name: &str) -> HostProc {
        HostProc::start_db(child_name, &self.ep).expect("ready")
    }

    /// 親の tx で表を排他ロックする。手放すまで子の文はその表で待つ。
    pub fn lock(&self, sql: &'static str) -> TableLock {
        let mut tx = self.rt.block_on(self.pool.begin()).expect("begin");
        self.rt
            .block_on(sqlx::query(sql).execute(&mut *tx))
            .expect("lock");
        TableLock {
            tx: Some(tx),
            rt: self.rt.handle().clone(),
        }
    }

    pub fn release(&self, mut lock: TableLock) {
        if let Some(tx) = lock.tx.take() {
            self.rt.block_on(tx.rollback()).expect("release");
        }
    }

    /// `sql` の件数が `want` になるまで待つ。`$1` は子の `application_name`。
    pub fn wait_count(&self, sql: &'static str, want: i64) {
        let start = Instant::now();
        loop {
            let got: i64 = self
                .rt
                .block_on(
                    sqlx::query_scalar(sql)
                        .bind(CHILD_APP)
                        .fetch_one(&self.pool),
                )
                .expect("count");
            if got == want {
                return;
            }
            assert!(start.elapsed() < WAIT, "timeout: child backends");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    pub fn wait_child_gone(&self) {
        self.wait_count(
            concat!(
                "SELECT count(*) FROM pg_stat_activity ",
                "WHERE application_name = $1 AND datname = current_database()",
            ),
            0,
        );
    }

    pub fn stop(self) {
        self.rt.block_on(self.pool.close());
        self.running.stop().expect("stops");
    }
}

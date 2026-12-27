//! 最小の組込み先を子プロセスで動かし、停止と再起動の後に DB の状態から続けられることの確かめ（TASK-716・#7890）。
//!
//! - 停止は命令の行。途中で止める試験は `InstanceFaultHandle` の `SIGTERM`・`SIGKILL` で、子に handler は無く既定の終了になる。
//! - 途中で止める位置は、親が表のロックを持って決める。本番の経路に切り替えの口を作らない（`DPOL-30`〜`DPOL-32`）。
//! - DB を使う試験は `#[ignore]`（`make it-db`）。メモリ版の試験は Docker なしで流れる。
//! - 値は実行時に作り、失敗の表示に値・接続情報を出さない（`SECR-23`）。
//! - 範囲外: 本物の `SIGTERM` の受け取り・HTTP の受付・進行中の流れを待つ停止。
//!   結果は〔仮想〕〔モック〕で、`LIB-4`〜`LIB-7`・`AVLB-33` の確定に数えない（`ACPT-7`）。
#![cfg(unix)]

mod common;

use std::time::{Duration, Instant, SystemTime};

use common::issuance_stop_run::StopSignal;
use common::minimal_host_proc::{
    CHILD_APP, HostProc, Op, REQ, Reply, WAIT, run_db_child, run_memory_child,
};
use common::outbox_proc::{connect_options, hex};
use common::rand_secret;
use fandhe_auth_it_harness::fault::FaultTimeline;
use fandhe_auth_it_harness::{
    Database, DatabaseConfig, DatabaseEndpoint, Harness, HarnessConfig, RunningHarness,
    UtcTimestamp,
};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tokio::runtime::Runtime;

const NOW: i64 = 1_000;
const DB_CHILD: &str = "minimal_host_db_child";
const MEMORY_CHILD: &str = "minimal_host_memory_child";

/// 子の入口。親が引数付きで起動し直したときだけ動く。
#[test]
#[ignore = "child entry: spawned by the parent test"]
fn minimal_host_db_child() {
    run_db_child(DB_CHILD);
}

/// 子の入口（メモリ版）。
#[test]
#[ignore = "child entry: spawned by the parent test"]
fn minimal_host_memory_child() {
    run_memory_child(MEMORY_CHILD);
}

/// 試験の 1 回分の秘密値（セッション値か保留の鍵）。
struct Value(SecretString);

impl Value {
    fn new() -> Self {
        Self(SecretString::new(rand_secret()))
    }

    fn secret(&self) -> SecretString {
        self.0.clone()
    }

    fn insert(&self) -> Op {
        let value = self.secret();
        Op::SessionInsert { value, now_ms: NOW }
    }

    fn authenticate(&self) -> Op {
        let value = self.secret();
        let now_ms = NOW + 1;
        Op::SessionAuthenticate { value, now_ms }
    }

    fn revoke(&self) -> Op {
        let value = self.secret();
        let now_ms = NOW + 1;
        Op::SessionRevoke { value, now_ms }
    }

    fn hold(&self) -> Op {
        let key = self.secret();
        Op::PendingHold { key, now_ms: NOW }
    }

    fn find(&self) -> Op {
        let key = self.secret();
        let now_ms = NOW + 1;
        Op::PendingFind { key, now_ms }
    }

    fn resume(&self) -> Op {
        let key = self.secret();
        let now_ms = NOW + 1;
        Op::PendingResume { key, now_ms }
    }
}

/// 子が signal なし・終了コード 0 で終わることを確かめる。
fn assert_clean_exit(child: &mut HostProc) {
    let exit = child.finish().expect("child exits");
    assert_eq!((exit.code, exit.signal), (Some(0), None), "child exit");
}

#[test]
fn request_lines_outside_the_fixed_form_are_rejected() {
    let v = hex(b"value");
    for line in [
        format!("{REQ}host.stop\n"),
        format!("{REQ}session.insert {v} 1"),
        format!("{REQ}pending.resume {v} -5"),
    ] {
        assert!(Op::parse(&line).is_some());
    }
    for line in [
        String::new(),
        "host.stop".to_owned(),
        format!(" {REQ}host.stop"),
        format!("{REQ}host.restart"),
        format!("{REQ}host.stop extra"),
        format!("{REQ}session.delete {v} 1"),
        format!("{REQ}session.insert {v}"),
        format!("{REQ}session.insert {v} 1 2"),
        format!("{REQ}session.insert  {v} 1"),
        format!("{REQ}session.insert zz 1"),
        format!("{REQ}session.insert +f 1"),
        format!("{REQ}session.insert abc 1"),
        format!("{REQ}session.insert {v} now"),
        format!("{REQ}session.insert $(id) 1"),
        format!("{REQ}host.stop; true"),
    ] {
        assert!(Op::parse(&line).is_none());
    }
}

#[test]
fn child_answers_bad_and_keeps_serving() {
    let mut child = HostProc::start_memory(MEMORY_CHILD).expect("ready");
    for line in ["garbage\n", "mh-req host.stop | true\n", "\n"] {
        assert!(child.send_line(line));
        assert_eq!(child.recv(), Some(Reply::Bad));
    }
    let session = Value::new();
    assert_eq!(child.call(&session.insert()), Some(Reply::Ok));
    assert_eq!(child.call(&session.authenticate()), Some(Reply::Found));
    assert_clean_exit(&mut child);
}

#[test]
fn stopped_host_refuses_operations_and_exits_when_stdin_closes() {
    let mut child = HostProc::start_memory(MEMORY_CHILD).expect("ready");
    assert_eq!(child.call(&Op::HostStop), Some(Reply::Ok));
    let (session, pending) = (Value::new(), Value::new());
    for op in [
        session.insert(),
        session.authenticate(),
        session.revoke(),
        pending.hold(),
        pending.find(),
        pending.resume(),
    ] {
        assert_eq!(child.call(&op), Some(Reply::Refused));
    }
    assert_clean_exit(&mut child);
}

/// 対照: DB が無ければ、起動し直した子は前の子の状態を持たない。
#[test]
fn memory_child_does_not_carry_state_over_a_restart() {
    let session = Value::new();
    let mut first = HostProc::start_memory(MEMORY_CHILD).expect("ready");
    assert_eq!(first.call(&session.insert()), Some(Reply::Ok));
    assert_eq!(first.call(&session.authenticate()), Some(Reply::Found));
    assert_clean_exit(&mut first);

    let mut second = HostProc::start_memory(MEMORY_CHILD).expect("ready");
    assert_eq!(second.call(&session.authenticate()), Some(Reply::None));
    assert_clean_exit(&mut second);
}

#[test]
fn db_child_with_unreadable_endpoint_never_becomes_ready() {
    let mut child = HostProc::spawn(DB_CHILD);
    assert!(child.send_line("not-an-endpoint\n"));
    assert_eq!(child.recv(), None);
    assert_clean_exit(&mut child);
}

#[test]
fn request_after_the_child_is_gone_is_not_comparable() {
    let mut child = HostProc::start_memory(MEMORY_CHILD).expect("ready");
    let mut tl = FaultTimeline::start(Instant::now(), SystemTime::now()).expect("timeline");
    child.handle.sigkill(&mut tl).expect("sigkill");
    child.handle.wait_exit(WAIT).expect("child exits");
    // 拒否（`rejected`・`refused`）ではなく比較不能になる。
    assert_eq!(child.call(&Value::new().authenticate()), None);
}

// ---------------------------------------------------------------- DB を使う試験

struct Db {
    rt: Runtime,
    pool: PgPool,
    ep: DatabaseEndpoint,
    running: RunningHarness,
}

impl Db {
    fn start() -> Self {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("runtime");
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

    fn child(&self) -> HostProc {
        HostProc::start_db(DB_CHILD, &self.ep).expect("ready")
    }

    /// `sql` の件数が `want` になるまで待つ。`$1` は子の `application_name`。
    fn wait_count(&self, sql: &'static str, want: i64) {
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

    fn wait_child_gone(&self) {
        self.wait_count(
            concat!(
                "SELECT count(*) FROM pg_stat_activity ",
                "WHERE application_name = $1 AND datname = current_database()",
            ),
            0,
        );
    }

    fn stop(self) {
        self.rt.block_on(self.pool.close());
        self.running.stop().expect("stops");
    }
}

#[test]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
fn restarted_host_continues_from_the_database_state() {
    let db = Db::start();
    let (session, pending) = (Value::new(), Value::new());

    let mut first = db.child();
    assert_eq!(first.call(&session.insert()), Some(Reply::Ok));
    assert_eq!(first.call(&pending.hold()), Some(Reply::Ok));
    assert_eq!(first.call(&Op::HostStop), Some(Reply::Ok));
    assert_eq!(first.call(&session.authenticate()), Some(Reply::Refused));
    assert_clean_exit(&mut first);
    db.wait_child_gone();

    let mut second = db.child();
    assert_eq!(second.call(&session.authenticate()), Some(Reply::Found));
    assert_eq!(second.call(&pending.find()), Some(Reply::Found));
    assert_eq!(second.call(&pending.resume()), Some(Reply::Found));
    assert_eq!(second.call(&pending.resume()), Some(Reply::None));
    assert_eq!(second.call(&Value::new().authenticate()), Some(Reply::None));
    assert_eq!(second.call(&session.revoke()), Some(Reply::Ok));
    assert_eq!(second.call(&Op::HostStop), Some(Reply::Ok));
    assert_clean_exit(&mut second);
    db.wait_child_gone();

    let mut third = db.child();
    assert_eq!(third.call(&session.authenticate()), Some(Reply::None));
    assert_clean_exit(&mut third);
    db.stop();
}

/// 保留の書き込みの途中で子へ signal を送り、新しい子で続ける。
fn stop_during_hold_then_continue(signal: StopSignal) {
    let db = Db::start();
    let (session, pending) = (Value::new(), Value::new());

    let mut first = db.child();
    assert_eq!(first.call(&session.insert()), Some(Reply::Ok));
    // 保留の挿入を表のロックで止める。COMMIT が送られる前なので、子が消えれば巻き戻る。
    let mut lock = db.rt.block_on(db.pool.begin()).expect("begin");
    db.rt
        .block_on(
            sqlx::query("LOCK TABLE pending_authz_requests IN ACCESS EXCLUSIVE MODE")
                .execute(&mut *lock),
        )
        .expect("lock");
    assert!(first.send(&pending.hold()));
    db.wait_count(
        concat!(
            "SELECT count(*) FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid ",
            "WHERE l.locktype = 'relation' AND l.relation = 'pending_authz_requests'::regclass ",
            "AND NOT l.granted AND a.application_name = $1 AND a.datname = current_database()",
        ),
        1,
    );
    assert!(first.no_reply_yet(), "reply before the stop");

    let mut tl = FaultTimeline::start(Instant::now(), SystemTime::now()).expect("timeline");
    signal.send(&mut first.handle, &mut tl);
    let exit = first.handle.wait_exit(WAIT).expect("child exits");
    assert_eq!(
        (exit.signal, exit.code),
        (Some(signal.expected_signal()), None),
        "child exit"
    );
    let recorded_at = UtcTimestamp::from_system_time(SystemTime::now()).expect("time");
    let record = tl.finish(recorded_at).expect("record");
    assert_eq!(record.events().len(), 1);
    assert_eq!(first.recv(), None, "reply after the stop");
    db.rt.block_on(lock.rollback()).expect("release");
    db.wait_child_gone();

    let mut second = db.child();
    assert_eq!(second.call(&session.authenticate()), Some(Reply::Found));
    assert_eq!(second.call(&pending.find()), Some(Reply::None));
    assert_eq!(second.call(&pending.hold()), Some(Reply::Ok));
    assert_eq!(second.call(&pending.resume()), Some(Reply::Found));
    assert_eq!(second.call(&pending.resume()), Some(Reply::None));
    assert_clean_exit(&mut second);
    db.stop();
}

#[test]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
fn host_stopped_by_sigterm_during_a_write_continues_after_restart() {
    stop_during_hold_then_continue(StopSignal::Term);
}

#[test]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
fn host_stopped_by_sigkill_during_a_write_continues_after_restart() {
    stop_during_hold_then_continue(StopSignal::Kill);
}

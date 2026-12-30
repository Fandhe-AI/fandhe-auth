//! 墓標の台帳への追記を 2 つの OS プロセス × 32 接続から流し、片方を途中で SIGKILL しても、同じ番号が 2 回書かれず、
//! 追記済みの記録が書き換わらないこと、番号が単調に増えること、停止の後も他方が追記できることを確かめる
//! （TASK-617 2/8・3/8。AUDB-68・ORST-3）。Docker が要る試験は `#[ignore]`。
//! 件数と判定は `crates/db-tests` の `tombstone_ledger::race`。
//!
//! - 台帳は業務の DB を使わないので、流す候補は PostgreSQL の台帳の 1 つ。本番の保存先・別ホストの確かめではない。
//! - 件数・試行数・待ちの上限は試験の値で要件の値ではない（AUDB-23）。出力は件数と番号だけ（SECR-23）。
//! - 参照実装での合格は `AUDB-68`・`ORST-3` の確定にも組込み先の合格にも数えない（ACPT-7）。
#![cfg(unix)]

mod common;

use common::ledger_proc::{
    LedgerChild, POINTS, STOPPED_APP, SURVIVOR_APP, hold, install_stop_points, release,
    run_ledger_child, set_point, spawn_child, sql_ok, terminate_stopped, wait_backends_gone,
    wait_parked,
};
use common::outbox_proc::connect_options;
use fandhe_auth_adapter_pg::{PgTombstoneLedger, install_tombstone_ledger_schema};
use fandhe_auth_core::db_contract::{LedgerRecord, LedgerSeq, TombstoneLedger};
use fandhe_auth_db_tests::contract::consume_once::{CONNECTIONS_PER_PROCESS, PROCESSES};
use fandhe_auth_db_tests::contract::tombstone_ledger::race::{
    LedgerRaceTally, judge_ledger_race, read_records_after, tally_ledger_race,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, DatabaseEndpoint, Harness, HarnessConfig};
use sqlx::PgPool;
use sqlx::postgres::{PgConnection, PgPoolOptions};
use sqlx::{Connection, postgres::PgConnectOptions};

const CHILD_NAME: &str = "ledger_child";
/// 停止なしの 1 プロセスの件数。
const PER_PROCESS: u32 = 500;
/// 停止ありの件数の上限（試行の間には届かない大きさ）。
const UNLIMITED: u32 = 100_000;
/// 写しと停止の前に待つ、各側の応答の件数。
const WARM_UP: usize = 50;
/// 停止なしで、走らせたまま写しを取る最後の時点の各側の応答の件数。
const LAST_RUNNING: usize = 150;
/// 停止なしで、各側が合図まで後の追記を出さずに待つ件数。
const PAUSE_AT: u32 = 250;
// 合図の前に待つ応答の件数は届き、合図の後に出す追記が残る。
const _: () = assert!(LAST_RUNNING <= PAUSE_AT as usize && PAUSE_AT < PER_PROCESS);
const _: () = assert!(CONNECTIONS_PER_PROCESS < PAUSE_AT as usize);
/// 停止の後始末の後に、生き残る側がさらに得る応答の件数。
const AFTER_STOP: usize = 50;
// 接続数より多ければ、後始末の後に始めて終えた追記が必ず含まれる。
const _: () = assert!(AFTER_STOP > CONNECTIONS_PER_PROCESS);
/// 停止の形ごとの試行の回数。
const TRIALS: u32 = 2;

#[test]
#[ignore = "child entry: spawned by the parent test"]
fn ledger_child() {
    run_ledger_child(CHILD_NAME);
}

struct Parent {
    pool: PgPool,
    store: PgTombstoneLedger,
    ep: DatabaseEndpoint,
    opts: PgConnectOptions,
}

/// ハーネスを起動して台帳の表を作る。戻り値の 1 つ目を落とすと停止する。
async fn start() -> (impl Sized, Parent) {
    let db = Database::new(DatabaseConfig::new());
    let handle = db.endpoint_handle();
    let running = Harness::start(HarnessConfig::new().with(Box::new(db))).expect("harness starts");
    let ep = handle.get().expect("endpoint");
    let opts = connect_options(&ep.host, ep.port, &ep.user, &ep.dbname, &ep.password);
    let pool = sql_ok(
        "connect",
        PgPoolOptions::new()
            .max_connections(4)
            .connect_with(opts.clone())
            .await,
    );
    sql_ok("ledger", install_tombstone_ledger_schema(&pool).await);
    let store = PgTombstoneLedger::new(pool.clone());
    let parent = Parent {
        pool,
        store,
        ep,
        opts,
    };
    (running, parent)
}

impl Parent {
    async fn last(&self) -> Option<LedgerSeq> {
        self.store
            .ledger_head()
            .await
            .map(|h| h.last())
            .expect("last seq")
    }

    async fn read(&self, base: Option<LedgerSeq>) -> Vec<LedgerRecord> {
        read_records_after(&self.store, base).await.expect("read")
    }

    /// 2 つの子を起動し、両方の接続がそろってから開始する。`stopped` は 2 つ目を止める側にする。
    fn start_children(
        &self,
        run: u32,
        limit: u32,
        stopped: bool,
        pause_at: u32,
    ) -> Vec<LedgerChild> {
        let mut children: Vec<LedgerChild> = (0..PROCESSES)
            .map(|i| {
                let stopped = stopped && i == 1;
                spawn_child(CHILD_NAME, &self.ep, i, run, limit, stopped, pause_at)
            })
            .collect();
        children.iter().for_each(LedgerChild::wait_ready);
        children.iter_mut().for_each(LedgerChild::go);
        children
    }

    async fn wait_all_gone(&self) {
        wait_backends_gone(&self.pool, SURVIVOR_APP).await;
        wait_backends_gone(&self.pool, STOPPED_APP).await;
    }

    /// 表を直接数え、番号の重複が無いことを確かめる。
    async fn assert_table_has_no_duplicate(&self) {
        let q = sqlx::query_as::<_, (i64, i64)>(
            "SELECT count(*), count(DISTINCT seq) FROM public.tombstone_ledger_records",
        );
        let (rows, distinct) = sql_ok("count", q.fetch_one(&self.pool).await);
        println!("ledger rows={rows} distinct_seqs={distinct}");
        assert!(rows > 0 && rows == distinct, "rows != distinct seqs");
    }
}

fn judged(label: &str, t: &LedgerRaceTally) {
    println!("{label}: {t:?}");
    if let Err(e) = judge_ledger_race(t) {
        panic!("{label}: {e}");
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn concurrent_appends_from_two_processes_keep_seqs_unique() {
    let (_running, parent) = start().await;
    let base = parent.last().await;
    let run = 1;
    let mut children = parent.start_children(run, PER_PROCESS, false, PAUSE_AT);
    let mut snapshots = Vec::new();
    // 走らせたままの写しは、追記と読みが重なる形を見る。取る時点は実行ごとに違う。
    for acked in [1, WARM_UP, LAST_RUNNING] {
        children.iter().for_each(|c| c.wait_acked(acked));
        snapshots.push(parent.read(base).await);
    }
    // 両側が待つ間の写しは、必ず最後の記録より前になる（待たせた追記は、写しの後に採番される）。
    let paused = usize::try_from(PAUSE_AT).expect("pause");
    children.iter().for_each(|c| c.wait_acked(paused));
    snapshots.push(parent.read(base).await);
    children.iter_mut().for_each(LedgerChild::resume);
    let limit = usize::try_from(PER_PROCESS).expect("limit");
    children.iter().for_each(|c| c.wait_acked(limit));
    let processes: Vec<_> = children.iter_mut().map(LedgerChild::finish).collect();
    parent.wait_all_gone().await;
    let records = parent.read(base).await;
    let tally = tally_ledger_race(run, base, &processes, &snapshots, &records);
    judged("no-stop", &tally);
    assert_eq!(tally.acked, [limit, limit]);
    assert_eq!(tally.records, limit * PROCESSES);
    parent.assert_table_has_no_duplicate().await;
}

/// 止めた側の後始末。
#[derive(Clone, Copy, PartialEq, Debug)]
enum Cleanup {
    /// lock を解いて、残った接続に文を続けさせる。
    Release,
    /// lock を持ったまま接続を切る（採番した番号が巻き戻る）。
    Terminate,
}

/// 1 回の試行。`stop` が `None` なら負荷の途中でそのまま SIGKILL する。
async fn trial(parent: &Parent, run: u32, stop: Option<(&str, Cleanup)>) {
    let base = parent.last().await;
    // 停止ありは追記を待たせない。
    let mut children = parent.start_children(run, UNLIMITED, true, UNLIMITED);
    children.iter().for_each(|c| c.wait_acked(WARM_UP));
    let mut snapshots = vec![parent.read(base).await];
    // 止める lock は、点を有効にする前に専用の接続で取る。
    let mut lock: PgConnection = sql_ok("connect", PgConnection::connect_with(&parent.opts).await);
    if let Some((point, _)) = stop {
        hold(&mut lock).await;
        set_point(&parent.pool, point, true).await;
        wait_parked(&parent.pool).await;
        snapshots.push(parent.read(base).await);
    }
    let mut victim = children.pop().expect("stopped side");
    let mut survivor = children.pop().expect("survivor");
    let mut killed = victim.kill();
    if let Some((point, cleanup)) = stop {
        if cleanup == Cleanup::Terminate {
            terminate_stopped(&parent.pool).await;
            wait_backends_gone(&parent.pool, STOPPED_APP).await;
        }
        release(&mut lock).await;
        wait_backends_gone(&parent.pool, STOPPED_APP).await;
        set_point(&parent.pool, point, false).await;
    }
    wait_backends_gone(&parent.pool, STOPPED_APP).await;
    let after_stop = parent.read(base).await;
    let mark = after_stop.last().expect("records after the stop").seq();
    killed.last_after_stop = Some(mark);
    snapshots.push(after_stop);
    survivor.wait_acked_above(mark, AFTER_STOP);
    let processes = [survivor.finish(), killed];
    parent.wait_all_gone().await;
    sql_ok("close", lock.close().await);
    let records = parent.read(base).await;
    let tally = tally_ledger_race(run, base, &processes, &snapshots, &records);
    judged(&format!("run={run} stop={stop:?}"), &tally);
    // 全接続が待ちのまま切ったので、応答の無い追記は残らない。
    if matches!(stop, Some((_, Cleanup::Terminate))) {
        assert_eq!(tally.unacked_present, 0, "terminated appends left records");
        assert!(tally.unacked_absent > 0, "nothing was in flight");
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn killing_one_process_keeps_seqs_unique_and_records_unchanged() {
    let (_running, parent) = start().await;
    install_stop_points(&parent.pool).await;
    let mut run = 0;
    for _ in 0..TRIALS {
        run += 1;
        trial(&parent, run, None).await;
        for point in POINTS {
            for cleanup in [Cleanup::Release, Cleanup::Terminate] {
                run += 1;
                trial(&parent, run, Some((point, cleanup))).await;
            }
        }
    }
    parent.assert_table_has_no_duplicate().await;
}

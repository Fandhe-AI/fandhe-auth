//! 進行中の流れを待つ停止を、子プロセスの最小の組込み先で確かめる（TASK-716。`AVLB-33`・`LIB-4`〜`LIB-7`）。
//!
//! - メモリ版は Docker なしで流れる。DB 版は `#[ignore]`（`make it-db`）。
//! - 途中に置く位置は、`flow.park`（メモリ版）か親の表のロック（DB 版）で作り、固定の sleep で順を作らない。
//! - 打ち切った操作は反映されたか不明で、成功にも拒否にも数えない（`AUDB-28`）。
//! - 失敗の表示は件数と固定の語だけにし、値・ハッシュ・接続情報を出さない（`SECR-23`）。
//! - 範囲外: 本物の `SIGTERM` の受け取り・HTTP の受付・複数の子の同時の停止。
//!   結果は〔仮想〕〔モック〕で、`LIB-4`〜`LIB-7`・`AVLB-33` の確定に数えない（`ACPT-7`）。
#![cfg(unix)]

mod common;

use common::issuance_double::{
    exchange_double_sessions, exchange_session_counts, rotate_double_lineages,
    rotate_lineage_counts,
};
use common::issuance_stop::{Route, derive, prepare};
use common::minimal_host_db::{Db, Value, assert_clean_exit};
use common::minimal_host_proc::{HostProc, run_db_child, run_memory_child};
use common::minimal_host_wire::{Op, Reply};
use common::sha256;

const DB_CHILD: &str = "minimal_host_drain_db_child";
const MEMORY_CHILD: &str = "minimal_host_drain_memory_child";
/// 経路ごとのくり返しの回数（試験の値）。
const TRIALS: usize = 5;

/// 子の入口。親が引数付きで起動し直したときだけ動く。
#[test]
#[ignore = "child entry: spawned by the parent test"]
fn minimal_host_drain_db_child() {
    run_db_child(DB_CHILD);
}

/// 子の入口（メモリ版）。
#[test]
#[ignore = "child entry: spawned by the parent test"]
fn minimal_host_drain_memory_child() {
    run_memory_child(MEMORY_CHILD);
}

fn memory_child() -> HostProc {
    HostProc::start_memory(MEMORY_CHILD).expect("ready")
}

#[test]
fn later_request_is_answered_while_an_earlier_flow_is_in_progress() {
    let mut child = memory_child();
    let parked = child.send(&Value::new().park()).expect("send");
    assert_eq!(child.call(&Value::new().insert()), Some(Reply::Ok));
    assert!(child.no_reply_yet(parked));
    assert_eq!(child.call(&Op::FlowRelease), Some(Reply::Ok));
    assert_eq!(child.recv_for(parked), Some(Reply::Ok));
    assert_clean_exit(&mut child);
}

#[test]
fn stop_waits_for_the_flow_in_progress_and_refuses_new_ones() {
    let mut child = memory_child();
    let parked = child.send(&Value::new().park()).expect("send");
    let stop = child.send(&Op::stop()).expect("send");
    // 後の行の拒否が届いた時点で、停止の行は処理済み。
    assert_eq!(child.call(&Value::new().insert()), Some(Reply::Refused));
    assert!(child.no_reply_yet(parked));
    assert!(child.no_reply_yet(stop));
    assert_eq!(child.call(&Op::FlowRelease), Some(Reply::Ok));
    assert_eq!(child.recv_for(stop), Some(Reply::Ok));
    assert_eq!(child.recv_for(parked), Some(Reply::Ok));
    let at = |n| child.arrival_order().iter().position(|got| *got == n);
    assert!(at(parked) < at(stop), "stop answered before the flow");
    assert_clean_exit(&mut child);
}

#[test]
fn stop_that_runs_out_of_time_leaves_the_flow_unknown_and_exits_nonzero() {
    let mut child = memory_child();
    let parked = child.send(&Value::new().park()).expect("send");
    let stop = child.send(&Op::HostStop { limit_ms: 50 }).expect("send");
    assert_eq!(child.recv_for(stop), Some(Reply::TimedOut));
    let exit = child.finish().expect("child exits");
    assert_eq!((exit.code, exit.signal), (Some(101), None), "child exit");
    assert_eq!(child.recv_for(parked), None);
}

#[test]
fn closing_stdin_without_a_stop_line_finishes_accepted_flows() {
    let mut child = memory_child();
    let parked = child.send(&Value::new().park()).expect("send");
    let release = child.send(&Op::FlowRelease).expect("send");
    assert_clean_exit(&mut child);
    assert_eq!(child.recv_for(release), Some(Reply::Ok));
    assert_eq!(child.recv_for(parked), Some(Reply::Ok));
}

// ---------------------------------------------------------------- DB を使う試験

/// 発行の途中（記録の表の前）で子を待たせるロックと、その待ちの数え。
fn record_table(route: Route) -> (&'static str, &'static str) {
    match route {
        Route::Exchange => (
            "LOCK TABLE auth_code_change_records IN ACCESS EXCLUSIVE MODE",
            concat!(
                "SELECT count(*) FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid ",
                "WHERE l.locktype = 'relation' AND l.relation = 'auth_code_change_records'::regclass ",
                "AND NOT l.granted AND a.application_name = $1 AND a.datname = current_database()",
            ),
        ),
        Route::Rotate => (
            "LOCK TABLE refresh_change_records IN ACCESS EXCLUSIVE MODE",
            concat!(
                "SELECT count(*) FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid ",
                "WHERE l.locktype = 'relation' AND l.relation = 'refresh_change_records'::regclass ",
                "AND NOT l.granted AND a.application_name = $1 AND a.datname = current_database()",
            ),
        ),
    }
}

fn issue(route: Route, seed: &Value) -> Op {
    match route {
        Route::Exchange => seed.exchange(),
        Route::Rotate => seed.rotate(),
    }
}

/// この入力の発行の数え（交換は記録・refresh・access、回転は記録・refresh）。
fn counts(db: &Db, route: Route, seed: &Value) -> Vec<i64> {
    let seed = seed.0.expose();
    db.rt.block_on(async {
        match route {
            Route::Exchange => {
                let code = sha256(&derive(seed, "code"));
                let (a, b, c) = exchange_session_counts(&db.pool, &code).await;
                vec![a, b, c]
            }
            Route::Rotate => {
                let current = sha256(&derive(seed, "cur"));
                let (a, b) = rotate_lineage_counts(&db.pool, &current).await;
                vec![a, b]
            }
        }
    })
}

fn once(route: Route) -> Vec<i64> {
    match route {
        Route::Exchange => vec![1, 1, 1],
        Route::Rotate => vec![1, 1],
    }
}

fn assert_no_double(db: &Db, route: Route) {
    let none = db.rt.block_on(async {
        match route {
            Route::Exchange => exchange_double_sessions(&db.pool).await == (0, 0, 0),
            Route::Rotate => rotate_double_lineages(&db.pool).await == (0, 0),
        }
    });
    assert!(none, "double issuance");
}

fn prepare_all(db: &Db, route: Route, seeds: &[Value]) {
    for seed in seeds {
        db.rt.block_on(prepare(&db.pool, route, seed.0.expose()));
    }
}

/// 発行の途中の 3 件を待ってから止まり、起動し直した子で二重の発行と取りこぼしが無いことを確かめる。
fn drain_then_restart(route: Route) {
    let db = Db::start();
    let (lock_sql, waiting_sql) = record_table(route);
    let mut succeeded = 0;
    for trial in 0..TRIALS {
        let mut first = db.child(DB_CHILD);
        let seeds: Vec<Value> = (0..4).map(|_| Value::new()).collect();
        prepare_all(&db, route, &seeds);
        let (held, late) = (&seeds[..3], &seeds[3]);

        let lock = db.lock(lock_sql);
        let sent: Vec<u32> = held
            .iter()
            .map(|s| first.send(&issue(route, s)).expect("send"))
            .collect();
        db.wait_count(waiting_sql, 3);
        let stop = first.send(&Op::stop()).expect("send");
        assert_eq!(first.call(&issue(route, late)), Some(Reply::Refused));
        assert!(sent.iter().all(|n| first.no_reply_yet(*n)), "early reply");
        assert!(first.no_reply_yet(stop), "stopped while in progress");

        db.release(lock);
        assert_eq!(first.recv_for(stop), Some(Reply::Ok), "trial {trial}");
        for n in &sent {
            assert_eq!(first.recv_for(*n), Some(Reply::Ok), "trial {trial}");
        }
        assert_eq!(first.arrival_order().last(), Some(&stop), "trial {trial}");
        // stdin を閉じる前に、停止がプールを閉じている。
        db.wait_child_gone();
        assert_clean_exit(&mut first);

        // 再送は再利用の検知で失効を起こすので、数えは再送の前に行う。
        for seed in held {
            assert_eq!(counts(&db, route, seed), once(route), "trial {trial}: lost");
            succeeded += 1;
        }
        assert!(counts(&db, route, late).iter().all(|n| *n == 0));

        let mut second = db.child(DB_CHILD);
        assert_eq!(second.call(&issue(route, late)), Some(Reply::Ok));
        for seed in held {
            assert_eq!(second.call(&issue(route, seed)), Some(Reply::Rejected));
        }
        assert_clean_exit(&mut second);
        db.wait_child_gone();
        assert_no_double(&db, route);
    }
    assert_eq!(succeeded, 3 * TRIALS);
    db.stop();
}

#[test]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
fn drained_exchange_is_neither_lost_nor_issued_twice_after_restart() {
    drain_then_restart(Route::Exchange);
}

#[test]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
fn drained_rotation_is_neither_lost_nor_issued_twice_after_restart() {
    drain_then_restart(Route::Rotate);
}

/// 接続を 2 回取る操作（認証と失効）の途中で止めても、プールは操作の後に閉じる。
#[test]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
fn pool_is_closed_only_after_the_flow_in_progress() {
    let db = Db::start();
    let session = Value::new();
    let mut child = db.child(DB_CHILD);
    assert_eq!(child.call(&session.insert()), Some(Reply::Ok));

    let lock = db.lock("LOCK TABLE auth_sessions IN ACCESS EXCLUSIVE MODE");
    let revoke = child.send(&session.revoke()).expect("send");
    db.wait_count(
        concat!(
            "SELECT count(*) FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid ",
            "WHERE l.locktype = 'relation' AND l.relation = 'auth_sessions'::regclass ",
            "AND NOT l.granted AND a.application_name = $1 AND a.datname = current_database()",
        ),
        1,
    );
    let stop = child.send(&Op::stop()).expect("send");
    assert_eq!(child.call(&session.authenticate()), Some(Reply::Refused));
    db.release(lock);
    assert_eq!(child.recv_for(revoke), Some(Reply::Ok));
    assert_eq!(child.recv_for(stop), Some(Reply::Ok));
    db.wait_child_gone();
    assert_clean_exit(&mut child);
    db.stop();
}

/// 打ち切った操作は不明として扱い、再送しても発行は 1 件になる。
#[test]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
fn abandoned_exchange_is_unknown_and_resend_issues_at_most_once() {
    let route = Route::Exchange;
    let db = Db::start();
    let (lock_sql, waiting_sql) = record_table(route);
    let mut first = db.child(DB_CHILD);
    let seed = [Value::new()];
    prepare_all(&db, route, &seed);

    let lock = db.lock(lock_sql);
    let sent = first.send(&issue(route, &seed[0])).expect("send");
    db.wait_count(waiting_sql, 1);
    let stop = first.send(&Op::HostStop { limit_ms: 100 }).expect("send");
    assert_eq!(first.recv_for(stop), Some(Reply::TimedOut));
    let exit = first.finish().expect("child exits");
    assert_eq!((exit.code, exit.signal), (Some(101), None), "child exit");
    let (mut success, mut unknown) = (0, 0);
    match first.recv_for(sent) {
        Some(Reply::Ok) => success += 1,
        _ => unknown += 1,
    }
    assert_eq!((success, unknown), (0, 1));
    db.release(lock);
    db.wait_child_gone();

    let mut second = db.child(DB_CHILD);
    let resent = second.call(&issue(route, &seed[0]));
    assert!(matches!(resent, Some(Reply::Ok | Reply::Rejected)));
    assert_clean_exit(&mut second);
    assert_eq!(counts(&db, route, &seed[0]), once(route));
    assert_no_double(&db, route);
    db.stop();
}

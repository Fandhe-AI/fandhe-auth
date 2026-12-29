//! 最小の組込み先を子プロセスで動かし、停止と再起動の後に DB の状態から続けられることの確かめ（TASK-716・#7890）。
//!
//! - 停止は命令の行。途中で止める試験は `InstanceFaultHandle` の `SIGTERM`・`SIGKILL` で、子に handler は無く既定の終了になる。
//! - 途中で止める位置は、親が表のロックを持って決める。本番の経路に切り替えの口を作らない（`DPOL-30`〜`DPOL-32`）。
//! - DB を使う試験は `#[ignore]`（`make it-db`）。メモリ版の試験は Docker なしで流れる。
//! - 値は実行時に作り、失敗の表示に値・接続情報を出さない（`SECR-23`）。
//! - 範囲外: 本物の `SIGTERM` の受け取り・HTTP の受付。進行中の流れを待つ停止は `minimal_host_drain_pg.rs`。
//!   結果は〔仮想〕〔モック〕で、`LIB-4`〜`LIB-7`・`AVLB-33` の確定に数えない（`ACPT-7`）。
#![cfg(unix)]

mod common;

use std::time::{Instant, SystemTime};

use common::issuance_stop_run::StopSignal;
use common::minimal_host_db::{Db, Value, assert_clean_exit};
use common::minimal_host_proc::{HostProc, WAIT, run_db_child, run_memory_child};
use common::minimal_host_wire::{Op, REQ, Reply, parse_request};
use common::outbox_proc::hex;
use fandhe_auth_it_harness::UtcTimestamp;
use fandhe_auth_it_harness::fault::FaultTimeline;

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

#[test]
fn request_lines_outside_the_fixed_form_are_rejected() {
    let v = hex(b"value");
    for line in [
        format!("{REQ}1 host.stop 0"),
        format!("{REQ}2 host.stop 30000\n"),
        format!("{REQ}999999999 session.insert {v} 1"),
        format!("{REQ}3 pending.resume {v} -5"),
        format!("{REQ}4 issue.exchange {v}"),
        format!("{REQ}5 issue.rotate {v}"),
        format!("{REQ}6 flow.park {v} 1"),
        format!("{REQ}7 flow.release"),
    ] {
        assert!(matches!(parse_request(&line), Some((_, Some(_)))));
    }
    // 番号が読めない行。
    for line in [
        String::new(),
        "1 host.stop 0".to_owned(),
        format!(" {REQ}1 host.stop 0"),
        format!("{REQ}host.stop 0"),
        format!("{REQ}0 flow.release"),
        format!("{REQ}01 flow.release"),
        format!("{REQ}+1 flow.release"),
        format!("{REQ}-1 flow.release"),
        format!("{REQ}1000000000 flow.release"),
    ] {
        assert!(parse_request(&line).is_none());
    }
    // 番号は読めるが操作が読めない行。
    for rest in [
        "host.stop".to_owned(),
        "host.stop 30001".to_owned(),
        "host.stop -1".to_owned(),
        "host.stop +1".to_owned(),
        "host.stop 0 extra".to_owned(),
        "host.stop; true".to_owned(),
        "host.restart".to_owned(),
        "flow.release extra".to_owned(),
        format!("session.delete {v} 1"),
        format!("session.insert {v}"),
        format!("session.insert {v} 1 2"),
        format!("session.insert  {v} 1"),
        format!("session.insert {v} now"),
        "session.insert zz 1".to_owned(),
        "session.insert +f 1".to_owned(),
        "session.insert abc 1".to_owned(),
        "session.insert $(id) 1".to_owned(),
        "issue.exchange".to_owned(),
        "issue.exchange zz".to_owned(),
        format!("issue.rotate {v} 1"),
    ] {
        let line = format!("{REQ}1 {rest}");
        assert!(matches!(parse_request(&line), Some((1, None))));
    }
}

#[test]
fn child_answers_bad_and_keeps_serving() {
    let mut child = HostProc::start_memory(MEMORY_CHILD).expect("ready");
    for line in ["garbage\n", "mh-req host.stop | true\n", "\n"] {
        assert!(child.send_line(line));
        assert_eq!(child.recv_unnumbered(), Some(Reply::Bad));
    }
    let session = Value::new();
    assert_eq!(child.call(&session.insert()), Some(Reply::Ok));
    assert_eq!(child.call(&session.authenticate()), Some(Reply::Found));
    assert_clean_exit(&mut child);
}

#[test]
fn child_rejects_numbers_that_do_not_increase() {
    let mut child = HostProc::start_memory(MEMORY_CHILD).expect("ready");
    for (line, want) in [
        ("mh-req 5 nothing\n", (Some(5), Reply::Bad)),
        ("mh-req 5 flow.release\n", (None, Reply::Bad)),
        ("mh-req 4 flow.release\n", (None, Reply::Bad)),
        ("mh-req 06 flow.release\n", (None, Reply::Bad)),
        ("mh-req 6 flow.release\n", (Some(6), Reply::Ok)),
    ] {
        assert!(child.send_line(line));
        assert_eq!(child.recv_raw(), Some(want));
    }
    assert_clean_exit(&mut child);
}

#[test]
fn stopped_host_refuses_operations_and_exits_when_stdin_closes() {
    let mut child = HostProc::start_memory(MEMORY_CHILD).expect("ready");
    assert_eq!(child.call(&Op::stop()), Some(Reply::Ok));
    let (session, pending) = (Value::new(), Value::new());
    for op in [
        session.insert(),
        session.authenticate(),
        session.revoke(),
        pending.hold(),
        pending.find(),
        pending.resume(),
        session.exchange(),
        session.rotate(),
        session.park(),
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
    assert_eq!(child.recv_unnumbered(), None);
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

#[test]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
fn restarted_host_continues_from_the_database_state() {
    let db = Db::start();
    let (session, pending) = (Value::new(), Value::new());

    let mut first = db.child(DB_CHILD);
    assert_eq!(first.call(&session.insert()), Some(Reply::Ok));
    assert_eq!(first.call(&pending.hold()), Some(Reply::Ok));
    assert_eq!(first.call(&Op::stop()), Some(Reply::Ok));
    assert_eq!(first.call(&session.authenticate()), Some(Reply::Refused));
    assert_clean_exit(&mut first);
    db.wait_child_gone();

    let mut second = db.child(DB_CHILD);
    assert_eq!(second.call(&session.authenticate()), Some(Reply::Found));
    assert_eq!(second.call(&pending.find()), Some(Reply::Found));
    assert_eq!(second.call(&pending.resume()), Some(Reply::Found));
    assert_eq!(second.call(&pending.resume()), Some(Reply::None));
    assert_eq!(second.call(&Value::new().authenticate()), Some(Reply::None));
    assert_eq!(second.call(&session.revoke()), Some(Reply::Ok));
    assert_eq!(second.call(&Op::stop()), Some(Reply::Ok));
    assert_clean_exit(&mut second);
    db.wait_child_gone();

    let mut third = db.child(DB_CHILD);
    assert_eq!(third.call(&session.authenticate()), Some(Reply::None));
    assert_clean_exit(&mut third);
    db.stop();
}

/// 保留の書き込みの途中で子へ signal を送り、新しい子で続ける。
fn stop_during_hold_then_continue(signal: StopSignal) {
    let db = Db::start();
    let (session, pending) = (Value::new(), Value::new());

    let mut first = db.child(DB_CHILD);
    assert_eq!(first.call(&session.insert()), Some(Reply::Ok));
    // 保留の挿入を表のロックで止める。COMMIT が送られる前なので、子が消えれば巻き戻る。
    let mut lock = db.rt.block_on(db.pool.begin()).expect("begin");
    db.rt
        .block_on(
            sqlx::query("LOCK TABLE pending_authz_requests IN ACCESS EXCLUSIVE MODE")
                .execute(&mut *lock),
        )
        .expect("lock");
    let held = first.send(&pending.hold()).expect("send");
    db.wait_count(
        concat!(
            "SELECT count(*) FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid ",
            "WHERE l.locktype = 'relation' AND l.relation = 'pending_authz_requests'::regclass ",
            "AND NOT l.granted AND a.application_name = $1 AND a.datname = current_database()",
        ),
        1,
    );
    assert!(first.no_reply_yet(held), "reply before the stop");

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
    assert_eq!(first.recv_for(held), None, "reply after the stop");
    db.rt.block_on(lock.rollback()).expect("release");
    db.wait_child_gone();

    let mut second = db.child(DB_CHILD);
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

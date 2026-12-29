//! 止めては起動し直す試行の後の outbox の取りこぼしと停止後の未完了を確かめる（TASK-555 8/10。AVLB-33・AUDB-22）。
//!
//! 子は `outbox_restart_child`。SIGTERM と SIGKILL を交互に止め、その都度新しい子を起動し直す。最後の子が残りを回収する。
//! 取りこぼし = 投入した `jti` のうち、どの子の送出にも現れないもの。停止後の未完了 = 最後の回収の後の未完了の行と、取り直しでまだ貸せる件数。
//! 重複の送出は少なくとも 1 回の配送なので記録だけで合否に入れない。規模・回数・期限は試験の条件で要件の値ではない（AUDB-23）。
//! 同じ事象が 2 回届きうるので、受け手は `jti` で冪等に扱う前提で、重複は受け手で 1 件に重なる（AVLB-33）。
//! 子に signal の handler は無く、SIGTERM は DB から見て SIGKILL と同じ。
//! 合図の受け取りは作らない。outbox の送出の途中を待つ停止は `TODO(#7880)`。
//! 参照実装での合格は `AVLB-33` の確定にも組込み先の合格にも数えない（ACPT-7）。出力・失敗の文言は件数だけ（SECR-23〜27）。
#![cfg(unix)]

mod common;

use std::collections::HashSet;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use common::outbox_proc::{
    OUTBOX_CHILD_APP, SENDERS, Store, WAIT_LIMIT, connect_options, held_by, open_count, pause,
    probe_leftover, run_outbox_sender_child, spawn_sender_process, wait_for,
};
use fandhe_auth_adapter_pg::{PgRevocationStore, install_revocation_schema};
use fandhe_auth_core::db_contract::OutboxJti;
use fandhe_auth_db_tests::contract::revocation::{
    OutboxSenderOutcome, seed_outbox_notices, tally_outbox_sends_after_kill,
};
use fandhe_auth_it_harness::fault::FaultTimeline;
use fandhe_auth_it_harness::record::UtcTimestamp;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;

/// 子の試験名。argv にこの名前があるときだけ子として動く。
const CHILD_NAME: &str = "outbox_restart_child";
/// 投入する事象の件数（試験の値）。
const SEEDED: usize = 1_000;
/// 止める回数の組（SIGTERM と SIGKILL を交互に、各この回数。試験の値）。
const STOPS_EACH: usize = 50;
/// 貸出の期限（試験の値。AUDB-23）。止まった側の貸出が、止める前に取り直されない長さにする。
const LEASE_MS: u32 = 2_000;
/// 試行ごとに各送信者が完了してから止まるまでの件数。1 試行で完了 8 件・貸出のまま止まる行 8 件になり、
/// 100 試行の完了は 800 件で、最後の回収の時点で約 200 件が残る。
const PARK_AFTER: usize = 1;
/// 子の接続が消えるのを待つ上限。
const GONE_LIMIT: Duration = Duration::from_secs(30);
/// 投入の印（試験ごとに DB が別）。
const SEED_TAG: u8 = 0xB8;
/// 陰性対照 (ii) の投入の印。
const NEG_TAG: u8 = 0xBA;

/// 子の入口。親が引数付きで起動し直したときだけ動く（本体は `common::outbox_proc`）。
#[test]
#[ignore = "child entry: spawned by the parent test"]
fn outbox_restart_child() {
    run_outbox_sender_child(CHILD_NAME);
}

/// 子の接続が全て消えるまで待つ。`GONE_LIMIT` で消えなければ false。
async fn backends_gone(pool: &PgPool) -> bool {
    let start = Instant::now();
    loop {
        let n: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity WHERE application_name = $1 AND datname = current_database()",
        )
        .bind(OUTBOX_CHILD_APP)
        .fetch_one(pool)
        .await
        .expect("backend count");
        if n == 0 {
            return true;
        }
        if start.elapsed() >= GONE_LIMIT {
            return false;
        }
        pause(10).await;
    }
}

/// 止めた子の送出の記録と、止めた時点の貸出の行。
struct Stopped {
    sent: Vec<OutboxJti>,
    truncated: usize,
    held: Vec<OutboxJti>,
}

/// 子を 1 つ起動し、全送信者が貸出のまま止まるのを待ち、`term` なら SIGTERM、でなければ SIGKILL で止める。
async fn run_one_trial(
    pool: &PgPool,
    ep: &fandhe_auth_it_harness::DatabaseEndpoint,
    trial: usize,
    term: bool,
) -> Stopped {
    let proc_no = u8::try_from(0x10 + trial).expect("proc no");
    let mut child = spawn_sender_process(ep, CHILD_NAME, proc_no, PARK_AFTER, LEASE_MS);
    let start = Instant::now();
    let held = loop {
        let (ready, parked) = {
            let st = child.state.lock().expect("state");
            (st.ready, st.parked)
        };
        if ready && parked == SENDERS {
            break held_by(pool, proc_no).await;
        }
        assert!(start.elapsed() < WAIT_LIMIT, "timeout: parked");
        pause(5).await;
    };
    assert!(!held.is_empty(), "no leased open notice before stop");

    let mut tl = FaultTimeline::start(Instant::now(), SystemTime::now()).expect("timeline");
    let want = if term {
        child.handle.sigterm(&mut tl).expect("sigterm");
        15
    } else {
        child.handle.sigkill(&mut tl).expect("sigkill");
        9
    };
    let exit = child
        .handle
        .wait_exit(Duration::from_secs(30))
        .expect("child exits");
    assert_eq!((exit.signal, exit.code), (Some(want), None), "stop signal");
    assert!(backends_gone(pool).await, "child connections remain");
    // 止めた時点の貸出の行は、取り直されるまで未完了のまま残る。
    assert_eq!(
        held_by(pool, proc_no).await.len(),
        held.len(),
        "held after stop"
    );
    child.join_reader();
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let record = tl
        .finish(UtcTimestamp::from_unix_seconds(secs))
        .map_err(|_| "finish")
        .expect("timeline finish");
    assert_eq!(record.events().len(), 1, "one injection");
    let st = child.state.lock().expect("state");
    Stopped {
        sent: st.sent.clone(),
        truncated: st.truncated,
        held,
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn outbox_stop_restart_leaves_no_loss_and_no_open_notice() {
    let db = Database::new(DatabaseConfig::new());
    let handle = db.endpoint_handle();
    let running = Harness::start(HarnessConfig::new().with(Box::new(db))).expect("harness starts");
    let ep = handle.get().expect("endpoint");
    let pool = PgPoolOptions::new()
        .max_connections(10)
        .connect_with(connect_options(
            &ep.host,
            ep.port,
            &ep.user,
            &ep.dbname,
            &ep.password,
        ))
        .await
        .expect("connect");
    install_revocation_schema(&pool).await.expect("schema");
    let store = Store(PgRevocationStore::new(pool.clone()));

    let seeded = seed_outbox_notices(&store, SEED_TAG, SEEDED)
        .await
        .expect("seed");

    // 止めては起動し直す。SIGTERM（偶数）と SIGKILL（奇数）を交互に。
    let (mut stops_term, mut stops_kill) = (0usize, 0usize);
    let mut stopped = Vec::new();
    for trial in 0..STOPS_EACH * 2 {
        let term = trial % 2 == 0;
        stopped.push(run_one_trial(&pool, &ep, trial, term).await);
        if term {
            stops_term += 1;
        } else {
            stops_kill += 1;
        }
    }

    // 最後の起動し直し: 残りを全て回収する。
    let mut last = spawn_sender_process(&ep, CHILD_NAME, 0xFE, 0, LEASE_MS);
    wait_for("drain", || async { open_count(&pool).await == 0 }).await;
    let (last_sent, outcome, last_truncated) = last.stop_and_finish();
    let open_at_end = open_count(&pool).await;
    let leftover = probe_leftover(&store, LEASE_MS).await;

    // 止めた時点の貸出の行のうち、その停止より後に起動した子の送出に現れた件数。
    let mut later: HashSet<OutboxJti> = last_sent.iter().cloned().collect();
    let (mut held_at_stops, mut held_recovered) = (0usize, 0usize);
    for s in stopped.iter().rev() {
        held_at_stops += s.held.len();
        held_recovered += s.held.iter().filter(|j| later.contains(*j)).count();
        later.extend(s.sent.iter().cloned());
    }
    let all_stopped: Vec<OutboxJti> = stopped.iter().flat_map(|s| s.sent.clone()).collect();
    let truncated = stopped.iter().map(|s| s.truncated).sum::<usize>() + last_truncated;
    let tally = tally_outbox_sends_after_kill(
        &seeded,
        &all_stopped,
        &last_sent,
        &[],
        &outcome,
        leftover,
        truncated,
    );
    eprintln!(
        "outbox stop-restart tally: {tally:?} stops_term={stops_term} stops_kill={stops_kill} held_at_stops={held_at_stops} held_recovered={held_recovered} open_at_end={open_at_end}"
    );

    assert_eq!((stops_term, stops_kill), (STOPS_EACH, STOPS_EACH));
    assert_eq!(tally.seeded(), SEEDED);
    assert_eq!(tally.missing(), 0, "missing");
    assert_eq!(tally.unexpected(), 0, "unexpected");
    assert_eq!(tally.distinct(), tally.seeded(), "distinct");
    assert!(held_at_stops >= STOPS_EACH * 2, "held at stops");
    assert_eq!(held_recovered, held_at_stops, "held recovered");
    assert_eq!(open_at_end, 0, "open at end");
    assert_eq!(tally.leftover(), 0, "leftover");
    assert_eq!(
        (
            outcome.errors(),
            outcome.complete_false(),
            outcome.over_limit()
        ),
        (0, 0, 0),
        "drain outcome"
    );

    // 陰性対照 (i): 投入していない `jti` を足した seeded では、取りこぼしが 1 になる。
    let mut extra = seeded.clone();
    extra.push(OutboxJti::new(vec![NEG_TAG, 0xFF]).expect("jti"));
    let neg = tally_outbox_sends_after_kill(
        &extra,
        &all_stopped,
        &last_sent,
        &[],
        &OutboxSenderOutcome::default(),
        0,
        0,
    );
    assert_eq!(neg.missing(), 1, "negative control: missing");

    // 陰性対照 (ii): 送信者を動かさずに 1 件投入すると、未完了と取り直しで貸せる件数が 1 になる。
    seed_outbox_notices(&store, NEG_TAG, 1).await.expect("seed");
    assert_eq!(open_count(&pool).await, 1, "negative control: open");
    assert_eq!(
        probe_leftover(&store, LEASE_MS).await,
        1,
        "negative control: leftover"
    );
    sqlx::query("DELETE FROM outbox_notices WHERE completed_at_ms IS NULL")
        .execute(&pool)
        .await
        .expect("cleanup");
    assert_eq!(open_count(&pool).await, 0);

    pool.close().await;
    running.stop().expect("stops");
}

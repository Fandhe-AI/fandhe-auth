//! SIGKILL からの回復を PostgreSQL 参照実装と子プロセスで確かめる（TASK-599 5/8。ADB-14・AUDB-22）。Docker が要るので `#[ignore]`。
//!
//! 子プロセスは、この試験のバイナリを引数付きで起動し直したもの（`outbox_sender_child`）。接続先は stdin の 1 行で渡し、
//! argv・環境変数に置かない（SECR-6）。役割を環境変数・feature で切り替えない（DPOL-30〜32）。
//! 子の入口は argv に自分の名前があるときだけ動き、`make it-db` の `--ignored` の全件の流しでは何もしない。
//! 規模・期限・止まるまでの件数は試験の値で要件の値ではない（AUDB-23）。(3) で回復時間の最大値を測る（#790）。
//! 期限以下かは記録だけで合否に入れない（判定は人。ACPT-7）。
//! 参照実装での合格は `AUDB-22` の確定にも組込み先の合格にも数えない（ACPT-7）。出力・失敗の文言は件数だけ（SECR-23〜27）。
#![cfg(unix)]

mod common;

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use common::outbox_proc::{
    NOTICES, SENDERS, Store, WAIT_LIMIT, connect_options, held_by, open_count, pause,
    probe_leftover, run_outbox_sender_child, sender_ids, spawn_gated_sender_process,
    spawn_sender_process, wait_for, wall_ms,
};
use fandhe_auth_adapter_pg::{PgRevocationStore, install_revocation_schema};
use fandhe_auth_core::db_contract::OutboxJti;
use fandhe_auth_db_tests::contract::revocation::{
    OutboxKillTally, seed_outbox_notices, tally_outbox_sends_after_kill,
};
use fandhe_auth_it_harness::fault::FaultTimeline;
use fandhe_auth_it_harness::record::UtcTimestamp;
use fandhe_auth_it_harness::{Database, DatabaseConfig, DatabaseEndpoint, Harness, HarnessConfig};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;

/// 子の試験名。argv にこの名前があるときだけ子として動く。
const CHILD_NAME: &str = "outbox_sender_child";

/// 貸出の期限（試験の値。AUDB-23）。止める前の待ちが遅い CI で延びても、生き残り側が
/// 止める側の貸出を SIGKILL の前に取り直さない長さにする。
const LEASE_MS: u32 = 20_000;
/// 止められる側の送信者が、完了まで送ってから止まるまでの件数（試験の値）。
const PARK_AFTER: usize = 100;
/// 止める条件の、送出の合計の下限（規模の途中で止める。試験の値）。
const KILL_AFTER_SENT: usize = 2_000;
/// 回復時間の測定（(3)）の値。どれも試験の値で要件の値ではない（AUDB-23）。
const RECOVERY_LEASES_MS: [u32; 3] = [2_000, 5_000, 10_000];
const RECOVERY_ROUNDS: usize = 2;
const RECOVERY_NOTICES: usize = 4_000;
/// 再送が期限より前かの判定の許容。子と親は同じ計算機の壁時計を使う前提で、ms への切り捨ての分だけ持つ。
const CLOCK_TOLERANCE_MS: i64 = 5;

/// 子の入口。親が引数付きで起動し直したときだけ動く（本体は `common::outbox_proc`）。
#[test]
#[ignore = "child entry: spawned by the parent test"]
fn outbox_sender_child() {
    run_outbox_sender_child(CHILD_NAME);
}

/// 強制終了なし: 2 つの子プロセス × 8 送信者で流し、重複 0・取りこぼし 0 を確かめる。
async fn run_without_kill(pool: &PgPool, store: &Store, ep: &DatabaseEndpoint) -> OutboxKillTally {
    let seeded = seed_outbox_notices(store, 0xB4, NOTICES)
        .await
        .expect("seed");
    let mut a = spawn_sender_process(ep, CHILD_NAME, 0, 0, LEASE_MS);
    let mut b = spawn_sender_process(ep, CHILD_NAME, 1, 0, LEASE_MS);
    wait_for("drain", || async { open_count(pool).await == 0 }).await;
    let (sa, oa, ta) = a.stop_and_finish();
    let (sb, mut ob, tb) = b.stop_and_finish();
    ob.merge(&oa);
    let leftover = probe_leftover(store, LEASE_MS).await;
    tally_outbox_sends_after_kill(&seeded, &sa, &sb, &[], &ob, leftover, ta + tb)
}

/// SIGKILL あり: 止める側を貸出を持つ未完了の行を作ってから SIGKILL し、生き残り側の回復を確かめる。
async fn run_with_sigkill(pool: &PgPool, store: &Store, ep: &DatabaseEndpoint) -> OutboxKillTally {
    let seeded = seed_outbox_notices(store, 0xB5, NOTICES)
        .await
        .expect("seed");
    let mut survivor = spawn_sender_process(ep, CHILD_NAME, 0, 0, LEASE_MS);
    let mut victim = spawn_sender_process(ep, CHILD_NAME, 1, PARK_AFTER, LEASE_MS);

    // 止める前の状態: 8 本が止まり、貸出を持つ未完了の行があり、送出が規模の途中まで進んでいる。
    let start = Instant::now();
    let held = loop {
        let parked = victim.state.lock().expect("state").parked;
        let total_sent = victim.sent_len() + survivor.sent_len();
        if parked == SENDERS {
            let held = held_by(pool, 1).await;
            assert!(!held.is_empty(), "no leased open notice before kill");
            if total_sent >= KILL_AFTER_SENT {
                break held;
            }
        }
        assert!(start.elapsed() < WAIT_LIMIT, "timeout: pre-kill state");
        pause(20).await;
    };

    let mut tl = FaultTimeline::start(Instant::now(), SystemTime::now()).expect("timeline");
    victim.handle.sigkill(&mut tl).expect("sigkill");
    let exit = victim
        .handle
        .wait_exit(Duration::from_secs(30))
        .expect("victim exits");
    assert_eq!(
        (exit.signal, exit.code),
        (Some(9), None),
        "victim killed by SIGKILL"
    );
    // 期限が切れる前に、貸出を持つ未完了の行が残っていることを読み直す。
    assert_eq!(held_by(pool, 1).await.len(), held.len(), "held after kill");
    victim.join_reader();

    wait_for("recovery", || async { open_count(pool).await == 0 }).await;
    let (survivor_sent, outcome, truncated_s) = survivor.stop_and_finish();
    let (victim_sent, truncated_v) = {
        let st = victim.state.lock().expect("state");
        (st.sent.clone(), st.truncated)
    };
    let leftover = probe_leftover(store, LEASE_MS).await;

    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let record = tl
        .finish(UtcTimestamp::from_unix_seconds(secs))
        .map_err(|_| "finish")
        .expect("timeline finish");
    assert_eq!(record.events().len(), 1, "one injection");

    tally_outbox_sends_after_kill(
        &seeded,
        &victim_sent,
        &survivor_sent,
        &held,
        &outcome,
        leftover,
        truncated_s + truncated_v,
    )
}

/// 回復時間の 1 回分の測定結果（件数と ms だけ。`jti` は持たない。SECR-23〜27）。
struct RecoverySample {
    held: usize,
    max_after_kill_ms: u64,
    max_after_expiry_ms: i64,
    min_held_age_ms: i64,
    within_lease: bool,
}

fn to_ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// 指定した送信者が貸出を持つ未完了の行の `jti` と、貸出の期限（壁時計の ms）。
async fn held_with_expiry(pool: &PgPool, proc_no: u8) -> Vec<(OutboxJti, i64)> {
    let rows: Vec<(Vec<u8>, i64)> = sqlx::query_as(
        "SELECT jti, lease_expires_at_ms FROM outbox_notices WHERE leased_by = ANY($1) AND completed_at_ms IS NULL",
    )
    .bind(sender_ids(proc_no))
    .fetch_all(pool)
    .await
    .expect("held with expiry");
    rows.into_iter()
        .filter_map(|(j, e)| OutboxJti::new(j).map(|j| (j, e)))
        .collect()
}

/// SIGKILL から、止めた側の貸出の行が生き残り側の送出に現れるまでの時間を測る（AUDB-23）。
/// 始点は `FaultTimeline` の事象の時刻、終点は親が `sent` の行を受け取った時刻。
/// 長めに出る測り方で、kill の時機は調整しない。期限以下かは記録だけで合否に入れない（ACPT-7）。
/// 測定が無効（標本 0・kill 前の取り直し・SIGKILL でない終了など）か、期限より前の再送（AUDB-22 の違反）のときに panic する。
async fn run_recovery_measurement(
    pool: &PgPool,
    store: &Store,
    ep: &DatabaseEndpoint,
    lease_ms: u32,
) -> RecoverySample {
    sqlx::query("DELETE FROM outbox_notices")
        .execute(pool)
        .await
        .expect("reset");
    let mut survivor = spawn_gated_sender_process(ep, CHILD_NAME, 2, 0, lease_ms);
    let mut victim = spawn_gated_sender_process(ep, CHILD_NAME, 3, 1, lease_ms);
    // 子は合図まで貸出を取らない。投入にかかる時間で止める側の貸出が切れないように、投入を終えてから
    // 止める側を始め、止まってから生き残り側を始める（起動と接続はここで済ませる）。
    let start = Instant::now();
    while !(survivor.state.lock().expect("state").ready
        && victim.state.lock().expect("state").ready)
    {
        assert!(start.elapsed() < WAIT_LIMIT, "timeout: children ready");
        pause(20).await;
    }
    let seeded = seed_outbox_notices(store, 0xB7, RECOVERY_NOTICES)
        .await
        .expect("seed");
    victim.go();
    let start = Instant::now();
    loop {
        if victim.state.lock().expect("state").parked == SENDERS {
            break;
        }
        assert!(start.elapsed() < WAIT_LIMIT, "timeout: pre-kill state");
        pause(20).await;
    }
    survivor.go();
    let held = held_with_expiry(pool, 3).await;
    assert!(!held.is_empty(), "no leased open notice before kill");
    assert_eq!(held.len(), SENDERS, "leased open notices before kill");

    let origin = Instant::now();
    let wall_at_origin = wall_ms();
    let mut tl = FaultTimeline::start(origin, SystemTime::now()).expect("timeline");
    assert!(
        held.iter().all(|(_, e)| *e > wall_at_origin),
        "lease expired before kill"
    );
    victim.handle.sigkill(&mut tl).expect("sigkill");
    let exit = victim
        .handle
        .wait_exit(Duration::from_secs(30))
        .expect("victim exits");
    assert_eq!(
        (exit.signal, exit.code),
        (Some(9), None),
        "victim killed by SIGKILL"
    );
    assert_eq!(
        held_with_expiry(pool, 3).await.len(),
        held.len(),
        "held after kill"
    );
    victim.join_reader();

    wait_for("recovery", || async { open_count(pool).await == 0 }).await;
    let (survivor_sent, outcome, truncated_s) = survivor.stop_and_finish();
    let first_sent: Vec<(OutboxJti, Instant)> = {
        let st = survivor.state.lock().expect("state");
        st.sent
            .iter()
            .cloned()
            .zip(st.sent_at.iter().copied())
            .collect()
    };
    let (victim_sent, truncated_v) = {
        let st = victim.state.lock().expect("state");
        (st.sent.clone(), st.truncated)
    };
    let leftover = probe_leftover(store, lease_ms).await;

    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let record = tl
        .finish(UtcTimestamp::from_unix_seconds(secs))
        .map_err(|_| "finish")
        .expect("timeline finish");
    assert_eq!(record.events().len(), 1, "one injection");
    let kill_off = Duration::from_millis(record.events()[0].offset_ms);
    let kill_at = origin + kill_off;
    let kill_wall = wall_at_origin.saturating_add(i64::try_from(kill_off.as_millis()).unwrap_or(0));

    let mut max_after_kill = 0u64;
    let mut max_after_expiry = i64::MIN;
    let mut min_age = i64::MAX;
    for (jti, expires) in &held {
        let at = first_sent
            .iter()
            .find(|(j, _)| j == jti)
            .map(|(_, t)| *t)
            .expect("held notice not re-sent by survivor");
        let after_kill = to_ms(at.saturating_duration_since(kill_at));
        max_after_kill = max_after_kill.max(after_kill);
        let since_kill = i64::try_from(after_kill).unwrap_or(i64::MAX);
        let after_expiry = kill_wall.saturating_add(since_kill) - expires;
        // 親の受け取りは送出より後なので、正しい実装では期限より前にならない（AUDB-22）。
        assert!(
            after_expiry >= -CLOCK_TOLERANCE_MS,
            "held notice re-sent before lease expiry: after_expiry_ms={after_expiry}"
        );
        max_after_expiry = max_after_expiry.max(after_expiry);
        min_age = min_age.min(kill_wall - (expires - i64::from(lease_ms)));
    }
    let tally = tally_outbox_sends_after_kill(
        &seeded,
        &victim_sent,
        &survivor_sent,
        &held.iter().map(|(j, _)| j.clone()).collect::<Vec<_>>(),
        &outcome,
        leftover,
        truncated_s + truncated_v,
    );
    assert!(tally.is_clean_after_kill(), "{tally:?}");
    RecoverySample {
        held: held.len(),
        max_after_kill_ms: max_after_kill,
        max_after_expiry_ms: max_after_expiry,
        min_held_age_ms: min_age,
        within_lease: max_after_kill <= u64::from(lease_ms),
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn outbox_recovers_from_sigkill_without_loss() {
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

    // (1) 強制終了なし。2 つの OS プロセス × 8 送信者（#787 が接続プールで代えた分）。
    let t0 = run_without_kill(&pool, &store, &ep).await;
    eprintln!("outbox os-process no-kill tally: {t0:?}");
    assert!(t0.is_clean_without_kill(), "{t0:?}");

    sqlx::query("DELETE FROM outbox_notices")
        .execute(&pool)
        .await
        .expect("reset");

    // (2) SIGKILL あり。重複の送出は at-least-once として記録だけにする。
    let t1 = run_with_sigkill(&pool, &store, &ep).await;
    eprintln!("outbox sigkill tally: {t1:?}");
    assert!(t1.is_clean_after_kill(), "{t1:?}");

    // (3) 回復時間の最大値（#790）。同じバイナリの別の試験にすると並列に走って計時が乱れるので、
    // (1)(2) の後に直列で流す。期限以下かは記録だけで、合否に入れない。
    for lease_ms in RECOVERY_LEASES_MS {
        let mut worst = 0u64;
        for round in 0..RECOVERY_ROUNDS {
            let r = run_recovery_measurement(&pool, &store, &ep, lease_ms).await;
            worst = worst.max(r.max_after_kill_ms);
            eprintln!(
                "outbox recovery lease_ms={lease_ms} round={round} held={} max_after_kill_ms={} max_after_expiry_ms={} min_held_age_ms={} within_lease={}",
                r.held,
                r.max_after_kill_ms,
                r.max_after_expiry_ms,
                r.min_held_age_ms,
                r.within_lease
            );
        }
        eprintln!(
            "outbox recovery summary lease_ms={lease_ms} max_after_kill_ms={worst} within_lease={}",
            worst <= u64::from(lease_ms)
        );
    }

    // 参照実装だけが持つ確認: 未完了の行が残らない。
    assert_eq!(open_count(&pool).await, 0);

    pool.close().await;
    running.stop().expect("stops");
}

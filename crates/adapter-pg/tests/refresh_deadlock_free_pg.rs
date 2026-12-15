//! 固定した回転が、同じ refresh の 64 並列の提示 × 既定の試行数でデッドロック（40P01）を起こさないことの確認
//! （AUDB-19・AUDB-33・ADB-11。TASK-595 6/8）。Docker が要るので `#[ignore]`（`make it-db`）。
//!
//! 契約は 40P01 を再試行可に畳むので、戻り値の失敗数では証明にならない。数えるのは `pg_stat_database.deadlocks` の増分。
//! 0 件が「数える道具が壊れていて 0」でないことを、直す前の形を同じ待ち方で流した対照が 1 件以上になることで示す。
//! 0 件にならないときは再実行で 0 にせず、実測のまま失敗にする（AUDB-6）。計測点は 7/8、R の値は人が決める（AUDB-33）。
//! 試行回数・待ちは試験の値で要件の値ではない（AUDB-23）。出力は件数と並列数だけ（SECR-23〜27）。
//! 参照実装での結果は `AUDB-19`・`AUDB-33` の確定にも組込み先の合格にも数えない（ACPT-7）。CI は it-db を流さない。

mod common;

use common::refresh::{PreFixShareLockStore, Store, deadlocks};
use fandhe_auth_adapter_pg::{PgTokenStore, install_token_schema};
use fandhe_auth_db_tests::contract::token::concurrent::{
    ConcurrentPresentConfig, Parallelism, present_and_judge_once, present_once,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::time::Duration;

const WAIT_LIMIT: Duration = Duration::from_secs(600);
const POOL: u32 = 70;
/// 対照の試行回数（試験の値）。
const CONTROL_TRIALS: u32 = 3;
/// 統計の安定を待つ読みの間隔と上限回数・安定とみなす連続回数（試験の値）。
const POLL: Duration = Duration::from_millis(500);
const POLL_MAX: u32 = 60;
const STABLE: u32 = 3;

fn options(ep: &fandhe_auth_it_harness::DatabaseEndpoint) -> PgConnectOptions {
    PgConnectOptions::new()
        .host(&ep.host)
        .port(ep.port)
        .username(&ep.user)
        .database(&ep.dbname)
        .password(ep.password.expose())
        .ssl_mode(PgSslMode::Require)
}

async fn pool(opts: &PgConnectOptions, max: u32) -> PgPool {
    PgPoolOptions::new()
        .max_connections(max)
        .acquire_timeout(Duration::from_secs(120))
        .connect_with(opts.clone())
        .await
        .expect("connect")
}

/// 接続を先に張り、勝者が先に終わって負けが直列になる事態を減らす。
async fn warm_up(pool: &PgPool, n: usize) {
    let mut held = Vec::with_capacity(n);
    for _ in 0..n {
        held.push(pool.acquire().await.expect("warm up"));
    }
    drop(held);
}

/// 負荷の接続を閉じた後、統計が書き出されて値が `STABLE` 回続けて同じになるまで待ち、増分を返す。
/// 安定しないときは `None`（0 件と読まない）。
async fn settled_delta(stats: &PgPool, before: i64) -> Option<i64> {
    let mut last = i64::MIN;
    let mut same = 0;
    for _ in 0..POLL_MAX {
        let now = deadlocks(stats).await - before;
        same = if now == last { same + 1 } else { 1 };
        if same >= STABLE {
            return Some(now);
        }
        last = now;
        tokio::time::sleep(POLL).await;
    }
    None
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn no_deadlock_under_64_parallel_and_control_counts_them() {
    let db = Database::new(DatabaseConfig::new());
    let handle = db.endpoint_handle();
    let running = Harness::start(HarnessConfig::new().with(Box::new(db))).expect("harness starts");
    let ep = handle.get().expect("endpoint");
    let opts = options(&ep);
    let parallel = Parallelism::SixtyFour.count();
    let stats = pool(&opts, 1).await;
    let load = pool(&opts, POOL).await;
    install_token_schema(&load).await.expect("schema");
    warm_up(&load, parallel + 2).await;

    // 固定した実装: 既定の試行数で 40P01 が 0 件。
    let before = deadlocks(&stats).await;
    let store = Store::new(&load);
    let config = ConcurrentPresentConfig::new(Parallelism::SixtyFour);
    assert!(config.is_contract_scale());
    let run = async {
        for trial in 0..config.trials() {
            present_and_judge_once(&store, &config, trial)
                .await
                .unwrap_or_else(|e| panic!("{e}"));
        }
    };
    tokio::time::timeout(WAIT_LIMIT, run)
        .await
        .expect("within wait limit");
    drop(store);
    load.close().await;
    let fixed = settled_delta(&stats, before)
        .await
        .expect("statistics settle");
    eprintln!(
        "refresh-deadlock-free parallel={parallel} trials={} deadlocks={fixed}",
        config.trials()
    );

    // 陽性対照: 直す前の形で数えられる。0 のままなら結論を出さずに失敗にする。
    let control_pool = pool(&opts, POOL).await;
    install_token_schema(&control_pool).await.expect("schema");
    // 固定した段と同じ値を使うので、表を空にしてから流す（統計は消えない）。
    sqlx::query(
        "TRUNCATE refresh_lineages, auth_sessions, agent_registrations, outbox_notices CASCADE",
    )
    .execute(&control_pool)
    .await
    .expect("truncate");
    warm_up(&control_pool, parallel + 2).await;
    let before = deadlocks(&stats).await;
    let control = PreFixShareLockStore {
        pool: control_pool.clone(),
        seeder: PgTokenStore::new(control_pool.clone()),
    };
    let control_config = ConcurrentPresentConfig::new(Parallelism::SixtyFour)
        .with_trials(CONTROL_TRIALS)
        .expect("trials");
    let run = async {
        for trial in 0..control_config.trials() {
            present_once(&control, &control_config, trial)
                .await
                .unwrap_or_else(|e| panic!("{e}"));
        }
    };
    tokio::time::timeout(WAIT_LIMIT, run)
        .await
        .expect("within wait limit");
    drop(control);
    control_pool.close().await;
    let counted = settled_delta(&stats, before)
        .await
        .expect("statistics settle");
    eprintln!("refresh-deadlock-free control_deadlocks={counted}");

    assert_eq!(fixed, 0, "deadlocks observed: {fixed}");
    assert!(counted >= 1, "control did not count deadlocks: {counted}");
    running.stop().expect("stops");
}

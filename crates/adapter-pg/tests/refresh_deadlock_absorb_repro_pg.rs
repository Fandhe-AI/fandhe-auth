//! 同じ refresh の並列の提示で 40P01 が出る条件の再現と、試行ごとの件数の記録（TASK-799 1/6・AUDB-82・AUDB-19・ADB-11）。
//! Docker が要るので `#[ignore]`（`make it-db`）。
//!
//! 固定した形では出ないため、試験の中だけにある直す前の形を使う。再試行・吸収はこの段の範囲外（2/6 以降）。
//! 頻度は記録だけで合否の閾値にしない。64 並列で 0 件なら再実行で変えず失敗にする（AUDB-6）。
//! 試行回数・待ちは試験の値で要件の値ではない（AUDB-23）。出力は件数・時間・並列数・PG の設定値だけ（SECR-23〜27）。
//! 参照実装の結果は `AUDB-82` の確定にも組込み先の合格にも数えない（ACPT-7）。CI は it-db を流さない。

mod common;

use common::deadlock_absorb::CountingPreFixStore;
use common::refresh::{deadlocks, pool, settled_delta, warm_up};
use fandhe_auth_adapter_pg::install_token_schema;
use fandhe_auth_db_tests::contract::token::concurrent::{
    ConcurrentPresentConfig, Parallelism, present_once,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgSslMode};
use std::time::{Duration, Instant};

const WAIT_LIMIT: Duration = Duration::from_secs(600);
const POOL: u32 = 70;
/// 試行回数（試験の値）。`AUDB-82` の規模には合わせていない。
const REPRO_TRIALS: u32 = 5;

fn options(ep: &fandhe_auth_it_harness::DatabaseEndpoint) -> PgConnectOptions {
    PgConnectOptions::new()
        .host(&ep.host)
        .port(ep.port)
        .username(&ep.user)
        .database(&ep.dbname)
        .password(ep.password.expose())
        .ssl_mode(PgSslMode::Require)
}

async fn show(pool: &PgPool, sql: &'static str) -> String {
    sqlx::query_scalar::<_, String>(sql)
        .fetch_one(pool)
        .await
        .expect("show")
}

/// 並列数ごとに `REPRO_TRIALS` 試行流し、試行ごとの件数を出す。戻りは 40P01 の合計。
async fn run(opts: &PgConnectOptions, parallelism: Parallelism) -> u64 {
    let parallel = parallelism.count();
    let load = pool(opts, POOL).await;
    install_token_schema(&load).await.expect("schema");
    sqlx::query(
        "TRUNCATE refresh_lineages, auth_sessions, agent_registrations, outbox_notices CASCADE",
    )
    .execute(&load)
    .await
    .expect("truncate");
    warm_up(&load, parallel + 2).await;
    let store = CountingPreFixStore::new(&load);
    let config = ConcurrentPresentConfig::new(parallelism)
        .with_trials(REPRO_TRIALS)
        .expect("trials");
    let (mut total, mut zero_trials) = (0u64, 0u32);
    let body = async {
        for trial in 0..config.trials() {
            let before = store.snapshot();
            let started = Instant::now();
            let tally = present_once(&store, &config, trial)
                .await
                .unwrap_or_else(|e| panic!("{e}"));
            let ms = started.elapsed().as_millis();
            let d = store.snapshot().since(&before);
            eprintln!(
                concat!(
                    "refresh-deadlock-absorb-repro parallel={} trial={} ",
                    "deadlock_detected={} serialization_failure={} other_db_error={} non_db_error={} ",
                    "rotated={} reuse_detected={} rejected={} failed={} elapsed_ms={}"
                ),
                parallel,
                trial,
                d.deadlock_detected,
                d.serialization_failure,
                d.other_db_error,
                d.non_db_error,
                tally.rotated(),
                tally.reuse_detected(),
                tally.rejected(),
                tally.failed(),
                ms,
            );
            // 区分の網羅と二重の消費 0 件（AUDB-2・AUDB-19）。
            assert_eq!(tally.presented(), parallel, "presented");
            assert_eq!(tally.total(), parallel, "categories cover all");
            assert!(tally.rotated() <= 1, "double consume");
            // 吸収が無い今は、境界で出た失敗がそのまま呼び出し側の失敗に見える。
            assert_eq!(d.total() as usize, tally.failed(), "failures counted");
            total += d.deadlock_detected;
            if d.deadlock_detected == 0 {
                zero_trials += 1;
            }
        }
    };
    tokio::time::timeout(WAIT_LIMIT, body)
        .await
        .expect("within wait limit");
    eprintln!(
        concat!(
            "refresh-deadlock-absorb-repro summary parallel={} trials={} ",
            "deadlock_detected_total={} trials_without_deadlock={}"
        ),
        parallel,
        config.trials(),
        total,
        zero_trials
    );
    drop(store);
    load.close().await;
    total
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn pre_fix_form_detects_40p01_under_64_parallel() {
    let db = Database::new(DatabaseConfig::new());
    let handle = db.endpoint_handle();
    let running = Harness::start(HarnessConfig::new().with(Box::new(db))).expect("harness starts");
    let ep = handle.get().expect("endpoint");
    let opts = options(&ep);
    let stats = pool(&opts, 1).await;
    {
        let setup = pool(&opts, 1).await;
        install_token_schema(&setup).await.expect("schema");
        eprintln!(
            concat!(
                "refresh-deadlock-absorb-repro conditions server_version={} deadlock_timeout={} ",
                "max_connections={} pool={} trials={} cpus={}"
            ),
            show(&setup, "SHOW server_version").await,
            show(&setup, "SHOW deadlock_timeout").await,
            show(&setup, "SHOW max_connections").await,
            POOL,
            REPRO_TRIALS,
            std::thread::available_parallelism().map_or(0, |n| n.get()),
        );
        setup.close().await;
    }

    let before = deadlocks(&stats).await;
    let at_64 = run(&opts, Parallelism::SixtyFour).await;
    let at_2 = run(&opts, Parallelism::Two).await;
    let delta = settled_delta(&stats, before).await;
    eprintln!(
        "refresh-deadlock-absorb-repro pg_stat_deadlocks_delta={delta:?} counted_64={at_64} counted_2={at_2}"
    );

    assert!(delta.is_some(), "statistics did not settle");
    assert!(at_64 >= 1, "40P01 not reproduced at 64 parallel: {at_64}");
    running.stop().expect("stops");
}

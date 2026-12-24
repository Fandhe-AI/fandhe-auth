//! 同じ refresh の並列の提示で出る 40P01 が、境界の内側の再試行で吸収されることの確認（TASK-799 2/6・AUDB-82・AUDB-19・AUDB-29）。
//! Docker が要るので `#[ignore]`（`make it-db`）。
//!
//! - 負荷は試験の中だけにある直す前の形。`PgTokenStore` には再試行を結線していない。
//! - 合否は呼び出し側の結果と保存の読み返し。内部の 40P01 の件数は合否に数えないが、
//!   0 件の実行は吸収を試していないので失敗にする（AUDB-6）。
//! - 並列数・試行回数・間隔・`deadlock_timeout` は試験の値で、要件の値でも本番に薦める値でもない（AUDB-23）。
//! - 出力は件数・時間・設定値だけ（SECR-23〜27）。
//!
//! 参照実装の結果は `AUDB-82` の確定にも組込み先の合格にも数えない（ACPT-7）。CI は it-db を流さない。

mod common;

use common::deadlock_absorb::AbsorbingPreFixStore;
use common::refresh::{Store, deadlocks, pool, settled_delta, warm_up};
use fandhe_auth_adapter_pg::{RetryPolicy, install_token_schema};
use fandhe_auth_db_tests::contract::token::concurrent::{
    ConcurrentPresentConfig, Parallelism, check_relogin_required, judge_exactly_one_rotation,
    present_once,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgSslMode};
use std::num::NonZeroU32;
use std::time::{Duration, Instant};

/// 負荷の全体の待ちの上限。
const WAIT_LIMIT: Duration = Duration::from_secs(450);
const POOL: u32 = 70;
const TRIALS_64: u32 = 20;
const TRIALS_2: u32 = 5;
/// 負荷の接続だけに指定する。64 本の検出が短い間に一巡する値。
const DEADLOCK_TIMEOUT: &str = "10ms";
const MAX_ATTEMPTS: NonZeroU32 = NonZeroU32::new(10).unwrap();
/// 検出の一巡より長くし、やり直した側が同じ待ちの集団に戻りにくくする。
const RETRY_INTERVAL: Duration = Duration::from_secs(2);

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

/// 並列数ごとに全試行を流して判定する。戻りは内部の 40P01 の合計と、やり直した呼び出しの件数。
async fn run(opts: &PgConnectOptions, parallelism: Parallelism, trials: u32) -> (u64, usize) {
    let parallel = parallelism.count();
    let load = pool(opts, POOL).await;
    sqlx::query(
        "TRUNCATE refresh_lineages, auth_sessions, agent_registrations, outbox_notices CASCADE",
    )
    .execute(&load)
    .await
    .expect("truncate");
    warm_up(&load, parallel + 2).await;
    let policy = RetryPolicy::new(MAX_ATTEMPTS, RETRY_INTERVAL);
    let store = AbsorbingPreFixStore::new(&load, policy);
    let read_back = Store::new(&load);
    let config = ConcurrentPresentConfig::new(parallelism)
        .with_trials(trials)
        .expect("trials");
    for trial in 0..config.trials() {
        let before = store.snapshot();
        let restarts_before = store.distribution().restarts();
        let started = Instant::now();
        let tally = present_once(&store, &config, trial)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        let ms = started.elapsed().as_millis();
        let d = store.snapshot().since(&before);
        let restarts = store.distribution().restarts() - restarts_before;
        let exhausted = store.distribution().exhausted();
        eprintln!(
            concat!(
                "refresh-deadlock-absorb parallel={} trial={} ",
                "deadlock_detected={} serialization_failure={} other_db_error={} non_db_error={} ",
                "restarts={} exhausted={} ",
                "rotated={} reuse_detected={} rejected={} failed={} elapsed_ms={}"
            ),
            parallel,
            trial,
            d.deadlock_detected,
            d.serialization_failure,
            d.other_db_error,
            d.non_db_error,
            restarts,
            exhausted,
            tally.rotated(),
            tally.reuse_detected(),
            tally.rejected(),
            tally.failed(),
            ms,
        );
        // 呼び出し側に誤りが見えないこと（AUDB-82 の期待 (1)・AUDB-19）。
        judge_exactly_one_rotation(&config, trial, &tally).unwrap_or_else(|e| panic!("{e}"));
        check_relogin_required(&read_back, &config, trial)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(exhausted, 0, "retry limit reached");
        // 数える道具の整合。上限超過の呼び出しは最後の失敗にやり直しが続かない。
        assert_eq!(d.other_db_error, 0, "unexpected db error");
        assert_eq!(d.non_db_error, 0, "unexpected non-db error");
        assert_eq!(
            d.deadlock_detected + d.serialization_failure,
            restarts,
            "restarts do not match aborted attempts"
        );
    }
    for line in store.distribution().lines() {
        eprintln!("refresh-deadlock-absorb parallel={parallel} {line}");
    }
    let total = store.snapshot().deadlock_detected;
    let restarted = store.distribution().restarted();
    eprintln!(
        concat!(
            "refresh-deadlock-absorb summary parallel={} trials={} ",
            "deadlock_detected_total={} restarted_calls={}"
        ),
        parallel,
        config.trials(),
        total,
        restarted
    );
    drop(store);
    drop(read_back);
    load.close().await;
    (total, restarted)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn audb82_internal_retry_absorbs_40p01() {
    let db = Database::new(DatabaseConfig::new());
    let handle = db.endpoint_handle();
    let running = Harness::start(HarnessConfig::new().with(Box::new(db))).expect("harness starts");
    let ep = handle.get().expect("endpoint");
    let opts = options(&ep);
    let load_opts = opts
        .clone()
        .options([("deadlock_timeout", DEADLOCK_TIMEOUT)]);
    let stats = pool(&opts, 1).await;
    {
        let setup = pool(&load_opts, 1).await;
        install_token_schema(&setup).await.expect("schema");
        let deadlock_timeout = show(&setup, "SHOW deadlock_timeout").await;
        eprintln!(
            concat!(
                "refresh-deadlock-absorb conditions server_version={} deadlock_timeout={} ",
                "max_connections={} pool={} trials_64={} trials_2={} max_attempts={} ",
                "retry_interval_ms={} cpus={}"
            ),
            show(&setup, "SHOW server_version").await,
            deadlock_timeout,
            show(&setup, "SHOW max_connections").await,
            POOL,
            TRIALS_64,
            TRIALS_2,
            MAX_ATTEMPTS,
            RETRY_INTERVAL.as_millis(),
            std::thread::available_parallelism().map_or(0, |n| n.get()),
        );
        assert_eq!(deadlock_timeout, DEADLOCK_TIMEOUT, "load setting applied");
        setup.close().await;
    }

    let before = deadlocks(&stats).await;
    let started = Instant::now();
    let body = async {
        let at_64 = run(&load_opts, Parallelism::SixtyFour, TRIALS_64).await;
        let at_2 = run(&load_opts, Parallelism::Two, TRIALS_2).await;
        (at_64, at_2)
    };
    let ((deadlocks_64, restarted_64), (deadlocks_2, _)) = tokio::time::timeout(WAIT_LIMIT, body)
        .await
        .expect("within wait limit");
    let load_ms = started.elapsed().as_millis();
    let delta = settled_delta(&stats, before).await;
    eprintln!(
        concat!(
            "refresh-deadlock-absorb pg_stat_deadlocks_delta={:?} counted_64={} counted_2={} ",
            "load_elapsed_ms={}"
        ),
        delta, deadlocks_64, deadlocks_2, load_ms
    );

    assert!(delta.is_some(), "statistics did not settle");
    // 契約の合否ではなく負荷の前提。吸収が 1 度も試されていない実行を合格と読まない（AUDB-6）。
    assert!(
        deadlocks_64 >= 1,
        "load precondition: no internal 40P01 at 64 parallel"
    );
    assert!(
        restarted_64 >= 1,
        "load precondition: no call was restarted"
    );
    running.stop().expect("stops");
}

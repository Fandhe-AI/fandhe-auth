//! 40P01 を吸収せず呼び出し側へ返す形が、同じ refresh の並列の提示の判定で不合格になることの確認（TASK-799 3/6・AUDB-82・AUDB-19・AUDB-29）。
//! Docker が要るので `#[ignore]`（`make it-db`。CI は流さない）。
//!
//! - 変異は再試行しない直す前の形（`CountingPreFixStore`。spec の変異 ID は無い）。対照は境界の内側で吸収する形。
//!   同じ DB・同じ負荷で流し、差は再試行の有無だけ。切り替えの口は試験の外に作らない（DPOL-30〜32）。
//! - 成功がちょうど 1 件でも、誤りが 1 件でも返った試行は不合格（`Q-2026-11-02-7` の (c)。許容値は置かない）。
//! - 変異で 40P01 が 0 件の実行は何も試していないので、未検知とも合格とも読まず失敗にする（AUDB-6）。
//! - 並列数・試行回数・間隔・`deadlock_timeout` は試験の値で、要件の値ではない（AUDB-23）。
//! - 出力は件数・時間・設定値だけ（SECR-23〜27）。
//!
//! 参照実装の結果は `AUDB-82` の確定にも組込み先の合格にも数えない（ACPT-7）。

mod common;

use common::deadlock_absorb::{AbsorbingPreFixStore, CountingPreFixStore, ErrorCounts};
use common::refresh::{pool, warm_up};
use fandhe_auth_adapter_pg::{RetryPolicy, install_token_schema};
use fandhe_auth_db_tests::contract::token::concurrent::{
    ConcurrentPresentConfig, Parallelism, PresentTally, judge_exactly_one_rotation, present_once,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgSslMode};
use std::num::NonZeroU32;
use std::time::{Duration, Instant};

/// 負荷の全体の待ちの上限。
const WAIT_LIMIT: Duration = Duration::from_secs(450);
const POOL: u32 = 70;
/// 実行の前に固定する。結果を見て変えない。
const TRIALS: u32 = 20;
/// 負荷の接続だけに指定する。
const DEADLOCK_TIMEOUT: &str = "10ms";
const MAX_ATTEMPTS: NonZeroU32 = NonZeroU32::new(10).unwrap();
const RETRY_INTERVAL: Duration = Duration::from_secs(2);
const REJECTED_OR_FAILED: &str = "rejected or failed outcome";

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

fn config() -> ConcurrentPresentConfig {
    ConcurrentPresentConfig::new(Parallelism::SixtyFour)
        .with_trials(TRIALS)
        .expect("trials")
}

/// 空の表と、張り終えた接続を持つ負荷の pool。試行の jti は固定なので、前の実行の行を消す。
async fn load_pool(opts: &PgConnectOptions) -> PgPool {
    let load = pool(opts, POOL).await;
    sqlx::query(
        "TRUNCATE refresh_lineages, auth_sessions, agent_registrations, outbox_notices CASCADE",
    )
    .execute(&load)
    .await
    .expect("truncate");
    warm_up(&load, Parallelism::SixtyFour.count() + 2).await;
    load
}

fn report(
    shape: &str,
    trial: u32,
    d: &ErrorCounts,
    tally: &PresentTally,
    verdict: &Result<(), String>,
    elapsed_ms: u128,
) {
    eprintln!(
        concat!(
            "refresh-deadlock-surfaced shape={} trial={} ",
            "deadlock_detected={} serialization_failure={} other_db_error={} non_db_error={} ",
            "rotated={} reuse_detected={} rejected={} failed={} verdict={} elapsed_ms={}"
        ),
        shape,
        trial,
        d.deadlock_detected,
        d.serialization_failure,
        d.other_db_error,
        d.non_db_error,
        tally.rotated(),
        tally.reuse_detected(),
        tally.rejected(),
        tally.failed(),
        match verdict {
            Ok(()) => "pass",
            Err(e) => e.as_str(),
        },
        elapsed_ms,
    );
}

/// 再試行を外した変異。試行ごとに、返した誤りが全て呼び出し側に見えて不合格になることを確かめる。
async fn run_mutant(opts: &PgConnectOptions) {
    let load = load_pool(opts).await;
    let store = CountingPreFixStore::new(&load);
    let config = config();
    let (mut deadlocks, mut surfaced, mut rejected) = (0u64, 0u32, 0u32);
    let mut one_success_with_error = 0u32;
    for trial in 0..config.trials() {
        let before = store.snapshot();
        let started = Instant::now();
        let tally = present_once(&store, &config, trial)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        let ms = started.elapsed().as_millis();
        let d = store.snapshot().since(&before);
        let verdict = judge_exactly_one_rotation(&config, trial, &tally);
        report("mutant", trial, &d, &tally, &verdict, ms);
        assert_eq!(d.other_db_error, 0, "unexpected db error");
        assert_eq!(d.non_db_error, 0, "unexpected non-db error");
        let aborted = d.deadlock_detected + d.serialization_failure;
        assert_eq!(
            u64::try_from(tally.failed()).expect("count"),
            aborted,
            "aborted attempts are not all visible to the caller"
        );
        deadlocks += d.deadlock_detected;
        if aborted == 0 {
            assert_eq!(verdict, Ok(()), "trial without aborted attempts");
            continue;
        }
        surfaced += 1;
        // 別の理由の不合格は検知と読まない。
        let e = verdict.expect_err("surfaced errors must be rejected");
        assert!(e.ends_with(REJECTED_OR_FAILED), "{e}");
        rejected += 1;
        if tally.rotated() == 1 {
            one_success_with_error += 1;
        }
    }
    eprintln!(
        concat!(
            "refresh-deadlock-surfaced summary shape=mutant trials={} deadlock_detected_total={} ",
            "trials_with_errors={} trials_rejected={} one_success_with_errors={}"
        ),
        config.trials(),
        deadlocks,
        surfaced,
        rejected,
        one_success_with_error
    );
    drop(store);
    load.close().await;
    assert!(
        deadlocks >= 1,
        "load precondition: no 40P01 surfaced to the caller"
    );
    assert!(
        one_success_with_error >= 1,
        "no rejected trial had exactly one success with errors"
    );
}

/// 吸収する対照。同じ負荷で全試行が合格する。
async fn run_control(opts: &PgConnectOptions) {
    let load = load_pool(opts).await;
    let store = AbsorbingPreFixStore::new(&load, RetryPolicy::new(MAX_ATTEMPTS, RETRY_INTERVAL));
    let config = config();
    let mut surfaced = 0u32;
    let mut rejected = 0u32;
    for trial in 0..config.trials() {
        let before = store.snapshot();
        let started = Instant::now();
        let tally = present_once(&store, &config, trial)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        let ms = started.elapsed().as_millis();
        // 対照の区分の件数は境界の内側で出たもので、呼び出し側には見えない。
        let d = store.snapshot().since(&before);
        let verdict = judge_exactly_one_rotation(&config, trial, &tally);
        report("control", trial, &d, &tally, &verdict, ms);
        surfaced += u32::from(tally.failed() != 0);
        rejected += u32::from(verdict.is_err());
        assert_eq!(verdict, Ok(()), "control trial");
        assert_eq!(store.distribution().exhausted(), 0, "retry limit reached");
        assert_eq!(d.other_db_error, 0, "unexpected db error");
        assert_eq!(d.non_db_error, 0, "unexpected non-db error");
    }
    let restarted = store.distribution().restarted();
    eprintln!(
        concat!(
            "refresh-deadlock-surfaced summary shape=control trials={} deadlock_detected_total={} ",
            "trials_with_errors={} trials_rejected={} restarted_calls={}"
        ),
        config.trials(),
        store.snapshot().deadlock_detected,
        surfaced,
        rejected,
        restarted
    );
    drop(store);
    load.close().await;
    assert!(restarted >= 1, "load precondition: no call was restarted");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn audb82_surfaced_40p01_is_rejected() {
    let db = Database::new(DatabaseConfig::new());
    let handle = db.endpoint_handle();
    let running = Harness::start(HarnessConfig::new().with(Box::new(db))).expect("harness starts");
    let ep = handle.get().expect("endpoint");
    let load_opts = options(&ep).options([("deadlock_timeout", DEADLOCK_TIMEOUT)]);
    {
        let setup = pool(&load_opts, 1).await;
        install_token_schema(&setup).await.expect("schema");
        let deadlock_timeout = show(&setup, "SHOW deadlock_timeout").await;
        eprintln!(
            concat!(
                "refresh-deadlock-surfaced conditions server_version={} deadlock_timeout={} ",
                "max_connections={} pool={} parallel={} trials={} max_attempts={} ",
                "retry_interval_ms={} cpus={}"
            ),
            show(&setup, "SHOW server_version").await,
            deadlock_timeout,
            show(&setup, "SHOW max_connections").await,
            POOL,
            Parallelism::SixtyFour.count(),
            TRIALS,
            MAX_ATTEMPTS,
            RETRY_INTERVAL.as_millis(),
            std::thread::available_parallelism().map_or(0, |n| n.get()),
        );
        assert_eq!(deadlock_timeout, DEADLOCK_TIMEOUT, "load setting applied");
        setup.close().await;
    }

    let body = async {
        run_mutant(&load_opts).await;
        run_control(&load_opts).await;
    };
    tokio::time::timeout(WAIT_LIMIT, body)
        .await
        .expect("within wait limit");
    running.stop().expect("stops");
}

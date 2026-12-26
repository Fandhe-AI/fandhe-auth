//! 64 並列の同時提示を複数回流し、実行時間の比の上限 R とデッドロック 0 件を 1 つの合否にする結合試験
//! （AUDB-33・AUDB-19。TASK-596 1/2）。Docker が要るので `#[ignore]`（`make it-db`）。
//!
//! 比の定義と R = 3 は `D-2026-12-22-7` の (3)(f)。回ごとに新しい DB を起動する。
//! 再実行・回の除外はせず、不合格は実測のまま残す（AUDB-6）。同じ binary の試験は互いに負荷になるので 1 本だけ置く。
//! 出力は回の番号・件数・時間・R だけ（SECR-23〜27）。参照実装の合格は `AUDB-33` の確定にも組込み先の合格にも数えない（ACPT-7）。

mod common;

use common::refresh::{Store, deadlocks, pool, settled_delta, warm_up};
use fandhe_auth_adapter_pg::install_token_schema;
use fandhe_auth_db_tests::contract::token::concurrent::{
    ConcurrentPresentConfig, Parallelism, RunTimeRatioLimit, RunTimeSample, judge_run_time_ratio,
    present_and_judge_all_timed,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::postgres::{PgConnectOptions, PgSslMode};
use std::time::Duration;

/// 利用者の決定した R（`D-2026-12-22-7` の (3)(f)）。
const MAX_OVER_MIN: u32 = 3;
/// 比べる実行の回数。試験の値で要件の値ではない（AUDB-23）。R の根拠の測定と同じ 10 回で、減らすと比が小さく出る。
const RUNS: usize = 10;
const WAIT_LIMIT: Duration = Duration::from_secs(900);
const POOL: u32 = 70;

/// 新しい DB で 64 並列を 1 回流す。判定に落ちた回は `Err`（固定の語彙）。
async fn one_run() -> Result<RunTimeSample, String> {
    let db = Database::new(DatabaseConfig::new());
    let handle = db.endpoint_handle();
    let running = Harness::start(HarnessConfig::new().with(Box::new(db))).expect("harness starts");
    let ep = handle.get().expect("endpoint");
    let opts = PgConnectOptions::new()
        .host(&ep.host)
        .port(ep.port)
        .username(&ep.user)
        .database(&ep.dbname)
        .password(ep.password.expose())
        .ssl_mode(PgSslMode::Require);
    let stats = pool(&opts, 1).await;
    {
        let setup = pool(&opts, 1).await;
        install_token_schema(&setup).await.expect("schema");
        setup.close().await;
    }
    let config = ConcurrentPresentConfig::new(Parallelism::SixtyFour);
    let load = pool(&opts, POOL).await;
    warm_up(&load, Parallelism::SixtyFour.count() + 2).await;
    let before = deadlocks(&stats).await;
    let store = Store::new(&load);
    let report =
        tokio::time::timeout(WAIT_LIMIT, present_and_judge_all_timed(&store, config)).await;
    drop(store);
    load.close().await;
    let delta = settled_delta(&stats, before)
        .await
        .and_then(|v| u64::try_from(v).ok());
    stats.close().await;
    running.stop().expect("stops");
    let shown = delta.map_or_else(|| "none".to_owned(), |v| v.to_string());
    let report = report.map_err(|_| format!("wait limit exceeded, deadlocks={shown}"))?;
    let report = report.map_err(|e| format!("{e}, deadlocks={shown}"))?;
    RunTimeSample::from_report(&report, delta)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn contract_scale_64_runs_stay_within_the_time_ratio_without_deadlocks() {
    let limit = RunTimeRatioLimit::new(MAX_OVER_MIN).expect("non-zero");
    let mut samples = Vec::with_capacity(RUNS);
    for run in 1..=RUNS {
        match one_run().await {
            Ok(sample) => {
                eprintln!("{}", sample.line(run));
                samples.push(sample);
            }
            // 残りの回は流す。欠けた回は回数の不一致で不合格になる。
            Err(e) => eprintln!("refresh-concurrent-ratio-run run={run} failed: {e}"),
        }
    }
    let verdict = judge_run_time_ratio(limit, RUNS, &samples).unwrap_or_else(|e| panic!("{e}"));
    eprintln!("{}", verdict.line());
}

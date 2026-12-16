//! 同じ refresh の同時提示を契約規模（2・64 並列 × 既定の試行数）で一式流す結合試験（AUDB-19・AUDB-33・ADB-11。TASK-595 8/8）。
//! Docker が要るので `#[ignore]`（`make it-db`）。
//!
//! 成功 1 件・失効の記録と系列の整合・再ログイン・実行時間の分布・デッドロック（40P01）の増分を、同じ 1 回の実行で出す。
//! 時間の値に閾値は置かない（R は人が決める。AUDB-33）。デッドロックが 0 件でないときは再実行で 0 にせず、実測のまま失敗にする（AUDB-6）。
//! 数える道具の陽性対照は `refresh_deadlock_free_pg`。試行数・待ちは試験の値で要件の値ではない（AUDB-23）。
//! 出力は件数・並列数・時間だけ（SECR-23〜27）。参照実装での結果は `AUDB-19`・`AUDB-33` の確定にも組込み先の合格にも数えない（ACPT-7）。

mod common;

use common::refresh::{Store, deadlocks, pool, settled_delta, warm_up};
use fandhe_auth_adapter_pg::install_token_schema;
use fandhe_auth_db_tests::contract::token::concurrent::{
    ConcurrentPresentConfig, Parallelism, present_and_judge_all_timed,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::postgres::{PgConnectOptions, PgSslMode};
use std::time::Duration;

const WAIT_LIMIT: Duration = Duration::from_secs(900);
const POOL: u32 = 70;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn contract_scale_suite_reports_rotation_timing_and_zero_deadlocks() {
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
    let mut deltas = Vec::new();
    for p in Parallelism::ALL {
        let load = pool(&opts, POOL).await;
        warm_up(&load, p.count() + 2).await;
        let before = deadlocks(&stats).await;
        let store = Store::new(&load);
        let config = ConcurrentPresentConfig::new(p);
        assert!(config.is_contract_scale());
        let trials = config.trials();
        let report = tokio::time::timeout(WAIT_LIMIT, present_and_judge_all_timed(&store, config))
            .await
            .expect("within wait limit")
            .unwrap_or_else(|e| panic!("{e}"));
        report.report().verdict().unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(report.trial_nanos().len(), trials as usize);
        assert_eq!(report.distribution().count(), trials as usize);
        eprintln!("{}", report.summary_line());
        for t in 0..trials {
            if let Some(line) = report.trial_line(t) {
                eprintln!("{line}");
            }
        }
        drop(store);
        load.close().await;
        let delta = settled_delta(&stats, before)
            .await
            .expect("statistics settle");
        eprintln!(
            "refresh-concurrent-suite parallel={} trials={trials} deadlocks={delta}",
            p.count()
        );
        deltas.push(delta);
    }
    running.stop().expect("stops");
    for d in deltas {
        assert_eq!(d, 0, "deadlocks observed: {d}");
    }
}

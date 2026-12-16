//! 同じ refresh の同時提示の実行時間の計測点が参照実装で動くことの確認（AUDB-19・AUDB-33・ADB-11。TASK-595 7/8）。
//! Docker が要るので `#[ignore]`（`make it-db`）。
//!
//! 試行数は小さい試験の値で、結果は `contract_scale=false`（R の入力に使わない）。契約規模（64 並列 × 100 試行）の実行と記録は 8/8、
//! R の値は人が決める（AUDB-33）。時間の値に閾値は置かず、構造だけを確かめる。接続は先に張り、プール待ちを区間に混ぜない。
//! 出力は件数・並列数・時間だけ（SECR-23〜27）。合格は `AUDB-19`・`AUDB-33` の確定にも組込み先の合格にも数えない（ACPT-7）。

mod common;

use common::refresh::Store;
use fandhe_auth_adapter_pg::install_token_schema;
use fandhe_auth_db_tests::contract::token::concurrent::{
    ConcurrentPresentConfig, Parallelism, present_and_judge_all_timed,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::time::Duration;

const WAIT_LIMIT: Duration = Duration::from_secs(300);
const POOL: u32 = 70;
/// 試験の値（要件の値ではない。AUDB-23）。
const TRIALS: u32 = 5;

async fn warm_up(pool: &PgPool, n: usize) {
    let mut held = Vec::with_capacity(n);
    for _ in 0..n {
        held.push(pool.acquire().await.expect("warm up"));
    }
    drop(held);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn timing_points_record_every_trial_at_both_widths() {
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
    let pool = PgPoolOptions::new()
        .max_connections(POOL)
        .acquire_timeout(Duration::from_secs(120))
        .connect_with(opts)
        .await
        .expect("connect");
    install_token_schema(&pool).await.expect("schema");
    warm_up(&pool, 66).await;
    let store = Store::new(&pool);
    for p in Parallelism::ALL {
        let config = ConcurrentPresentConfig::new(p)
            .with_trials(TRIALS)
            .expect("trials");
        let report = tokio::time::timeout(WAIT_LIMIT, present_and_judge_all_timed(&store, config))
            .await
            .expect("within wait limit")
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(report.trial_nanos().len(), TRIALS as usize);
        assert!(!report.report().config().is_contract_scale());
        assert_eq!(report.distribution().count(), TRIALS as usize);
        eprintln!("{}", report.summary_line());
    }
    pool.close().await;
    running.stop().expect("stops");
}

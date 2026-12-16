//! 同じ refresh の同時提示で、2 並列と 64 並列のどちらでも回転の成功がちょうど 1 件になり、
//! 系列に有効な refresh が残らない（本人は再ログイン）ことの確認（AUDB-19・ADB-11。TASK-595 5/8）。
//! Docker が要るので `#[ignore]`（`make it-db`）。分離レベルは既定（READ COMMITTED）。
//!
//! 試行回数は試験の値で要件の値ではない（AUDB-23）。出力は件数・並列数だけ（SECR-23〜27）。
//! デッドロック 0 件は `refresh_deadlock_free_pg`、M11-1 は `refresh_concurrent_m11_1_pg`（6/8）、計測は 7/8。参照実装の合格は `AUDB-19` の確定にも組込み先の合格にも数えない（ACPT-7）。

use fandhe_auth_adapter_pg::install_token_schema;
use fandhe_auth_db_tests::contract::token::concurrent::{
    ConcurrentPresentConfig, Parallelism, present_and_judge_once,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
mod common;

use common::refresh::Store;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::time::Duration;

const WAIT_LIMIT: Duration = Duration::from_secs(300);
const POOL: u32 = 70;

async fn connect(max: u32) -> (fandhe_auth_it_harness::RunningHarness, PgPool) {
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
        .max_connections(max)
        .acquire_timeout(Duration::from_secs(120))
        .connect_with(opts)
        .await
        .expect("connect");
    install_token_schema(&pool).await.expect("schema");
    (running, pool)
}

/// 接続を先に張り、勝者が先に終わって負けが直列になる事態を減らす。
/// 全部を同時に保持してから戻すので、プールには `n` 本の接続が張られたまま残る（戻した接続は閉じない）。
async fn warm_up(pool: &PgPool, n: usize) {
    let mut held = Vec::with_capacity(n);
    for _ in 0..n {
        held.push(pool.acquire().await.expect("warm up"));
    }
    drop(held);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn exactly_one_rotation_and_relogin_at_both_widths() {
    let (running, pool) = connect(POOL).await;
    warm_up(&pool, 66).await;
    let store = Store::new(&pool);
    for p in Parallelism::ALL {
        let config = ConcurrentPresentConfig::new(p);
        let mut relogin = 0u32;
        for t in 0..config.trials() {
            tokio::time::timeout(WAIT_LIMIT, present_and_judge_once(&store, &config, t))
                .await
                .expect("within wait limit")
                .unwrap_or_else(|e| panic!("{e}"));
            relogin += 1;
        }
        assert_eq!(relogin, config.trials());
        eprintln!(
            "refresh-concurrent-rotation parallel={} relogin_required_trials={relogin}/{}",
            p.label(),
            config.trials()
        );
    }
    pool.close().await;
    running.stop().expect("stops");
}

//! 同時の承認・拒否の契約ケースを PostgreSQL 参照実装に流す（TASK-591 3/4。ADB-5・AUDB-13）。Docker が要るので `#[ignore]`。
//! 参照実装での合格で、組込み先の実装の合格・`AUDB-13` の確定に数えない（ACPT-7）。交換・逆行・変異 M5-1 は #747。
//! 契約ケースは戻り値と読む口だけを見る。行の確認はここだけが持つ。

use fandhe_auth_adapter_pg::{PgDeviceRequestStore, install_device_request_schema};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::runner::run_cases;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn concurrent_approve_deny_leaves_one_terminal_row_per_request() {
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
    // 64 本が複数の接続から同時に出るよう、接続数を並列数に合わせる。
    let pool = PgPoolOptions::new()
        .max_connections(64)
        .connect_with(opts)
        .await
        .expect("connect");
    install_device_request_schema(&pool).await.expect("schema");

    let report = run_cases(
        "adapter-pg",
        || PgDeviceRequestStore::new(pool.clone()),
        &contract::device_request::cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (1, 0));

    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM device_requests")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(total, 100);
    let not_decided: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM device_requests WHERE state NOT IN ('approved', 'denied')",
    )
    .fetch_one(&pool)
    .await
    .expect("state count");
    assert_eq!(not_decided, 0);

    pool.close().await;
    running.stop().expect("stops");
}

//! 冪等な発行の契約ケースを PostgreSQL 参照実装に流す（TASK-604 2/6。AUDB-28）。Docker が要るので `#[ignore]`。
//! 参照実装での合格で、組込み先の実装の合格・`AUDB-28` の確定に数えない（ACPT-7）。
//! 契約ケースは戻り値だけを見る。行数の確認はここが持つ。

use fandhe_auth_adapter_pg::{PgIssuanceStore, install_issuance_schema};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::runner::run_cases;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn contract_case_passes_and_leaves_one_row_per_request_id() {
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
        .max_connections(2)
        .connect_with(opts)
        .await
        .expect("connect");
    install_issuance_schema(&pool).await.expect("schema");

    let report = run_cases(
        "adapter-pg",
        || PgIssuanceStore::new(pool.clone()),
        &contract::issuance::cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (6, 0));

    // ケースは 213 の要求 ID を発行し（発行 2・照会 1・記録 5・引く操作 5・4/6 の 2 ケースが各 100）、どれも 1 行のまま。照会は書かない。
    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM issuances")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(total, 213);
    let dup: i64 = sqlx::query_scalar(concat!(
        "SELECT count(*) FROM (SELECT request_id FROM issuances ",
        "GROUP BY request_id HAVING count(*) <> 1) t"
    ))
    .fetch_one(&pool)
    .await
    .expect("dup count");
    assert_eq!(dup, 0);

    pool.close().await;
    running.stop().expect("stops");
}

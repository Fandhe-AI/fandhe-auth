//! 署名鍵の登録と退役の契約ケース（登録・退役・同時の切替）を PostgreSQL 参照実装に流す（TASK-600 3/6・5/6。ADB-17・AUDB-24）。Docker が要るので `#[ignore]`。
//! 参照実装での合格で、組込み先の実装の合格・`AUDB-24` の確定に数えない（ACPT-7）。

use fandhe_auth_adapter_pg::{PgSigningKeyStore, install_signing_key_schema};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::runner::run_cases;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn register_cases_pass_on_the_reference_implementation() {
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
        .max_connections(64)
        .connect_with(opts)
        .await
        .expect("connect");
    install_signing_key_schema(&pool).await.expect("schema");

    let report = run_cases(
        "adapter-pg",
        || PgSigningKeyStore::new(pool.clone()),
        &contract::signing_key::cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (3, 0));

    // 方式ごとの有効な行は 1 件以下で、同時の切替で入れた鍵の有効な行は方式ごとに 1 件（計 2 件）だけ残る（AUDB-24）。
    let multi: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM (SELECT alg FROM signing_keys WHERE state = 'active' GROUP BY alg HAVING count(*) > 1) t",
    )
    .fetch_one(&pool)
    .await
    .expect("multi active");
    assert_eq!(multi, 0);
    let per_attempt: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM signing_keys WHERE state = 'active' AND kid LIKE $1",
    )
    .bind("adb17-concurrent-%")
    .fetch_one(&pool)
    .await
    .expect("concurrent active");
    assert_eq!(per_attempt, 2);

    pool.close().await;
    running.stop().expect("stops");
}

//! 同時登録の契約ケースを PostgreSQL 参照実装に流す（TASK-587 3/4。ADB-1・AUDB-8）。Docker が要るので `#[ignore]`。
//! 参照実装での合格で、組込み先の実装の合格・`AUDB-8` の確定に数えない（ACPT-7）。M1-1 は db-tests の変異の枠（tests/mutation/credential_m1_1.rs）が持つ。
//! 契約ケースは戻り値だけを見る。行数の確認はここだけが持つ。

use fandhe_auth_adapter_pg::{PgCredentialStore, install_schema};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::runner::run_cases;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn concurrent_registration_leaves_one_row_per_credential_id() {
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
    install_schema(&pool).await.expect("schema");

    let report = run_cases(
        "adapter-pg",
        || PgCredentialStore::new(pool.clone()),
        &contract::credential::cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (1, 0));

    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM credentials")
        .fetch_one(&pool)
        .await
        .expect("count");
    // 各試行で別々の 2 つの credential ID（別の本人の登録と同じ本人の登録）が 1 行ずつ入る。
    assert_eq!(total, 200);
    let dup_ids: i64 = sqlx::query_scalar(concat!(
        "SELECT count(*) FROM (SELECT credential_id FROM credentials ",
        "GROUP BY credential_id HAVING count(*) <> 1) t"
    ))
    .fetch_one(&pool)
    .await
    .expect("dup count");
    assert_eq!(dup_ids, 0);

    pool.close().await;
    running.stop().expect("stops");
}

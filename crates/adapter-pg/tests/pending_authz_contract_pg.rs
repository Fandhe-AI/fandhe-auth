//! 認可要求の保留の契約ケースを PostgreSQL 参照実装に流す（TASK-609 3/8。AUDB-48）。Docker が要るので `#[ignore]`。
//! 参照実装での合格で、組込み先の実装の合格・`AUDB-48` の確定に数えない（ACPT-7）。
//! 契約ケースは戻り値だけを見る。保存の形の確認はここだけが持つ。

use fandhe_auth_adapter_pg::{PgPendingAuthzStore, install_pending_authz_schema};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::runner::run_cases;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn pending_authz_contract_passes_and_stores_only_key_hash() {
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
    install_pending_authz_schema(&pool).await.expect("schema");

    let report = run_cases(
        "adapter-pg",
        || PgPendingAuthzStore::new(pool.clone()),
        &contract::pending_authz::cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (5, 0));
    contract::grant_suite::assert_table_matches(
        "pending_authz::cases",
        report.outcomes().iter().map(|o| o.id()).collect(),
    );

    // 平文の鍵の列を持たない: 鍵の列は SHA-256 の 32 バイトだけ（SECR-1・SECR-34）。
    let bad: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pending_authz_requests WHERE octet_length(key_sha256) <> 32",
    )
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(bad, 0);
    let cols: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM information_schema.columns \
        WHERE table_name = 'pending_authz_requests' AND table_schema = current_schema() \
        AND column_name IN ('key', 'req', 'key_plain')",
    )
    .fetch_one(&pool)
    .await
    .expect("columns");
    assert_eq!(cols, 0);

    pool.close().await;
    running.stop().expect("stops");
}

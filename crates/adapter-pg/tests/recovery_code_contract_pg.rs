//! 同時消費と再提示の契約ケースを PostgreSQL 参照実装に流す（TASK-590 3/4。ADB-4・AUDB-12）。Docker が要るので `#[ignore]`。
//! 参照実装での合格で、組込み先の実装の合格・`AUDB-12` の確定の範囲の拡大に数えない（ACPT-7）。
//! 契約ケースは戻り値だけを見る。行数の確認はここだけが持つ。

use fandhe_auth_adapter_pg::{PgRecoveryCodeStore, install_recovery_code_schema};
use fandhe_auth_core::db_contract::{PresentedRecoveryCode, RecoveryCodeStore, StoreError};
use fandhe_auth_db_tests::contract::{self, recovery_code::RecoveryCodeSeed};
use fandhe_auth_db_tests::runner::run_cases;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::future::Future;

/// 孤児規則のための包み。準備は参照実装の固有の登録へ、消費は契約の操作へ委譲する。
struct Store(PgRecoveryCodeStore);

impl RecoveryCodeStore for Store {
    fn consume_recovery_code(
        &self,
        code: &PresentedRecoveryCode,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.0.consume_recovery_code(code)
    }
}

impl RecoveryCodeSeed for Store {
    fn seed_recovery_code(
        &self,
        code: &PresentedRecoveryCode,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.0.seed_recovery_code(code)
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn concurrent_consume_leaves_every_code_consumed() {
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
    install_recovery_code_schema(&pool).await.expect("schema");

    let report = run_cases(
        "adapter-pg",
        || Store(PgRecoveryCodeStore::new(pool.clone())),
        &contract::recovery_code::cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (1, 0));

    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM recovery_codes")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(total, 100);
    let unconsumed: i64 =
        sqlx::query_scalar("SELECT count(*) FROM recovery_codes WHERE consumed = FALSE")
            .fetch_one(&pool)
            .await
            .expect("unconsumed count");
    assert_eq!(unconsumed, 0);
    let principals: i64 =
        sqlx::query_scalar("SELECT count(DISTINCT principal_id) FROM recovery_codes")
            .fetch_one(&pool)
            .await
            .expect("principal count");
    assert_eq!(principals, 10);

    pool.close().await;
    running.stop().expect("stops");
}

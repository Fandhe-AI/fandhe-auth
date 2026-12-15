//! refresh の回転の契約ケースを PostgreSQL 参照実装に流す（TASK-594 2/6。AUDB-17）。Docker が要るので `#[ignore]`。
//! 参照実装での合格で、組込み先の実装の合格・`AUDB-17` の確定に数えない（ACPT-7）。契約ケースは戻り値だけを見る。失敗の注入と連鎖は 3/6（#779）。

use fandhe_auth_adapter_pg::{PgTokenStore, RefreshFault, install_token_schema};
use fandhe_auth_core::db_contract::{
    NewRefresh, Recorded, RefreshRotation, RefreshRotationOutcome, StoreError, TokenStore,
};
use fandhe_auth_db_tests::contract::{
    self,
    token::{RefreshInterruptedRotate, RefreshSeed, RotateInjection},
};
use fandhe_auth_db_tests::runner::run_cases;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::future::Future;

/// 孤児規則のための包み。準備は参照実装の固有の登録へ、回転は契約の操作へ委譲する。
struct Store {
    inner: PgTokenStore,
}

impl TokenStore for Store {
    fn rotate_refresh(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> impl Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send {
        self.inner.rotate_refresh(rotation)
    }
}

impl RefreshInterruptedRotate for Store {
    fn rotate_refresh_interrupted(
        &self,
        rotation: Recorded<RefreshRotation>,
        at: RotateInjection,
    ) -> impl Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send {
        let fault = match at {
            RotateInjection::AfterConsume => RefreshFault::AfterConsume,
            RotateInjection::AfterIssue => RefreshFault::AfterIssue,
            RotateInjection::BeforeCommit => RefreshFault::BeforeCommit,
        };
        self.inner.rotate_refresh_interrupted(rotation, fault)
    }
}

impl RefreshSeed for Store {
    fn seed_refresh(
        &self,
        first: &NewRefresh,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.seed_refresh(first)
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn rotation_contract_cases_pass() {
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
    install_token_schema(&pool).await.expect("schema");

    let report = run_cases(
        "adapter-pg",
        || Store {
            inner: PgTokenStore::new(pool.clone()),
        },
        &contract::token::rotation_cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (2, 0));

    // 失敗の注入（3 点×100 回）と 5 回の連鎖（TASK-594 3/6）。
    let report = run_cases(
        "adapter-pg",
        || Store {
            inner: PgTokenStore::new(pool.clone()),
        },
        &contract::token::injection_cases(),
    )
    .await;
    assert_eq!((report.executed(), report.failed()), (2, 0));

    pool.close().await;
    running.stop().expect("stops");
}

//! 同時消費と再提示の契約ケースを PostgreSQL 参照実装に流す（TASK-588 3/4。ADB-2・AUDB-9）。Docker が要るので `#[ignore]`。
//! 参照実装での合格で、組込み先の実装の合格・`AUDB-9` の確定に数えない（ACPT-7）。
//! 契約ケースは戻り値だけを見る。行数の確認はここだけが持つ。

use fandhe_auth_adapter_pg::{PgWebauthnStateStore, install_webauthn_state_schema};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::runner::run_cases;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn concurrent_consume_leaves_every_row_consumed() {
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
    install_webauthn_state_schema(&pool).await.expect("schema");

    let report = run_cases(
        "adapter-pg",
        || PgWebauthnStateStore::new(pool.clone()),
        &contract::webauthn_state::cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (2, 0));

    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM webauthn_states")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(total, 103);
    // 同時消費の行（印 0xA2）は全て消費済み。境界の行（印 0xB2）は期限切れの 2 行だけが未消費。
    let unconsumed_of = |tag: u8| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM webauthn_states WHERE consumed = FALSE AND get_byte(state_id, 0) = $1",
            )
            .bind(i32::from(tag))
            .fetch_one(&pool)
            .await
            .expect("unconsumed count")
        }
    };
    assert_eq!(unconsumed_of(0xA2).await, 0);
    assert_eq!(unconsumed_of(0xB2).await, 2);

    pool.close().await;
    running.stop().expect("stops");
}

/// 同じ ID の再保存・同時の保存の拒否（AUDB-9・AUDB-30）を参照実装に流す。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn rejection_cases_pass_on_reference_impl() {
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
        .max_connections(4)
        .connect_with(opts)
        .await
        .expect("connect");
    install_webauthn_state_schema(&pool).await.expect("schema");

    let report = run_cases(
        "adapter-pg",
        || PgWebauthnStateStore::new(pool.clone()),
        &contract::webauthn_state::rejection_cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (3, 0));

    // 参照実装に固有の確認: 再保存・同時の保存で行は増えず、全ての行が消費済みのまま。
    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM webauthn_states")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(total, 300);
    let unconsumed: i64 =
        sqlx::query_scalar("SELECT count(*) FROM webauthn_states WHERE consumed = FALSE")
            .fetch_one(&pool)
            .await
            .expect("unconsumed count");
    assert_eq!(unconsumed, 0);

    pool.close().await;
    running.stop().expect("stops");
}

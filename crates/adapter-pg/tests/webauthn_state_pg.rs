//! WebAuthn の state の PostgreSQL 参照実装の確認（TASK-588 2/4。AUDB-9）。Docker が要るので `#[ignore]`。
//! 参照実装での合格で、組込み先の実装の合格に数えない（ACPT-7）。同時消費と再提示は webauthn_state_contract_pg.rs、期限の変異は #721。

use fandhe_auth_adapter_pg::{PgWebauthnStateStore, install_webauthn_state_schema};
use fandhe_auth_core::db_contract::{
    Rejection, StoreError, WebauthnState, WebauthnStateId, WebauthnStatePayload, WebauthnStateStore,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

fn sid(n: u8) -> WebauthnStateId {
    WebauthnStateId::new(vec![n; 16]).expect("id")
}

fn state(n: u8, exp: i64) -> WebauthnState {
    WebauthnState::new(
        sid(n),
        exp,
        WebauthnStatePayload::new(vec![n, 1, 2, 3]).expect("payload"),
    )
}

async fn row_count(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM webauthn_states")
        .fetch_one(pool)
        .await
        .expect("count")
}

async fn consumed(pool: &PgPool, n: u8) -> bool {
    sqlx::query_scalar("SELECT consumed FROM webauthn_states WHERE state_id = $1")
        .bind(vec![n; 16])
        .fetch_one(pool)
        .await
        .expect("consumed")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn webauthn_state_issue_and_consume_on_postgres() {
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
    install_webauthn_state_schema(&pool).await.expect("schema");

    // 列の型: 期限は bigint、ID・本体は bytea。
    for (col, want) in [
        ("expires_at_ms", "bigint"),
        ("state_id", "bytea"),
        ("payload", "bytea"),
    ] {
        let ty: String = sqlx::query_scalar(concat!(
            "SELECT data_type FROM information_schema.columns ",
            "WHERE table_name = 'webauthn_states' AND column_name = $1"
        ))
        .bind(col)
        .fetch_one(&pool)
        .await
        .expect("column type");
        assert_eq!(ty, want);
    }

    let store = PgWebauthnStateStore::new(pool.clone());

    // 保存して消費: 成功し、本体が往復する。再提示は消費済みで、行は残る。
    store
        .issue_webauthn_state(&state(1, 1000))
        .await
        .expect("issue");
    let got = store
        .consume_webauthn_state(&sid(1), 999)
        .await
        .expect("consume")
        .expect("some");
    assert_eq!(got.expires_at_ms(), 1000);
    assert!(got.payload().expose() == vec![1, 1, 2, 3]);
    assert_eq!(
        store.consume_webauthn_state(&sid(1), 999).await.err(),
        Some(StoreError::Rejected(Rejection::AlreadyConsumed))
    );
    assert_eq!(row_count(&pool).await, 1);

    // 消費済みの ID の再保存は拒否される。
    assert_eq!(
        store.issue_webauthn_state(&state(1, 5000)).await,
        Err(StoreError::Rejected(Rejection::AlreadyRegistered))
    );
    assert!(consumed(&pool, 1).await);

    // 期限: exp-1 は有効、exp と exp+1 は期限切れで状態を変えない。
    store
        .issue_webauthn_state(&state(2, 2000))
        .await
        .expect("issue 2");
    for now in [2000, 2001] {
        assert_eq!(
            store.consume_webauthn_state(&sid(2), now).await.err(),
            Some(StoreError::Rejected(Rejection::Expired))
        );
        assert!(!consumed(&pool, 2).await);
    }
    assert!(
        store
            .consume_webauthn_state(&sid(2), 1999)
            .await
            .expect("consume 2")
            .is_some()
    );

    // 消費済みは時刻によらず消費済み（期限切れより先に判定）。
    assert_eq!(
        store.consume_webauthn_state(&sid(2), 9999).await.err(),
        Some(StoreError::Rejected(Rejection::AlreadyConsumed))
    );

    // 未保存の ID は None。
    assert!(matches!(
        store.consume_webauthn_state(&sid(9), 0).await,
        Ok(None)
    ));

    pool.close().await;
    running.stop().expect("stops");
}

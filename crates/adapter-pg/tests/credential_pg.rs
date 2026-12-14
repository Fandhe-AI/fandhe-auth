//! PostgreSQL 参照実装の一意制約の確認（TASK-587 2/4。AUDB-8）。Docker が要るので `#[ignore]`。
//! 参照実装での合格で、組込み先の実装の合格に数えない（ACPT-7）。並行は credential_contract_pg.rs。

use fandhe_auth_adapter_pg::{PgCredentialStore, install_schema};
use fandhe_auth_core::db_contract::{
    CredentialId, CredentialStore, NewCredential, PrincipalId, Rejection, StoreError,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

fn new_cred(principal: u8, cid: u8) -> NewCredential {
    NewCredential::new(
        PrincipalId::new(vec![principal; 16]).expect("principal"),
        CredentialId::new(vec![cid; 32]).expect("credential id"),
    )
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn duplicate_credential_id_is_rejected_by_unique_constraint() {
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
    install_schema(&pool).await.expect("schema");

    // (a) credential ID の列は bytea。
    let ty: String = sqlx::query_scalar(concat!(
        "SELECT data_type FROM information_schema.columns ",
        "WHERE table_name = 'credentials' AND column_name = 'credential_id'"
    ))
    .fetch_one(&pool)
    .await
    .expect("column type");
    assert_eq!(ty, "bytea");

    let uniq: i64 = sqlx::query_scalar(concat!(
        "SELECT count(*) FROM information_schema.table_constraints ",
        "WHERE table_name = 'credentials' AND constraint_type = 'UNIQUE' ",
        "AND constraint_name = 'credentials_credential_id_key'"
    ))
    .fetch_one(&pool)
    .await
    .expect("constraint");
    assert_eq!(uniq, 1);

    let store = PgCredentialStore::new(pool.clone());
    store
        .register_credential(&new_cred(1, 7))
        .await
        .expect("first registration");
    // (b) 重複は登録済みの拒否。
    assert_eq!(
        store.register_credential(&new_cred(1, 7)).await,
        Err(StoreError::Rejected(Rejection::AlreadyRegistered))
    );
    // 別の本人からの同じ ID も登録済みの拒否。
    assert_eq!(
        store.register_credential(&new_cred(2, 7)).await,
        Err(StoreError::Rejected(Rejection::AlreadyRegistered))
    );

    let owner: Vec<u8> =
        sqlx::query_scalar("SELECT principal_id FROM credentials WHERE credential_id = $1")
            .bind(vec![7u8; 32])
            .fetch_one(&pool)
            .await
            .expect("owner");
    assert_eq!(owner, vec![1u8; 16]);
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM credentials")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(rows, 1);

    // 陽性対照: 別の credential ID は登録できる。
    store
        .register_credential(&new_cred(2, 8))
        .await
        .expect("other credential id");

    pool.close().await;
    running.stop().expect("stops");
}

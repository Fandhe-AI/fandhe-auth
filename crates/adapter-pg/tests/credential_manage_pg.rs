//! PostgreSQL 参照実装の一覧とハンドルの引き当て（TASK-606 2/6。AUDB-45）。Docker が要るので `#[ignore]`。
//! 参照実装での合格で、組込み先の実装の合格に数えない（ACPT-7）。

use fandhe_auth_adapter_pg::{PgCredentialStore, install_schema};
use fandhe_auth_core::db_contract::{
    CredentialId, CredentialStore, NewCredential, PrincipalHandle, PrincipalId, StoreError,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

fn pid(b: u8) -> PrincipalId {
    PrincipalId::new(vec![b; 16]).expect("principal")
}

fn cid(b: u8) -> CredentialId {
    CredentialId::new(vec![b; 32]).expect("credential id")
}

fn handle(s: &str) -> PrincipalHandle {
    PrincipalHandle::new(s).expect("handle")
}

async fn snapshot(pool: &PgPool) -> (Vec<(Vec<u8>, Vec<u8>, Option<String>, i64)>, i64) {
    let creds = sqlx::query_as(
        "SELECT credential_id, principal_id, name, sign_count FROM credentials ORDER BY credential_id",
    )
    .fetch_all(pool)
    .await
    .expect("snapshot");
    let handles = sqlx::query_scalar("SELECT count(*) FROM principal_handles")
        .fetch_one(pool)
        .await
        .expect("handles");
    (creds, handles)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn list_and_handle_lookup() {
    let db = Database::new(DatabaseConfig::new());
    let ep_handle = db.endpoint_handle();
    let running = Harness::start(HarnessConfig::new().with(Box::new(db))).expect("harness starts");
    let ep = ep_handle.get().expect("endpoint");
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
    let store = PgCredentialStore::new(pool.clone());

    let ty = |col: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, String>(concat!(
                "SELECT data_type FROM information_schema.columns ",
                "WHERE table_name = 'credentials' AND column_name = $1"
            ))
            .bind(col)
            .fetch_one(&pool)
            .await
            .expect("column type")
        }
    };
    assert_eq!(ty("sign_count").await, "bigint");
    assert_eq!(ty("name").await, "text");
    let uniq: i64 = sqlx::query_scalar(concat!(
        "SELECT count(*) FROM information_schema.table_constraints ",
        "WHERE table_name = 'principal_handles' AND constraint_type = 'UNIQUE' ",
        "AND constraint_name = 'principal_handles_handle_key'"
    ))
    .fetch_one(&pool)
    .await
    .expect("constraint");
    assert_eq!(uniq, 1);

    // 一覧: 本人 1 に 2 件、本人 2 に 1 件。
    for (p, c) in [(1u8, 10u8), (1, 11), (2, 20)] {
        store
            .register_credential(&NewCredential::new(pid(p), cid(c)))
            .await
            .expect("register");
    }
    let mut ids: Vec<Vec<u8>> = store
        .list_credentials(&pid(1))
        .await
        .expect("list")
        .iter()
        .map(|c| c.credential_id().as_bytes().to_vec())
        .collect();
    ids.sort();
    assert_eq!(ids, vec![vec![10u8; 32], vec![11u8; 32]]);
    assert_eq!(store.list_credentials(&pid(9)).await, Ok(vec![]));

    // 登録の直後の名前なし・カウンタ 0。
    let one = &store.list_credentials(&pid(2)).await.expect("list")[0];
    assert!(one.name().is_none());
    assert_eq!(one.sign_count(), 0);

    // 準備として SQL で入れた名前と上限のカウンタがそのまま返る。
    sqlx::query(
        "UPDATE credentials SET name = 'key', sign_count = 4294967295 WHERE credential_id = $1",
    )
    .bind(vec![20u8; 32])
    .execute(&pool)
    .await
    .expect("prep");
    let got = &store.list_credentials(&pid(2)).await.expect("list")[0];
    assert_eq!(got.name().map(|n| n.as_str()), Some("key"));
    assert_eq!(got.sign_count(), u32::MAX);

    // 引き当て。
    store
        .seed_handle(&handle("alice"), &pid(1))
        .await
        .expect("seed");
    assert_eq!(
        store.find_principal_by_handle(&handle("alice")).await,
        Ok(Some(pid(1)))
    );
    assert_eq!(
        store.find_principal_by_handle(&handle("nobody")).await,
        Ok(None)
    );
    assert_eq!(
        store.find_principal_by_handle(&handle("ALICE")).await,
        Ok(None)
    );
    assert_eq!(
        store.seed_handle(&handle("alice"), &pid(2)).await,
        Err(StoreError::Unknown)
    );

    // 複数に一致したら誰も返さない。
    sqlx::query("ALTER TABLE principal_handles DROP CONSTRAINT principal_handles_handle_key")
        .execute(&pool)
        .await
        .expect("drop");
    store
        .seed_handle(&handle("alice"), &pid(2))
        .await
        .expect("dup seed");
    assert_eq!(
        store.find_principal_by_handle(&handle("alice")).await,
        Ok(None)
    );

    // 読み取りは行を変えない。
    let before = snapshot(&pool).await;
    store.list_credentials(&pid(1)).await.expect("list");
    store
        .find_principal_by_handle(&handle("alice"))
        .await
        .expect("find");
    assert_eq!(snapshot(&pool).await, before);

    pool.close().await;
    running.stop().expect("stops");
}

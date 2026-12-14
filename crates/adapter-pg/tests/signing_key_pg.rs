//! PostgreSQL 参照実装の署名鍵の確認（TASK-600 2/6。AUDB-24）。Docker が要るので `#[ignore]`。
//! 逐次の確認と、部分一意索引・有効鍵のない方式への同時の切替の確認まで。退役した kid の 100/100 は #795、並行の本試験は #797、変異は #798。
//! 参照実装での合格で、組込み先の実装の合格に数えない（ACPT-7）。

use fandhe_auth_adapter_pg::{PgSigningKeyStore, install_signing_key_schema};
use fandhe_auth_core::db_contract::{
    NewSigningKey, Rejection, SigningKeyId, SigningKeyStore, StoreError,
};
use fandhe_auth_core::signing_alg::SigningAlg;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

const ALREADY: Result<(), StoreError> = Err(StoreError::Rejected(Rejection::AlreadyRegistered));

fn key(kid: &str, alg: SigningAlg) -> NewSigningKey {
    NewSigningKey::new(SigningKeyId::new(kid.to_owned()).expect("kid"), alg)
}

fn kids(v: Vec<SigningKeyId>) -> Vec<String> {
    v.iter().map(|k| k.as_str().to_owned()).collect()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn kid_is_unique_and_retired_rows_are_kept() {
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
    install_signing_key_schema(&pool).await.expect("schema");
    let store = PgSigningKeyStore::new(pool.clone());

    // 制約と列の型。
    let n: i64 = sqlx::query_scalar(concat!(
        "SELECT count(*) FROM information_schema.table_constraints ",
        "WHERE table_name = 'signing_keys' AND constraint_name = 'signing_keys_kid_key' ",
        "AND constraint_type = 'UNIQUE'"
    ))
    .fetch_one(&pool)
    .await
    .expect("constraint");
    assert_eq!(n, 1);
    let ty: String = sqlx::query_scalar(concat!(
        "SELECT data_type FROM information_schema.columns ",
        "WHERE table_name = 'signing_keys' AND column_name = 'retired_at'"
    ))
    .fetch_one(&pool)
    .await
    .expect("type");
    assert_eq!(ty, "bigint");

    // 登録の重複は行を変えない。
    assert_eq!(
        store
            .register_signing_key(&key("s", SigningAlg::Es256))
            .await,
        Ok(())
    );
    assert_eq!(
        store
            .register_signing_key(&key("s", SigningAlg::Rs256))
            .await,
        ALREADY
    );
    let (alg, state): (String, String) =
        sqlx::query_as("SELECT alg, state FROM signing_keys WHERE kid = 's'")
            .fetch_one(&pool)
            .await
            .expect("row");
    assert_eq!((alg.as_str(), state.as_str()), ("ES256", "standby"));

    // 切替: 退役の行が残り、時刻が入る。
    assert_eq!(
        store
            .switch_active_signing_key(&key("a", SigningAlg::Es256), 10)
            .await,
        Ok(())
    );
    assert_eq!(
        store
            .switch_active_signing_key(&key("b", SigningAlg::Es256), 20)
            .await,
        Ok(())
    );
    let (state, at): (String, Option<i64>) =
        sqlx::query_as("SELECT state, retired_at FROM signing_keys WHERE kid = 'a'")
            .fetch_one(&pool)
            .await
            .expect("retired row");
    assert_eq!((state.as_str(), at), ("retired", Some(20)));
    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM signing_keys")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(total, 3);
    assert_eq!(
        kids(
            store
                .active_signing_keys(SigningAlg::Es256)
                .await
                .expect("active")
        ),
        ["b"]
    );

    // 退役した kid の登録・切替は拒否され、巻き戻って今の有効な鍵は退役にならない（100/100 は #795）。
    assert_eq!(
        store
            .register_signing_key(&key("a", SigningAlg::Es256))
            .await,
        ALREADY
    );
    assert_eq!(
        store
            .switch_active_signing_key(&key("a", SigningAlg::Es256), 30)
            .await,
        ALREADY
    );
    assert_eq!(
        store
            .switch_active_signing_key(&key("s", SigningAlg::Es256), 30)
            .await,
        ALREADY
    );
    assert_eq!(
        kids(
            store
                .active_signing_keys(SigningAlg::Es256)
                .await
                .expect("active")
        ),
        ["b"]
    );
    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM signing_keys")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(total, 3);

    // 方式ごとに独立。
    assert_eq!(
        store
            .switch_active_signing_key(&key("r", SigningAlg::Rs256), 40)
            .await,
        Ok(())
    );
    assert_eq!(
        kids(
            store
                .active_signing_keys(SigningAlg::Rs256)
                .await
                .expect("active")
        ),
        ["r"]
    );
    assert_eq!(
        kids(
            store
                .active_signing_keys(SigningAlg::Es256)
                .await
                .expect("active")
        ),
        ["b"]
    );

    // 有効鍵のない方式への同時の切替: 有効鍵は 1 件だけ残り、負けた側は AlreadyRegistered（AUDB-24。並行の本試験は #797）。
    sqlx::query("DELETE FROM signing_keys WHERE alg = 'RS256'")
        .execute(&pool)
        .await
        .expect("reset");
    let (ka, kb) = (key("c1", SigningAlg::Rs256), key("c2", SigningAlg::Rs256));
    let (ra, rb) = tokio::join!(
        store.switch_active_signing_key(&ka, 50),
        store.switch_active_signing_key(&kb, 50)
    );
    assert!(
        matches!(
            (ra, rb),
            (Ok(()), Ok(())) | (Ok(()), ALREADY) | (ALREADY, Ok(()))
        ),
        "racing switches"
    );
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM signing_keys WHERE alg = 'RS256' AND state = 'active'",
    )
    .fetch_one(&pool)
    .await
    .expect("active count");
    assert_eq!(n, 1);

    pool.close().await;
    running.stop().expect("stops");
}

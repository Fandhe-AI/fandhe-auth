//! 復旧コードの PostgreSQL 参照実装の確認（TASK-590 2/4。AUDB-12）。Docker が要るので `#[ignore]`。
//! 参照実装での合格で、組込み先の実装の合格に数えない（ACPT-7）。同時消費は `tests/recovery_code_contract_pg.rs`（#734）、遅延・変異 M4-1 は同ファイル（#735）。

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};

use fandhe_auth_adapter_pg::{
    PgRecoveryCodeStore, consume_recovery_code_in, install_recovery_code_schema,
};
use fandhe_auth_core::db_contract::{
    PresentedRecoveryCode, PrincipalId, RecoveryCodeId, RecoveryCodeStore, Rejection, StoreError,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use fandhe_auth_secret::SecretString;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

fn rand_secret() -> String {
    (0..4)
        .map(|_| format!("{:016x}", RandomState::new().build_hasher().finish()))
        .collect()
}

fn code(principal: u8, id: u8, secret: &str) -> PresentedRecoveryCode {
    PresentedRecoveryCode::new(
        PrincipalId::new(vec![principal; 16]).expect("principal"),
        RecoveryCodeId::new(vec![id; 16]).expect("id"),
        SecretString::new(secret.to_owned()),
    )
    .expect("code")
}

const REJECTED: Result<(), StoreError> = Err(StoreError::Rejected(Rejection::AlreadyConsumed));

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn recovery_code_is_hashed_and_consumed_once() {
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
    install_recovery_code_schema(&pool).await.expect("schema");

    // (a) 列は 4 つで平文の列が無く、型は bytea・boolean、主キーは 1 件。
    let cols: Vec<(String, String)> = sqlx::query_as(concat!(
        "SELECT column_name::text, data_type::text FROM information_schema.columns ",
        "WHERE table_name = 'recovery_codes' ORDER BY column_name"
    ))
    .fetch_all(&pool)
    .await
    .expect("columns");
    let want = [
        ("code_id", "bytea"),
        ("consumed", "boolean"),
        ("principal_id", "bytea"),
        ("secret_sha256", "bytea"),
    ];
    assert_eq!(cols.len(), want.len());
    for (c, w) in cols.iter().zip(want) {
        assert_eq!((c.0.as_str(), c.1.as_str()), w);
    }
    let pk: i64 = sqlx::query_scalar(concat!(
        "SELECT count(*) FROM information_schema.table_constraints ",
        "WHERE table_name = 'recovery_codes' AND constraint_type = 'PRIMARY KEY' ",
        "AND constraint_name = 'recovery_codes_code_id_key'"
    ))
    .fetch_one(&pool)
    .await
    .expect("pk");
    assert_eq!(pk, 1);

    let store = PgRecoveryCodeStore::new(pool.clone());
    let s1 = rand_secret();
    let c1 = code(1, 10, &s1);
    store.seed_recovery_code(&c1).await.expect("seed");

    // (b) 保存値は独立に計算した SHA-256 と一致し、平文はどの列にも無い。
    let matches: bool = sqlx::query_scalar(
        "SELECT secret_sha256 = sha256(convert_to($1, 'UTF8')) FROM recovery_codes WHERE code_id = $2",
    )
    .bind(&s1)
    .bind(vec![10u8; 16])
    .fetch_one(&pool)
    .await
    .expect("hash");
    assert!(matches);
    let leaked: i64 = sqlx::query_scalar(concat!(
        "SELECT count(*) FROM recovery_codes ",
        "WHERE position(convert_to($1, 'UTF8') IN secret_sha256) > 0 ",
        "OR position(convert_to($1, 'UTF8') IN code_id) > 0 ",
        "OR position(convert_to($1, 'UTF8') IN principal_id) > 0"
    ))
    .bind(&s1)
    .fetch_one(&pool)
    .await
    .expect("leak");
    assert_eq!(leaked, 0);

    // (d) 一様の拒否: 別の本人・不一致・識別部なしは拒否で、持ち主のコードは未消費のまま残る（LIFE-24）。
    assert_eq!(
        store.consume_recovery_code(&code(2, 10, &s1)).await,
        REJECTED
    );
    assert_eq!(
        store
            .consume_recovery_code(&code(1, 10, &rand_secret()))
            .await,
        REJECTED
    );
    assert_eq!(
        store.consume_recovery_code(&code(1, 99, &s1)).await,
        REJECTED
    );
    let consumed: bool =
        sqlx::query_scalar("SELECT consumed FROM recovery_codes WHERE code_id = $1")
            .bind(vec![10u8; 16])
            .fetch_one(&pool)
            .await
            .expect("consumed");
    assert!(!consumed);

    // (c) 持ち主の消費は 1 回目だけ成功する。
    assert_eq!(store.consume_recovery_code(&c1).await, Ok(()));
    assert_eq!(store.consume_recovery_code(&c1).await, REJECTED);

    // (e) 同じトランザクションで呼べる。rollback なら未消費のまま、commit なら消費済み。
    let s2 = rand_secret();
    let c2 = code(1, 11, &s2);
    store.seed_recovery_code(&c2).await.expect("seed 2");
    let mut tx = pool.begin().await.expect("begin");
    assert_eq!(consume_recovery_code_in(&mut *tx, &c2).await, Ok(()));
    tx.rollback().await.expect("rollback");
    let mut tx = pool.begin().await.expect("begin");
    assert_eq!(consume_recovery_code_in(&mut *tx, &c2).await, Ok(()));
    tx.commit().await.expect("commit");
    assert_eq!(store.consume_recovery_code(&c2).await, REJECTED);

    // (f) 同じ識別部の再登録は拒否され、行は 1 コード 1 行のまま。
    assert_eq!(
        store.seed_recovery_code(&c2).await,
        Err(StoreError::Rejected(Rejection::AlreadyRegistered))
    );
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM recovery_codes")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(rows, 2);

    pool.close().await;
    running.stop().expect("stops");
}

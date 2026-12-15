//! 認可コードの発行の PostgreSQL 参照実装の確認（TASK-589 2/8。AUDB-10・AUDB-11）。Docker が要るので `#[ignore]`。
//! 参照実装での合格で、組込み先の実装の合格に数えない（ACPT-7）。交換は #770・#771、契約テストは #772・#773。

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};

use fandhe_auth_adapter_pg::{PgAuthCodeStore, install_auth_code_schema};
use fandhe_auth_core::db_contract::{
    AccessTokenJti, AuthCodeGrantId, AuthCodeStore, AuthCodeValue, IssuedTokenSet, NewAuthCode,
    Rejection, SessionId, StoreError,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use fandhe_auth_secret::SecretString;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

fn rand_secret() -> String {
    (0..4)
        .map(|_| format!("{:016x}", RandomState::new().build_hasher().finish()))
        .collect()
}

fn new_code(value: &str, grant: u8, session: &str, expires: i64) -> NewAuthCode {
    NewAuthCode::new(
        AuthCodeValue::new(SecretString::new(value.to_owned())).expect("value"),
        AuthCodeGrantId::new(vec![grant; 16]).expect("grant"),
        SessionId::new(session).expect("session"),
        expires,
    )
}

const DUPLICATE: Result<(), StoreError> = Err(StoreError::Rejected(Rejection::AlreadyRegistered));

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn auth_code_is_issued_hashed_and_never_overwritten() {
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
    // 認証セッションの表は作らない: 発行はセッションの有効性を条件にしない（AUDB-11）。
    install_auth_code_schema(&pool).await.expect("schema");

    // (a) 列は 5 つで平文の列が無く、型は bytea・bigint・boolean、主キーは 1 件。
    let cols: Vec<(String, String)> = sqlx::query_as(concat!(
        "SELECT column_name::text, data_type::text FROM information_schema.columns ",
        "WHERE table_name = 'auth_codes' ORDER BY column_name"
    ))
    .fetch_all(&pool)
    .await
    .expect("columns");
    let want = [
        ("code_sha256", "bytea"),
        ("consumed", "boolean"),
        ("expires_at_ms", "bigint"),
        ("grant_id", "bytea"),
        ("session_id_sha256", "bytea"),
    ];
    assert_eq!(cols.len(), want.len());
    for (c, w) in cols.iter().zip(want) {
        assert_eq!((c.0.as_str(), c.1.as_str()), w);
    }
    let pk: i64 = sqlx::query_scalar(concat!(
        "SELECT count(*) FROM information_schema.table_constraints ",
        "WHERE table_name = 'auth_codes' AND constraint_type = 'PRIMARY KEY' ",
        "AND constraint_name = 'auth_codes_code_sha256_key'"
    ))
    .fetch_one(&pool)
    .await
    .expect("pk");
    assert_eq!(pk, 1);

    let store = PgAuthCodeStore::new(pool.clone());
    assert_eq!(format!("{store:?}"), "PgAuthCodeStore(..)");

    // (b) 発行で 1 行が入り、保存値は独立に計算した SHA-256 と一致し、平文はどの列にも無い。
    let (c1, s1) = (rand_secret(), rand_secret());
    assert_eq!(
        store.issue_auth_code(&new_code(&c1, 1, &s1, 5_000)).await,
        Ok(())
    );
    let ok: bool = sqlx::query_scalar(concat!(
        "SELECT code_sha256 = sha256(convert_to($1, 'UTF8')) ",
        "AND session_id_sha256 = sha256(convert_to($2, 'UTF8')) ",
        "AND grant_id = $3 AND expires_at_ms = 5000 AND consumed = FALSE ",
        "FROM auth_codes WHERE code_sha256 = sha256(convert_to($1, 'UTF8'))"
    ))
    .bind(&c1)
    .bind(&s1)
    .bind(vec![1u8; 16])
    .fetch_one(&pool)
    .await
    .expect("row");
    assert!(ok);
    let leaked: i64 = sqlx::query_scalar(concat!(
        "SELECT count(*) FROM auth_codes WHERE ",
        "position(convert_to($1, 'UTF8') IN code_sha256) > 0 ",
        "OR position(convert_to($1, 'UTF8') IN grant_id) > 0 ",
        "OR position(convert_to($1, 'UTF8') IN session_id_sha256) > 0 ",
        "OR position(convert_to($2, 'UTF8') IN code_sha256) > 0 ",
        "OR position(convert_to($2, 'UTF8') IN grant_id) > 0 ",
        "OR position(convert_to($2, 'UTF8') IN session_id_sha256) > 0"
    ))
    .bind(&c1)
    .bind(&s1)
    .fetch_one(&pool)
    .await
    .expect("leak");
    assert_eq!(leaked, 0);

    // (c) 同じコードの再発行は別の付与・セッション・期限でも拒否され、行は元のまま 1 件（AUDB-30）。
    assert_eq!(
        store
            .issue_auth_code(&new_code(&c1, 2, &rand_secret(), 9_000))
            .await,
        DUPLICATE
    );
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_codes")
        .fetch_one(&pool)
        .await
        .expect("rows");
    let (grant, exp): (Vec<u8>, i64) =
        sqlx::query_as("SELECT grant_id, expires_at_ms FROM auth_codes")
            .fetch_one(&pool)
            .await
            .expect("row");
    assert_eq!((rows, grant, exp), (1, vec![1u8; 16], 5_000));

    // (d) 消費済みの行と同じ値の再発行も拒否され、未消費に戻らない。
    sqlx::query("UPDATE auth_codes SET consumed = TRUE")
        .execute(&pool)
        .await
        .expect("consume");
    assert_eq!(
        store.issue_auth_code(&new_code(&c1, 1, &s1, 5_000)).await,
        DUPLICATE
    );
    let consumed: bool = sqlx::query_scalar("SELECT consumed FROM auth_codes")
        .fetch_one(&pool)
        .await
        .expect("consumed");
    assert!(consumed);

    // (e) 発行の条件を持たない: セッションの行が無くても、過去・遠い将来の期限でも発行できる。
    for exp in [0_i64, -1, i64::MAX] {
        assert_eq!(
            store
                .issue_auth_code(&new_code(&rand_secret(), 3, &rand_secret(), exp))
                .await,
            Ok(())
        );
    }

    // (f) 交換は #770・#771 まで仮置きで、失敗を返しどの行も変えない（TODO(TASK-589)）。
    let unconsumed: i64 =
        sqlx::query_scalar("SELECT count(*) FROM auth_codes WHERE consumed = FALSE")
            .fetch_one(&pool)
            .await
            .expect("count");
    let issued = IssuedTokenSet::new(
        SecretString::new(rand_secret()),
        AccessTokenJti::new(vec![7; 16]).expect("jti"),
        10_000,
        10_000,
    )
    .expect("issued");
    let value = AuthCodeValue::new(SecretString::new(rand_secret())).expect("value");
    assert_eq!(
        store.exchange_auth_code(&value, 1, &issued).await,
        Err(StoreError::Unknown)
    );
    let after: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_codes WHERE consumed = FALSE")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(after, unconsumed);

    // (g) 誤りの Debug にコードやセッションの値は出ない。
    let dbg = format!(
        "{:?}",
        store.issue_auth_code(&new_code(&c1, 1, &s1, 1)).await
    );
    assert!(!dbg.contains(&c1) && !dbg.contains(&s1));

    pool.close().await;
    running.stop().expect("stops");
}

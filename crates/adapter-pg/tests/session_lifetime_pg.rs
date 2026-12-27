//! `auth_sessions` の期限の 2 つの制約の確認（TASK-223。SESS-18・HOST-17）。Docker が要るので `#[ignore]`。
//! 参照実装での合格で、組込み先の合格にも `SESS-18` の確定にも数えない（ACPT-7）。

use fandhe_auth_adapter_pg::install_session_schema;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

const LIMIT_MS: i64 = 86_400_000;
const AFTER_CREATION: &str = "auth_sessions_expiry_after_creation_check";
const WITHIN_LIMIT: &str = "auth_sessions_lifetime_limit_check";

/// 参照実装を通さない直接の書き込み。`n` は行ごとに違うキー。失敗は（SQLSTATE、制約名）。
async fn insert(pool: &PgPool, n: u8, created: i64, expires: i64) -> Result<(), (String, String)> {
    sqlx::query(
        "INSERT INTO auth_sessions \
        (session_id_sha256, created_at_ms, auth_time_ms, expires_at_ms, last_active_at_ms, idle_timeout_ms) \
        VALUES ($1, $2, $2, $3, $2, 1)",
    )
    .bind(vec![n; 32])
    .bind(created)
    .bind(expires)
    .execute(pool)
    .await
    .map(|_| ())
    .map_err(violation)
}

fn violation(e: sqlx::Error) -> (String, String) {
    let db = e.as_database_error();
    (
        db.and_then(|d| d.code()).unwrap_or_default().into_owned(),
        db.and_then(|d| d.constraint())
            .unwrap_or_default()
            .to_owned(),
    )
}

fn check(name: &str) -> Result<(), (String, String)> {
    Err(("23514".to_owned(), name.to_owned()))
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn lifetime_constraints_reject_out_of_range_rows() {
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
    install_session_schema(&pool).await.expect("schema");

    assert_eq!(insert(&pool, 1, 1_000, 1_000).await, check(AFTER_CREATION));
    assert_eq!(insert(&pool, 2, 1_000, 999).await, check(AFTER_CREATION));
    assert_eq!(
        insert(&pool, 3, 1_000, 1_001 + LIMIT_MS).await,
        check(WITHIN_LIMIT)
    );
    // 差が `bigint` に収まらない組も、桁あふれ（22003）ではなく制約違反になる。
    assert_eq!(
        insert(&pool, 4, i64::MIN, i64::MAX).await,
        check(WITHIN_LIMIT)
    );
    assert_eq!(
        insert(&pool, 5, i64::MAX, i64::MIN).await,
        check(AFTER_CREATION)
    );

    assert_eq!(insert(&pool, 6, 1_000, 1_000 + LIMIT_MS).await, Ok(()));
    assert_eq!(insert(&pool, 7, 1_000, 1_001).await, Ok(()));

    // 書いた後に期限を延ばす更新も同じ制約で落ちる。
    let extended = sqlx::query("UPDATE auth_sessions SET expires_at_ms = expires_at_ms + 1")
        .execute(&pool)
        .await
        .map(|_| ())
        .map_err(violation);
    assert_eq!(extended, check(WITHIN_LIMIT));

    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_sessions")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(rows, 2);

    pool.close().await;
    running.stop().expect("stops");
}

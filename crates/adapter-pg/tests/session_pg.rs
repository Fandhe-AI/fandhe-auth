//! セッションの延長・失効の PostgreSQL 参照実装の確認（TASK-598 2/4。AUDB-21）。Docker が要るので `#[ignore]`。
//! 参照実装での合格で、組込み先の実装の合格に数えない（ACPT-7）。並列の競合は #756、変異は #757。

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};

use fandhe_auth_adapter_pg::{PgSessionStore, install_session_schema};
use fandhe_auth_core::db_contract::{
    ChangeKind, Recorded, Rejection, SessionId, SessionRevocation, SessionScopeAssignment,
    SessionStore, SessionTouchOutcome, StoreError,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

const EXPIRED: Result<SessionTouchOutcome, StoreError> =
    Err(StoreError::Rejected(Rejection::Expired));
const REVOKED: Result<(), StoreError> = Err(StoreError::Rejected(Rejection::AlreadyConsumed));

fn rand_id() -> String {
    (0..3)
        .map(|_| format!("{:016x}", RandomState::new().build_hasher().finish()))
        .collect()
}

fn revocation(id: &SessionId, at: i64) -> Recorded<SessionRevocation> {
    Recorded::new(
        SessionRevocation::new(id.clone(), at),
        ChangeKind::Revocation,
    )
}

async fn row(pool: &PgPool, id: &str) -> (i64, i64, i64, i64, Option<i64>) {
    sqlx::query_as(concat!(
        "SELECT created_at_ms, auth_time_ms, expires_at_ms, last_active_at_ms, revoked_at_ms ",
        "FROM auth_sessions WHERE session_id_sha256 = sha256(convert_to($1, 'UTF8'))"
    ))
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("row")
}

async fn scope_of(pool: &PgPool, id: &str) -> Option<String> {
    sqlx::query_scalar(
        "SELECT scope FROM auth_sessions WHERE session_id_sha256 = sha256(convert_to($1, 'UTF8'))",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("scope")
}

async fn records(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM session_change_records")
        .fetch_one(pool)
        .await
        .expect("records")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn session_touch_and_revoke() {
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
    let store = PgSessionStore::new(pool.clone());

    // (a) 平文の ID の列が無く、保存値は独立に計算した SHA-256 と一致する。
    let cols: Vec<String> = sqlx::query_scalar(concat!(
        "SELECT column_name::text FROM information_schema.columns ",
        "WHERE table_name = 'auth_sessions' ORDER BY column_name"
    ))
    .fetch_all(&pool)
    .await
    .expect("columns");
    assert_eq!(
        cols,
        [
            "auth_time_ms",
            "created_at_ms",
            "expires_at_ms",
            // 無操作の期限の長さ（SESS-19）。
            "idle_timeout_ms",
            "last_active_at_ms",
            "revoked_at_ms",
            "row_id",
            "scope",
            // 個別失効の識別子。そのまま持つ（SESS-29・TASK-231 区分 B）。
            "session_handle",
            "session_id_sha256",
            "session_lineage_id"
        ]
    );
    let s = rand_id();
    let id = SessionId::new(s.clone()).expect("id");
    store.seed_session(&id, 100, 90, 1_000).await.expect("seed");
    let same: bool = sqlx::query_scalar(concat!(
        "SELECT session_id_sha256 = sha256(convert_to($1, 'UTF8')) FROM auth_sessions ",
        "WHERE session_id_sha256 = sha256(convert_to($1, 'UTF8'))"
    ))
    .bind(&s)
    .fetch_one(&pool)
    .await
    .expect("hash");
    assert!(same);
    let leaked: i64 = sqlx::query_scalar(concat!(
        "SELECT count(*) FROM auth_sessions a ",
        "WHERE position(convert_to($1, 'UTF8') IN a.session_id_sha256) > 0 ",
        "OR position($1 IN a::text) > 0"
    ))
    .bind(&s)
    .fetch_one(&pool)
    .await
    .expect("leak");
    assert_eq!(leaked, 0);

    // (b) 延長は last_active だけを変え、絶対期限・作成時刻・auth_time は動かない。
    assert_eq!(
        store.touch_session(&id, 500, touch_interval()).await,
        Ok(SessionTouchOutcome::Recorded)
    );
    assert_eq!(row(&pool, &s).await, (100, 90, 1_000, 500, None));

    // (c) 記録より前の now は間引きの成功で、値を小さくしない。
    assert_eq!(
        store.touch_session(&id, 200, touch_interval()).await,
        Ok(SessionTouchOutcome::Thinned)
    );
    assert_eq!(row(&pool, &s).await.3, 500);

    // (d) 期限の境界: expires-1 は成功、expires 以降は拒否で行は変わらない。
    assert_eq!(
        store.touch_session(&id, 999, touch_interval()).await,
        Ok(SessionTouchOutcome::Recorded)
    );
    assert_eq!(
        store.touch_session(&id, 1_000, touch_interval()).await,
        EXPIRED
    );
    assert_eq!(
        store.touch_session(&id, 1_001, touch_interval()).await,
        EXPIRED
    );
    assert_eq!(row(&pool, &s).await, (100, 90, 1_000, 999, None));

    // (e) 未知の ID は期限切れと同じ拒否。
    let unknown = SessionId::new(rand_id()).expect("id");
    assert_eq!(
        store.touch_session(&unknown, 10, touch_interval()).await,
        EXPIRED
    );
    assert_eq!(
        store.revoke_session(revocation(&unknown, 10)).await,
        REVOKED
    );
    assert_eq!(records(&pool).await, 0);

    // 求める種別の無い記録は、何も変えず失敗にする（HOST-11・HOST-12）。
    let no_revocation = Recorded::new(SessionRevocation::new(id.clone(), 600), ChangeKind::Unlink);
    assert_eq!(
        store.revoke_session(no_revocation).await,
        Err(StoreError::Unknown)
    );
    let no_issuance = Recorded::new(
        SessionScopeAssignment::standard(id.clone(), 600),
        ChangeKind::Revocation,
    );
    assert_eq!(
        store.assign_session_scope(no_issuance).await,
        Err(StoreError::Unknown)
    );
    assert_eq!(row(&pool, &s).await.4, None);
    assert_eq!(scope_of(&pool, &s).await, None);
    assert_eq!(records(&pool).await, 0);

    // (f) 失効は revoked_at と記録（種別ごとに 1 件）を書き、2 回目は拒否で最初の時刻を保つ。
    let rec = Recorded::new(
        SessionRevocation::new(id.clone(), 600),
        ChangeKind::Revocation,
    )
    .with_kind(ChangeKind::Unlink);
    assert_eq!(store.revoke_session(rec).await, Ok(()));
    assert_eq!(row(&pool, &s).await.4, Some(600));
    assert_eq!(records(&pool).await, 2);
    assert_eq!(store.revoke_session(revocation(&id, 700)).await, REVOKED);
    assert_eq!(row(&pool, &s).await.4, Some(600));
    assert_eq!(records(&pool).await, 2);

    // (h) 失効の後の延長は拒否で last_active は変わらない。
    assert_eq!(
        store.touch_session(&id, 700, touch_interval()).await,
        EXPIRED
    );
    assert_eq!(row(&pool, &s).await.3, 999);

    // (g) 記録を書けないときは操作ごと失敗し、状態を残さない（HOST-12）。
    let s2 = rand_id();
    let id2 = SessionId::new(s2.clone()).expect("id");
    store
        .seed_session(&id2, 100, 90, 1_000)
        .await
        .expect("seed 2");
    sqlx::query(
        "ALTER TABLE session_change_records ADD CONSTRAINT never_ok CHECK (at_ms < 0) NOT VALID",
    )
    .execute(&pool)
    .await
    .expect("add check");
    assert_eq!(
        store.revoke_session(revocation(&id2, 800)).await,
        Err(StoreError::Unknown)
    );
    assert_eq!(row(&pool, &s2).await.4, None);
    assert_eq!(records(&pool).await, 2);
    sqlx::query("ALTER TABLE session_change_records DROP CONSTRAINT never_ok")
        .execute(&pool)
        .await
        .expect("drop check");
    assert_eq!(store.revoke_session(revocation(&id2, 800)).await, Ok(()));
    assert_eq!(row(&pool, &s2).await.4, Some(800));

    drop(running);
}

/// 時刻の差が小さいので、最小の間引きを渡す。
fn touch_interval() -> fandhe_auth_core::db_contract::SessionTouchInterval {
    let config = fandhe_auth_core::auth_config::AuthConfig::new()
        .with_session_touch_interval(std::time::Duration::from_millis(1));
    fandhe_auth_core::db_contract::SessionTouchInterval::from_config(&config).expect("interval")
}

//! 同時交換と再提示の契約ケースを PostgreSQL 参照実装に流す（TASK-589 5/8。ADB-3・AUDB-10）。Docker が要るので `#[ignore]`。
//! 参照実装での合格で、組込み先の実装の合格・`AUDB-10` の確定の範囲の拡大に数えない（ACPT-7）。
//! 契約ケースは戻り値と試験専用の読み出しだけを見る。行数の確認はここだけが持つ。

use fandhe_auth_adapter_pg::{
    PgAuthCodeStore, PgSessionStore, install_auth_code_schema, install_session_schema,
};
use fandhe_auth_core::db_contract::{
    AuthCodeGrantId, AuthCodeStore, AuthCodeValue, IssuedTokenSet, NewAuthCode, SessionId,
    StoreError,
};
use fandhe_auth_db_tests::contract::{
    self,
    auth_code::{AuthCodeIssuedReadBack, IssuedCounts},
    session::SessionExpirySeed,
};
use fandhe_auth_db_tests::runner::run_cases;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::future::Future;

/// 孤児規則のための包み。契約の操作と準備は参照実装へ委譲し、読み出しは発行物の表の失効の印を数える。
struct Store {
    codes: PgAuthCodeStore,
    sessions: PgSessionStore,
    pool: PgPool,
}

impl Store {
    fn new(pool: &PgPool) -> Self {
        Self {
            codes: PgAuthCodeStore::new(pool.clone()),
            sessions: PgSessionStore::new(pool.clone()),
            pool: pool.clone(),
        }
    }
}

impl AuthCodeStore for Store {
    fn issue_auth_code(
        &self,
        code: &NewAuthCode,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.codes.issue_auth_code(code)
    }

    fn exchange_auth_code(
        &self,
        code: &AuthCodeValue,
        now_ms: i64,
        issued: &IssuedTokenSet,
    ) -> impl Future<Output = Result<AuthCodeGrantId, StoreError>> + Send {
        self.codes.exchange_auth_code(code, now_ms, issued)
    }
}

impl SessionExpirySeed for Store {
    fn seed_session_with_expiry(
        &self,
        id: &SessionId,
        created_at_ms: i64,
        auth_time_ms: i64,
        expires_at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let sessions = &self.sessions;
        let id = id.clone();
        async move {
            sessions
                .seed_session(&id, created_at_ms, auth_time_ms, expires_at_ms)
                .await
        }
    }
}

/// refresh と jti は同じ行・同じ失効の列なので、2 つの件数は同じ値になる（仮置きの表の形）。
const COUNT: &str = "SELECT count(*), count(*) FILTER (WHERE revoked_at_ms IS NULL) \
    FROM auth_code_issued_tokens WHERE code_sha256 = $1";

impl AuthCodeIssuedReadBack for Store {
    fn count_issued(
        &self,
        code: &AuthCodeValue,
    ) -> impl Future<Output = Result<IssuedCounts, StoreError>> + Send {
        // 平文は DB へ送らない（SECR-23）。
        let hash = sha256(code.secret().expose());
        async move {
            let (stored, live): (i64, i64) = sqlx::query_as(COUNT)
                .bind(hash)
                .fetch_one(&self.pool)
                .await
                .map_err(|_| StoreError::Unknown)?;
            let (stored, live) = (
                usize::try_from(stored).map_err(|_| StoreError::Unknown)?,
                usize::try_from(live).map_err(|_| StoreError::Unknown)?,
            );
            Ok(IssuedCounts {
                stored,
                live_refresh: live,
                live_access_jti: live,
            })
        }
    }
}

fn sha256(s: &str) -> Vec<u8> {
    ring::digest::digest(&ring::digest::SHA256, s.as_bytes())
        .as_ref()
        .to_vec()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn concurrent_exchange_and_replay_leave_no_live_issued_tokens() {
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
    install_session_schema(&pool).await.expect("session schema");
    install_auth_code_schema(&pool).await.expect("schema");

    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &contract::auth_code::cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (2, 0));

    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_codes")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(total, 200);
    let unconsumed: i64 =
        sqlx::query_scalar("SELECT count(*) FROM auth_codes WHERE consumed = FALSE")
            .fetch_one(&pool)
            .await
            .expect("unconsumed count");
    assert_eq!(unconsumed, 0);
    let issued: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_code_issued_tokens")
        .fetch_one(&pool)
        .await
        .expect("issued count");
    assert_eq!(issued, 200);
    let live: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM auth_code_issued_tokens WHERE revoked_at_ms IS NULL",
    )
    .fetch_one(&pool)
    .await
    .expect("live count");
    assert_eq!(live, 0);

    pool.close().await;
    running.stop().expect("stops");
}

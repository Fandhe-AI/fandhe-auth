//! 認証済みの要求あたりの DB の往復を数える（TASK-625 3/6。AUDB-59）。`AUDB-60`（照会の時間）は移管済みで、実行は組込み先。
//! 接続単位の `log_statement=all` を 100 要求の間だけ有効にし、コンテナのログの文の行を数える。
//! Docker が要るので `#[ignore]`。参照実装での合格で、組込み先の合格・`AUDB-59` の確定に数えない（ACPT-7）。
//! ログの行の中身は件数にするだけで、出力・誤りに載せない（SECR-23・SECR-24）。

mod common;

use fandhe_auth_adapter_pg::{
    PgRevocationStore, PgSessionStore, install_revocation_schema, install_session_schema,
};
use fandhe_auth_core::db_contract::{PresentedSession, PrincipalId, SessionId, SessionStore};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::process::Command;
use std::time::{Duration, Instant};

const REQUESTS: usize = 100;
const NOW: i64 = 150;
const PAGE_SQL: &str = "SELECT count(*) FROM session_principals WHERE principal_id = $1";
// 窓ごとに目印 2 件と RESET 1 件が、窓の外の文として記録に残る。
const OUTSIDE_PER_WINDOW: usize = 3;
// 窓の外で流す要求（ログは off で、数に入らない）。
const OUTSIDE_REQUESTS: usize = 5;

/// 旧い経路: 有効判定 → 本人の引き当ての 2 文（session_principal_pg.rs と同じ組み方）。
async fn old_auth(pool: &PgPool, id: &SessionId, now: i64) -> Option<Vec<u8>> {
    let hash = common::sha256(id.expose());
    let row: Option<(i64,)> = sqlx::query_as(concat!(
        "SELECT row_id FROM auth_sessions ",
        "WHERE session_id_sha256 = $1 AND revoked_at_ms IS NULL AND $2 < expires_at_ms"
    ))
    .bind(hash)
    .bind(now)
    .fetch_optional(pool)
    .await
    .expect("live");
    let (row_id,) = row?;
    sqlx::query_scalar("SELECT principal_id FROM session_principals WHERE session_row_id = $1")
        .bind(row_id)
        .fetch_optional(pool)
        .await
        .expect("principal")
}

/// ページの内容の代わりの 1 文（本人の ID は `$1` で渡す。AUDB-43）。
async fn page(pool: &PgPool, principal: &[u8]) {
    let n: i64 = sqlx::query_scalar(PAGE_SQL)
        .bind(principal)
        .fetch_one(pool)
        .await
        .expect("page");
    assert!(n >= 1);
}

async fn marker(pool: &PgPool, sql: &'static str) {
    sqlx::query(sql).execute(pool).await.expect("marker");
}

/// コンテナのログ（標準エラー）から文の行（execute / statement）だけを取る。
fn statement_lines(container: &str) -> Vec<String> {
    let out = Command::new("docker")
        .args(["logs", container])
        .output()
        .expect("docker logs");
    // 標準エラーの本文は出さない（SECR-23・SECR-24）。
    assert!(
        out.status.success(),
        "docker logs failed: status={}",
        out.status
    );
    String::from_utf8_lossy(&out.stderr)
        .lines()
        .filter(|l| l.contains("LOG:  execute ") || l.contains("LOG:  statement: "))
        .map(str::to_owned)
        .collect()
}

/// 終わりの目印の後に最終の RESET の行が現れるまで、上限付きで待つ（ログは非同期。現れなければ失敗）。
fn wait_for_lines(container: &str, last_marker: &str) -> Vec<String> {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let lines = statement_lines(container);
        let done = lines
            .iter()
            .position(|l| l.contains(last_marker))
            .is_some_and(|i| {
                lines[i + 1..]
                    .iter()
                    .any(|l| l.contains("RESET log_statement"))
            });
        if done {
            return lines;
        }
        assert!(Instant::now() < deadline, "log marker not found");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// 2 つの目印の行の間（目印は含まない）の文の数。
fn between(lines: &[String], begin: &str, end: &str) -> usize {
    let b = lines
        .iter()
        .position(|l| l.contains(begin))
        .expect("begin marker");
    let e = lines
        .iter()
        .position(|l| l.contains(end))
        .expect("end marker");
    assert!(b < e, "marker order");
    e - b - 1
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn round_trips_drop_from_three_to_two() {
    let db = Database::new(DatabaseConfig::new());
    let handle = db.endpoint_handle();
    let container = format!("{}-postgres-1", db.project());
    let running = Harness::start(HarnessConfig::new().with(Box::new(db))).expect("harness starts");
    let ep = handle.get().expect("endpoint");
    let opts = PgConnectOptions::new()
        .host(&ep.host)
        .port(ep.port)
        .username(&ep.user)
        .database(&ep.dbname)
        .password(ep.password.expose())
        .ssl_mode(PgSslMode::Require);
    // 接続 1 本・取得のたびの確認なし: SET が測る接続だけに掛かり、確認の文が数に入らない。
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .min_connections(1)
        .test_before_acquire(false)
        .connect_with(opts)
        .await
        .expect("connect");
    install_session_schema(&pool).await.expect("schema");
    install_revocation_schema(&pool).await.expect("schema");
    let sessions = PgSessionStore::new(pool.clone());
    let seeds = PgRevocationStore::new(pool.clone());

    let me = PrincipalId::new(vec![1; 8]).expect("principal");
    seeds.seed_principal(&me).await.expect("p");
    let presented =
        PresentedSession::new(SecretString::new(common::rand_secret())).expect("presented");
    let id = sessions.session_id_for_presented(&presented);
    sessions
        .seed_session(&id, 100, 90, 1_000)
        .await
        .expect("seed");
    seeds.seed_session_principal(&id, &me).await.expect("owner");

    let new_request = || async {
        let a = sessions
            .authenticate_session(&presented, NOW)
            .await
            .expect("auth")
            .expect("some");
        assert!(a.principal().as_bytes() == me.as_bytes());
        page(&pool, a.principal().as_bytes()).await;
    };
    let old_request = || async {
        let got = old_auth(&pool, &id, NOW).await.expect("some");
        assert!(got == me.as_bytes());
        page(&pool, &got).await;
    };

    // 温め: 準備済みの文をキャッシュさせ、定常の回数を数える。
    old_request().await;
    new_request().await;
    for _ in 0..OUTSIDE_REQUESTS {
        new_request().await;
    }

    // 窓: 値の束縛をログに出さない設定のあと、全文のログを 100 要求の間だけ有効にする。
    marker(&pool, "SET log_parameter_max_length = 0").await;
    marker(&pool, "SET log_statement = 'all'").await;
    marker(&pool, "SELECT 'fa-task625-begin-old'").await;
    for _ in 0..REQUESTS {
        old_request().await;
    }
    marker(&pool, "SELECT 'fa-task625-end-old'").await;
    marker(&pool, "RESET log_statement").await;

    marker(&pool, "SET log_statement = 'all'").await;
    marker(&pool, "SELECT 'fa-task625-begin-new'").await;
    for _ in 0..REQUESTS {
        new_request().await;
    }
    marker(&pool, "SELECT 'fa-task625-end-new'").await;
    marker(&pool, "RESET log_statement").await;

    // 窓の外（log off）。ログの到達を待たず、設定が none に戻ったことを直接確かめる。
    let mode: String = sqlx::query_scalar("SHOW log_statement")
        .fetch_one(&pool)
        .await
        .expect("show");
    assert_eq!(mode, "none");
    for _ in 0..OUTSIDE_REQUESTS {
        new_request().await;
    }
    // ログは非同期に届くので、終わりの目印と最終の RESET の行が現れるまで待つ。
    let lines = wait_for_lines(&container, "fa-task625-end-new");

    let old = between(&lines, "fa-task625-begin-old", "fa-task625-end-old");
    let new = between(&lines, "fa-task625-begin-new", "fa-task625-end-new");
    println!("statements per {REQUESTS} requests: old={old} new={new}");
    assert_eq!(old, 3 * REQUESTS);
    assert_eq!(new, 2 * REQUESTS);
    assert_eq!(old / REQUESTS, 3);
    assert_eq!(new / REQUESTS, 2);
    // 窓の外の文（温め・窓の外の要求・スキーマ）は記録に残らない。
    let total = lines.len();
    println!("statement lines in the whole log: {total}");
    assert_eq!(total, old + new + 2 * OUTSIDE_PER_WINDOW);
    drop(lines);
    drop(running);
}

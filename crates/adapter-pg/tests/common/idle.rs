//! 復元の前に、認証 DB のセッションがサーバー側で終わるのを待つ（TASK-510 5/8。試験専用）。
//!
//! `pool.close()` はクライアント側の切断までで、backend の終了を待たない。`FORCE` なしの
//! `DROP DATABASE` との競合を避けるため、`template1` から数える。

use std::time::{Duration, Instant};

use fandhe_auth_it_harness::DatabaseEndpoint;
use sqlx::postgres::{PgConnectOptions, PgSslMode};
use sqlx::{ConnectOptions, Connection};

const LIMIT: Duration = Duration::from_secs(30);

/// `ep` の DB へのクライアント接続が 0 になるまで待つ。閉じ忘れは時間切れで失敗にする。
pub async fn wait_sessions_gone(ep: &DatabaseEndpoint) {
    let mut conn = PgConnectOptions::new()
        .host(&ep.host)
        .port(ep.port)
        .username(&ep.user)
        .database("template1")
        .password(ep.password.expose())
        .ssl_mode(PgSslMode::Require)
        .connect()
        .await
        .expect("connect for session count");
    let start = Instant::now();
    loop {
        let n: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity WHERE datname = $1 AND backend_type = 'client backend'",
        )
        .bind(&ep.dbname)
        .fetch_one(&mut conn)
        .await
        .expect("session count");
        if n == 0 {
            break;
        }
        assert!(start.elapsed() < LIMIT, "sessions remain");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    conn.close().await.expect("close");
}

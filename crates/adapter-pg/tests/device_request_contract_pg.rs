//! デバイスコードの契約ケース 4 件を PostgreSQL 参照実装に流す（TASK-591。ADB-5・AUDB-13）。Docker が要るので `#[ignore]`。
//! 参照実装での合格で、組込み先の実装の合格・`AUDB-13` の確定に数えない（ACPT-7）。
//! 契約ケースは戻り値と読む口だけを見る。行の確認はここだけが持ち、ID の先頭の 1 バイトでケースを見分ける。

use fandhe_auth_adapter_pg::{PgDeviceRequestStore, install_device_request_schema};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::runner::run_cases;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn contract_cases_leave_the_expected_rows() {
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
    install_device_request_schema(&pool).await.expect("schema");

    let report = run_cases(
        "adapter-pg",
        || PgDeviceRequestStore::new(pool.clone()),
        &contract::device_request::cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (4, 0));

    // 先頭の 1 バイトで見分ける。0xA5: 同時の承認・拒否、0xA6: 承認の後の交換、0xA7: 拒否・期限切れの後の交換、0xA8: 逆行。
    let per_tag: Vec<(i32, i64)> = sqlx::query_as(
        "SELECT get_byte(request_id, 0), count(*) FROM device_requests GROUP BY 1 ORDER BY 1",
    )
    .fetch_all(&pool)
    .await
    .expect("tag count");
    assert_eq!(
        per_tag,
        vec![(0xA5, 100), (0xA6, 100), (0xA7, 4), (0xA8, 15)]
    );

    let undecided: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM device_requests WHERE get_byte(request_id, 0) = 165 \
        AND state NOT IN ('approved', 'denied')",
    )
    .fetch_one(&pool)
    .await
    .expect("state count");
    assert_eq!(undecided, 0);

    // 期限切れは保存せず時刻から導くので、期限に達した行は元の状態のまま残る。
    let states: Vec<(i32, String, i64)> = sqlx::query_as(
        "SELECT get_byte(request_id, 0), state, count(*) FROM device_requests \
        WHERE get_byte(request_id, 0) <> 165 GROUP BY 1, 2 ORDER BY 1, 2",
    )
    .fetch_all(&pool)
    .await
    .expect("state per tag");
    let want = [
        (0xA6, "exchanged", 100),
        (0xA7, "approved", 1),
        (0xA7, "denied", 1),
        (0xA7, "pending", 2),
        (0xA8, "approved", 5),
        (0xA8, "denied", 3),
        (0xA8, "exchanged", 3),
        (0xA8, "pending", 4),
    ];
    let want: Vec<(i32, String, i64)> = want
        .iter()
        .map(|(t, s, n)| (*t, s.to_string(), *n))
        .collect();
    assert_eq!(states, want);

    pool.close().await;
    running.stop().expect("stops");
}

/// DGRT-23・SECR-34: ユーザーコードの一意性ケース 4 件を流し、有効な要求の間の重複が 0 件であること。
/// 参照実装での合格で、`DGRT-23` の確定に数えない（ACPT-7）。既存の試験と別の DB で流す。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn user_code_cases_leave_no_live_duplicates() {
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
        .max_connections(64)
        .connect_with(opts)
        .await
        .expect("connect");
    install_device_request_schema(&pool).await.expect("schema");

    let report = run_cases(
        "adapter-pg",
        || PgDeviceRequestStore::new(pool.clone()),
        &contract::device_request::user_code_cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (4, 0));

    // 有効（待機・承認）な行で、同じ HMAC を持つ組が 0 件。
    let dup: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM (SELECT user_code_hmac FROM device_requests \
        WHERE user_code_hmac IS NOT NULL AND state IN ('pending', 'approved') \
        GROUP BY user_code_hmac HAVING count(*) > 1) d",
    )
    .fetch_one(&pool)
    .await
    .expect("dup count");
    assert_eq!(dup, 0);

    // 印ごとの行数: 衝突の 2 本は保存されず、競合は試行ごとに 1 件、異なる HMAC は全て保存、同じ ID は 1 件。
    let per_tag: Vec<(i32, i64)> = sqlx::query_as(
        "SELECT get_byte(request_id, 0), count(*) FROM device_requests GROUP BY 1 ORDER BY 1",
    )
    .fetch_all(&pool)
    .await
    .expect("tag count");
    let want = vec![(0xA9, 1), (0xAA, 100), (0xAB, 256), (0xAC, 1)];
    assert_eq!(per_tag, want);

    pool.close().await;
    running.stop().expect("stops");
}

//! 外部ログインの進行中の状態の PostgreSQL 参照実装の確認（TASK-793 4/6。AUDB-73）。Docker が要るので `#[ignore]`。
//! 参照実装での合格で、組込み先の実装の合格・`AUDB-73` の確定に数えない（ACPT-7）。core の trait にはまだつないでいない。
//! 「2 プロセス」は接続プールを分けた 2 つの store で表す（OS のプロセスの分離は 5/6 の受け持ち）。
//! 本体の中の `nonce`・結び付けの値・`code_verifier` の保存形は core の直列化の担当で、ここでは確かめない。

use std::sync::Arc;

use fandhe_auth_adapter_pg::{
    PgConsumeOutcome, PgFlowKey, PgFlowPayload, PgFlowStateStore, PgPutOutcome,
    install_flow_state_schema,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use tokio::sync::Barrier;

fn key(n: u8) -> PgFlowKey {
    PgFlowKey::new(vec![n; 32]).expect("key")
}

fn payload(n: u8) -> PgFlowPayload {
    PgFlowPayload::new(vec![n, 1, 2, 3]).expect("payload")
}

async fn state_of(pool: &PgPool, n: u8) -> (bool, bool) {
    sqlx::query_as::<_, (bool, bool)>(
        "SELECT consumed, payload IS NULL FROM flow_states WHERE state_key = $1",
    )
    .bind(vec![n; 32])
    .fetch_one(pool)
    .await
    .expect("state")
}

fn opts(ep: &fandhe_auth_it_harness::DatabaseEndpoint) -> PgConnectOptions {
    PgConnectOptions::new()
        .host(&ep.host)
        .port(ep.port)
        .username(&ep.user)
        .database(&ep.dbname)
        .password(ep.password.expose())
        .ssl_mode(PgSslMode::Require)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn flow_state_put_and_consume_on_postgres() {
    let db = Database::new(DatabaseConfig::new());
    let handle = db.endpoint_handle();
    let running = Harness::start(HarnessConfig::new().with(Box::new(db))).expect("harness starts");
    let ep = handle.get().expect("endpoint");
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect_with(opts(&ep))
        .await
        .expect("connect");
    install_flow_state_schema(&pool).await.expect("schema");

    for (col, want) in [
        ("expires_at_ms", "bigint"),
        ("state_key", "bytea"),
        ("payload", "bytea"),
    ] {
        let ty: String = sqlx::query_scalar(concat!(
            "SELECT data_type FROM information_schema.columns ",
            "WHERE table_name = 'flow_states' AND column_name = $1"
        ))
        .bind(col)
        .fetch_one(&pool)
        .await
        .expect("column type");
        assert_eq!(ty, want);
    }

    let store = PgFlowStateStore::new(pool.clone());

    // 往復と再提示。消費の後は印だけが残る。
    assert_eq!(
        store.put(&key(1), 1000, &payload(1)).await,
        Ok(PgPutOutcome::Stored)
    );
    match store.consume_once(&key(1), 999).await {
        Ok(PgConsumeOutcome::Consumed {
            expires_at_ms,
            payload: p,
        }) => {
            assert_eq!(expires_at_ms, 1000);
            assert_eq!(p.expose(), "01010203");
        }
        other => panic!("unexpected: {other:?}"),
    }
    assert!(matches!(
        store.consume_once(&key(1), 999).await,
        Ok(PgConsumeOutcome::AlreadyConsumed)
    ));
    assert_eq!(state_of(&pool, 1).await, (true, true));

    // 上書きしない。消費済みも未消費に戻らない。
    assert_eq!(
        store.put(&key(1), 5000, &payload(9)).await,
        Ok(PgPutOutcome::AlreadyExists)
    );
    assert_eq!(state_of(&pool, 1).await, (true, true));
    store.put(&key(2), 2000, &payload(2)).await.expect("put 2");
    assert_eq!(
        store.put(&key(2), 9000, &payload(9)).await,
        Ok(PgPutOutcome::AlreadyExists)
    );
    let exp: i64 = sqlx::query_scalar("SELECT expires_at_ms FROM flow_states WHERE state_key = $1")
        .bind(vec![2u8; 32])
        .fetch_one(&pool)
        .await
        .expect("exp");
    assert_eq!(exp, 2000);

    // 期限: exp 以後は期限切れで、本体を消して消費済みにする。時刻を戻しても取り出せない。
    for (n, now) in [(4u8, 2000), (5, 2001), (6, i64::MAX - 1)] {
        store.put(&key(n), 2000, &payload(n)).await.expect("put");
        assert!(matches!(
            store.consume_once(&key(n), now).await,
            Ok(PgConsumeOutcome::Expired)
        ));
        assert_eq!(state_of(&pool, n).await, (true, true));
        assert!(matches!(
            store.consume_once(&key(n), 1999).await,
            Ok(PgConsumeOutcome::AlreadyConsumed)
        ));
    }
    assert!(matches!(
        store.consume_once(&key(2), 1999).await,
        Ok(PgConsumeOutcome::Consumed { .. })
    ));
    // 消費済みは時刻によらず消費済み。
    for now in [i64::MIN, 0, 9999, i64::MAX - 1] {
        assert!(matches!(
            store.consume_once(&key(2), now).await,
            Ok(PgConsumeOutcome::AlreadyConsumed)
        ));
    }
    // 過去側の時刻は有効。
    store.put(&key(3), 100, &payload(3)).await.expect("put 3");
    assert!(matches!(
        store.consume_once(&key(3), -5).await,
        Ok(PgConsumeOutcome::Consumed { .. })
    ));

    // 未保存。
    assert!(matches!(
        store.consume_once(&key(9), 0).await,
        Ok(PgConsumeOutcome::NotFound)
    ));

    pool.close().await;
    running.stop().expect("stops");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn flow_state_concurrent_consume_has_exactly_one_winner_and_no_plaintext() {
    let db = Database::new(DatabaseConfig::new());
    let handle = db.endpoint_handle();
    let running = Harness::start(HarnessConfig::new().with(Box::new(db))).expect("harness starts");
    let ep = handle.get().expect("endpoint");
    let mk = || async {
        PgPoolOptions::new()
            .max_connections(32)
            .connect_with(opts(&ep))
            .await
            .expect("connect")
    };
    let (pool_a, pool_b) = (mk().await, mk().await);
    install_flow_state_schema(&pool_a).await.expect("schema");
    let stores = [
        Arc::new(PgFlowStateStore::new(pool_a.clone())),
        Arc::new(PgFlowStateStore::new(pool_b.clone())),
    ];

    // 試験専用の疑似の state の平文。組込み先の `StateKeyPort` の代わりに鍵なしの SHA-256 で鍵にする。
    let plain = |n: u8| format!("test-state-plain-{n:03}").into_bytes();
    let derived = |n: u8| {
        ring::digest::digest(&ring::digest::SHA256, &plain(n))
            .as_ref()
            .to_vec()
    };

    const KEYS: u8 = 20;
    let mut executed = 0usize;
    for n in 0..KEYS {
        let k = Arc::new(PgFlowKey::new(derived(n)).expect("key"));
        let body = PgFlowPayload::new(vec![n, 7, 7]).expect("payload");
        stores[0].put(&k, 10_000, &body).await.expect("put");
        let barrier = Arc::new(Barrier::new(64));
        let mut tasks = Vec::new();
        for i in 0..64 {
            let (s, k, b) = (stores[i % 2].clone(), k.clone(), barrier.clone());
            tasks.push(tokio::spawn(async move {
                b.wait().await;
                s.consume_once(&k, 5_000).await
            }));
        }
        let (mut won, mut lost) = (0, 0);
        for t in tasks {
            executed += 1;
            match t.await.expect("join") {
                Ok(PgConsumeOutcome::Consumed { payload, .. }) => {
                    assert_eq!(payload.expose(), format!("{n:02x}0707"));
                    won += 1;
                }
                Ok(PgConsumeOutcome::AlreadyConsumed) => lost += 1,
                other => panic!("unexpected: {other:?}"),
            }
        }
        assert_eq!((won, lost), (1, 63));
    }
    assert_eq!(executed, usize::from(KEYS) * 64);

    let remaining: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM flow_states WHERE NOT consumed OR payload IS NOT NULL",
    )
    .fetch_one(&pool_a)
    .await
    .expect("count");
    assert_eq!(remaining, 0);

    // 全表の走査: state の平文（生と 16 進）の一致が 0 件。
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM flow_states")
        .fetch_one(&pool_a)
        .await
        .expect("rows");
    assert_eq!(rows, i64::from(KEYS));
    for n in 0..KEYS {
        let hex: String = plain(n).iter().map(|b| format!("{b:02x}")).collect();
        let hits: i64 = sqlx::query_scalar(concat!(
            "SELECT count(*) FROM flow_states t WHERE position($1::bytea in t.state_key) > 0 ",
            "OR position($1::bytea in coalesce(t.payload, ''::bytea)) > 0 ",
            "OR row_to_json(t)::text LIKE '%' || $2 || '%' ",
            "OR row_to_json(t)::text LIKE '%' || convert_from($1::bytea, 'UTF8') || '%'"
        ))
        .bind(plain(n))
        .bind(hex)
        .fetch_one(&pool_a)
        .await
        .expect("scan");
        assert_eq!(hits, 0);
    }

    pool_a.close().await;
    pool_b.close().await;
    running.stop().expect("stops");
}

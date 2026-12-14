//! PostgreSQL 参照実装の冪等な発行の確認（TASK-604 2/6。AUDB-28）。Docker が要るので `#[ignore]`。
//! 逐次の正常系と、接続を確かめられない発行（3/6）と照会（4/6）。参照実装での合格で、組込み先の実装の合格に数えない（ACPT-7）。

use fandhe_auth_adapter_pg::{PgIssuanceStore, install_issuance_schema};
use fandhe_auth_core::db_contract::{
    IssuanceOutcome, IssuanceRequestId, IssuanceStore, NewIssuance, StoreError,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

fn issuance(b: u8) -> NewIssuance {
    NewIssuance::new(IssuanceRequestId::new(vec![b; 16]).expect("id"))
}

async fn count(pool: &sqlx::PgPool, b: u8) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM issuances WHERE request_id = $1")
        .bind(vec![b; 16])
        .fetch_one(pool)
        .await
        .expect("count")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn issue_is_idempotent_on_the_request_id_unique_constraint() {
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
    install_issuance_schema(&pool).await.expect("schema");

    let ty: String = sqlx::query_scalar(concat!(
        "SELECT data_type FROM information_schema.columns ",
        "WHERE table_name = 'issuances' AND column_name = 'request_id'"
    ))
    .fetch_one(&pool)
    .await
    .expect("id type");
    assert_eq!(ty, "bytea");
    let uniq: i64 = sqlx::query_scalar(concat!(
        "SELECT count(*) FROM information_schema.table_constraints ",
        "WHERE table_name = 'issuances' AND constraint_type = 'UNIQUE' ",
        "AND constraint_name = 'issuances_request_id_key'"
    ))
    .fetch_one(&pool)
    .await
    .expect("constraint");
    assert_eq!(uniq, 1);
    // 台帳（operation_id）を使わない（AUDB-28）。
    let ledger: i64 = sqlx::query_scalar(concat!(
        "SELECT count(*) FROM information_schema.columns ",
        "WHERE table_name = 'issuances' AND column_name = 'operation_id'"
    ))
    .fetch_one(&pool)
    .await
    .expect("ledger");
    assert_eq!(ledger, 0);

    let store = PgIssuanceStore::new(pool.clone());
    let mut succeeded = vec![];
    // 照会（4/6）: 発行の前は false、読み取りだけで行を作らない。
    for _ in 0..2 {
        assert_eq!(
            store.issuance_exists(issuance(1).request_id()).await,
            Ok(false)
        );
    }
    assert_eq!(count(&pool, 1).await, 0);
    let first = store.issue_with_request_id(&issuance(1)).await;
    assert_eq!(first, Ok(IssuanceOutcome::Issued));
    succeeded.push(1u8);
    for _ in 0..2 {
        assert_eq!(
            store.issuance_exists(issuance(1).request_id()).await,
            Ok(true)
        );
    }
    assert_eq!(count(&pool, 1).await, 1);
    for _ in 0..2 {
        assert_eq!(
            store.issue_with_request_id(&issuance(1)).await,
            Ok(IssuanceOutcome::AlreadyIssued)
        );
    }
    assert_eq!(
        store.issue_with_request_id(&issuance(2)).await,
        Ok(IssuanceOutcome::Issued)
    );
    succeeded.push(2);
    assert_eq!((count(&pool, 1).await, count(&pool, 2).await), (1, 1));
    // 成功を返した要求 ID は全て DB に 1 行ある（成功なのに行が無い件数は 0。AUDB-28）。
    for b in succeeded {
        assert_eq!(count(&pool, b).await, 1);
    }

    pool.close().await;
    running.stop().expect("stops");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn unconfirmed_issue_is_unknown_and_writes_nothing() {
    let db = Database::new(DatabaseConfig::new());
    let handle = db.endpoint_handle();
    let running = Harness::start(HarnessConfig::new().with(Box::new(db))).expect("harness starts");
    let ep = handle.get().expect("endpoint");

    let opts = || {
        PgConnectOptions::new()
            .host(&ep.host)
            .port(ep.port)
            .username(&ep.user)
            .database(&ep.dbname)
            .password(ep.password.expose())
            .ssl_mode(PgSslMode::Require)
    };
    let issuing = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(opts())
        .await
        .expect("connect");
    let checking = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(opts())
        .await
        .expect("connect");
    install_issuance_schema(&issuing).await.expect("schema");

    // 未検証（TASK-604）: commit 後・応答を受ける前の接続断は、故障注入（応答を捨てる中継）が要るためここでは流さない。
    // 単体の試験 `lost_connection_errors_are_unknown` で Io 等のエラーが `Unknown` になることだけ確かめる。5/6（#825）で足す。
    // 閉じた接続プールでは応答を確かめられない。成功にも再試行にも倒さず `Unknown`（AUDB-28）。
    issuing.close().await;
    let store = PgIssuanceStore::new(issuing);
    assert_eq!(
        store.issue_with_request_id(&issuance(9)).await,
        Err(StoreError::Unknown)
    );
    assert_eq!(count(&checking, 9).await, 0);
    // 閉じたプールでの照会は `false` に倒さず `Unknown`。別のプールでは未反映が `false`。
    assert_eq!(
        store.issuance_exists(issuance(9).request_id()).await,
        Err(StoreError::Unknown)
    );
    let fresh = PgIssuanceStore::new(checking.clone());
    assert_eq!(
        fresh.issuance_exists(issuance(9).request_id()).await,
        Ok(false)
    );
    assert_eq!(
        fresh.issue_with_request_id(&issuance(9)).await,
        Ok(IssuanceOutcome::Issued)
    );
    assert_eq!(count(&checking, 9).await, 1);

    checking.close().await;
    running.stop().expect("stops");
}

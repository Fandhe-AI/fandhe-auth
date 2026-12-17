//! PostgreSQL 参照実装の冪等な発行の確認（TASK-604 2/6。AUDB-28）。Docker が要るので `#[ignore]`。
//! 逐次の正常系と、接続を確かめられない発行（3/6）と照会（4/6）。参照実装での合格で、組込み先の実装の合格に数えない（ACPT-7）。

use fandhe_auth_adapter_pg::{PgIssuanceStore, install_issuance_schema};
use fandhe_auth_core::db_contract::{
    IssuanceOutcome, IssuanceRequestId, IssuanceStore, IssuedClientId, NewIssuance,
    PrincipalClientIssuance, PrincipalId, StoreError,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

fn record(principal: u8, client: u8) -> PrincipalClientIssuance {
    PrincipalClientIssuance::new(
        PrincipalId::new(vec![principal; 16]).expect("principal"),
        IssuedClientId::new(vec![client; 16]).expect("client"),
        1_000,
    )
}

fn issuance(b: u8) -> NewIssuance {
    issuance_for(b, 0xA1, 0xC1)
}

fn issuance_for(b: u8, principal: u8, client: u8) -> NewIssuance {
    NewIssuance::new(
        IssuanceRequestId::new(vec![b; 16]).expect("id"),
        record(principal, client),
    )
}

async fn pair_count(pool: &sqlx::PgPool, principal: u8, client: u8) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM principal_client_issuances WHERE principal_id = $1 AND client_id = $2",
    )
    .bind(vec![principal; 16])
    .bind(vec![client; 16])
    .fetch_one(pool)
    .await
    .expect("pair count")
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

    // commit 後・応答の前の切断と commit 前の切断は `issuance_disconnect_pg.rs`（TASK-604 5/6）。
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

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn principal_client_record_is_one_row_per_pair() {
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

    // AUDB-67: 一意の制約が 1 つある。
    let uniq: i64 = sqlx::query_scalar(concat!(
        "SELECT count(*) FROM information_schema.table_constraints ",
        "WHERE table_name = 'principal_client_issuances' AND constraint_type = 'UNIQUE' ",
        "AND constraint_name = 'principal_client_issuances_key'"
    ))
    .fetch_one(&pool)
    .await
    .expect("constraint");
    assert_eq!(uniq, 1);

    let store = PgIssuanceStore::new(pool.clone());
    // 同じ組で別の要求 ID の発行を重ねても、すべて Issued で記録は 1 行。
    for b in 10..15u8 {
        assert_eq!(
            store
                .issue_with_request_id(&issuance_for(b, 0xA2, 0xC2))
                .await,
            Ok(IssuanceOutcome::Issued)
        );
    }
    assert_eq!(pair_count(&pool, 0xA2, 0xC2).await, 1);
    // 同じ要求 ID の再発行は AlreadyIssued で、記録は増えない。
    assert_eq!(
        store
            .issue_with_request_id(&issuance_for(10, 0xA2, 0xC2))
            .await,
        Ok(IssuanceOutcome::AlreadyIssued)
    );
    assert_eq!(pair_count(&pool, 0xA2, 0xC2).await, 1);
    // 同じ要求 ID で別の組: AlreadyIssued で、新しい組の記録は書かれない。
    assert_eq!(
        store
            .issue_with_request_id(&issuance_for(10, 0xA9, 0xC9))
            .await,
        Ok(IssuanceOutcome::AlreadyIssued)
    );
    assert_eq!(pair_count(&pool, 0xA9, 0xC9).await, 0);
    // 別のクライアント・別の本人は別の行。
    for (b, p, c) in [(20u8, 0xA2u8, 0xC3u8), (21, 0xA3, 0xC2)] {
        assert_eq!(
            store.issue_with_request_id(&issuance_for(b, p, c)).await,
            Ok(IssuanceOutcome::Issued)
        );
        assert_eq!(pair_count(&pool, p, c).await, 1);
    }
    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM principal_client_issuances")
        .fetch_one(&pool)
        .await
        .expect("total");
    assert_eq!(total, 3);

    pool.close().await;
    running.stop().expect("stops");
}

/// AUDB-67・RVPG-25: 本人の記録だけを引き、未発行の本人は空で、引いても行は変わらない。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn issued_clients_are_read_per_principal_without_writes() {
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

    let store = PgIssuanceStore::new(pool.clone());
    for (b, p, c) in [
        (1u8, 0xA4u8, 0xC4u8),
        (2, 0xA4, 0xC4),
        (3, 0xA5, 0xC4),
        (4, 0xA5, 0xC5),
    ] {
        assert_eq!(
            store.issue_with_request_id(&issuance_for(b, p, c)).await,
            Ok(IssuanceOutcome::Issued)
        );
    }
    let rows = |pool: sqlx::PgPool| async move {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM principal_client_issuances")
            .fetch_one(&pool)
            .await
            .expect("rows")
    };
    let before = rows(pool.clone()).await;
    let principal = |b: u8| PrincipalId::new(vec![b; 16]).expect("principal");
    let client = |b: u8| IssuedClientId::new(vec![b; 16]).expect("client");

    let got = store
        .issued_clients_of_principal(&principal(0xA4))
        .await
        .expect("read");
    assert_eq!(got, vec![client(0xC4)]);
    let mut got = store
        .issued_clients_of_principal(&principal(0xA5))
        .await
        .expect("read");
    got.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    assert_eq!(got, vec![client(0xC4), client(0xC5)]);
    assert_eq!(
        store.issued_clients_of_principal(&principal(0xA6)).await,
        Ok(Vec::new())
    );
    assert_eq!(rows(pool.clone()).await, before);

    pool.close().await;
    running.stop().expect("stops");
}

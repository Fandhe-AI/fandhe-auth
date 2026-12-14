//! PostgreSQL 参照実装のデバイスコードの遷移の確認（TASK-591 2/4。AUDB-13）。Docker が要るので `#[ignore]`。
//! 逐次の範囲だけ。同時の承認・拒否は `device_request_contract_pg.rs`、交換・変異は #747。参照実装での合格で、組込み先の実装の合格に数えない（ACPT-7）。

use fandhe_auth_adapter_pg::{PgDeviceRequestStore, install_device_request_schema};
use fandhe_auth_core::db_contract::{
    DeviceRequestId, DeviceRequestState as S, DeviceRequestStore, NewDeviceRequest, Rejection,
    StoreError,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

const EXP: i64 = 1_000;
const ALREADY: Result<(), StoreError> = Err(StoreError::Rejected(Rejection::AlreadyConsumed));
const EXPIRED: Result<(), StoreError> = Err(StoreError::Rejected(Rejection::Expired));

fn rid(b: u8) -> DeviceRequestId {
    DeviceRequestId::new(vec![b; 16]).expect("id")
}

async fn start(store: &PgDeviceRequestStore, b: u8) {
    store
        .start_device_request(&NewDeviceRequest::new(rid(b), EXP))
        .await
        .expect("start");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn transitions_are_one_way_and_expiry_is_derived_from_the_argument() {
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
    install_device_request_schema(&pool).await.expect("schema");

    // 列の型と一意制約。
    let ty: String = sqlx::query_scalar(concat!(
        "SELECT data_type FROM information_schema.columns ",
        "WHERE table_name = 'device_requests' AND column_name = 'request_id'"
    ))
    .fetch_one(&pool)
    .await
    .expect("id type");
    assert_eq!(ty, "bytea");
    let ty: String = sqlx::query_scalar(concat!(
        "SELECT data_type FROM information_schema.columns ",
        "WHERE table_name = 'device_requests' AND column_name = 'expires_at'"
    ))
    .fetch_one(&pool)
    .await
    .expect("expiry type");
    assert_eq!(ty, "bigint");
    let uniq: i64 = sqlx::query_scalar(concat!(
        "SELECT count(*) FROM information_schema.table_constraints ",
        "WHERE table_name = 'device_requests' AND constraint_type = 'UNIQUE' ",
        "AND constraint_name = 'device_requests_request_id_key'"
    ))
    .fetch_one(&pool)
    .await
    .expect("constraint");
    assert_eq!(uniq, 1);

    let store = PgDeviceRequestStore::new(pool.clone());

    // 作成と重複。上書きしない。
    start(&store, 1).await;
    assert_eq!(
        store
            .start_device_request(&NewDeviceRequest::new(rid(1), 9_999))
            .await,
        Err(StoreError::Rejected(Rejection::AlreadyRegistered))
    );
    assert_eq!(
        store.device_request_state(&rid(1), 0).await,
        Ok(Some(S::Pending))
    );
    assert_eq!(
        store.device_request_state(&rid(1), 2_000).await,
        Ok(Some(S::Expired))
    );

    // 待機中の交換は拒否。承認 → 承認の再実行・拒否は拒否。承認 → 交換は成功。交換の再実行・拒否は拒否。
    assert_eq!(store.exchange_device_request(&rid(1), 0).await, ALREADY);
    assert_eq!(store.approve_device_request(&rid(1), 0).await, Ok(()));
    assert_eq!(store.approve_device_request(&rid(1), 0).await, ALREADY);
    assert_eq!(store.deny_device_request(&rid(1), 0).await, ALREADY);
    assert_eq!(
        store.device_request_state(&rid(1), 0).await,
        Ok(Some(S::Approved))
    );
    assert_eq!(store.exchange_device_request(&rid(1), 0).await, Ok(()));
    assert_eq!(store.exchange_device_request(&rid(1), 0).await, ALREADY);
    assert_eq!(store.deny_device_request(&rid(1), 0).await, ALREADY);
    // 終端は時刻によらず終端のまま。
    assert_eq!(
        store.approve_device_request(&rid(1), EXP + 1).await,
        ALREADY
    );
    assert_eq!(
        store.device_request_state(&rid(1), EXP + 1).await,
        Ok(Some(S::Exchanged))
    );

    // 拒否の後の交換は拒否。
    start(&store, 2).await;
    assert_eq!(store.deny_device_request(&rid(2), 0).await, Ok(()));
    assert_eq!(store.exchange_device_request(&rid(2), 0).await, ALREADY);
    assert_eq!(store.approve_device_request(&rid(2), 0).await, ALREADY);
    assert_eq!(
        store.device_request_state(&rid(2), 0).await,
        Ok(Some(S::Denied))
    );

    // 期限の境界: exp-1 は有効、exp と exp+1 は期限切れで状態を変えない。
    start(&store, 3).await;
    assert_eq!(store.approve_device_request(&rid(3), EXP).await, EXPIRED);
    assert_eq!(store.deny_device_request(&rid(3), EXP + 1).await, EXPIRED);
    assert_eq!(
        store.device_request_state(&rid(3), EXP - 1).await,
        Ok(Some(S::Pending))
    );
    assert_eq!(store.approve_device_request(&rid(3), EXP - 1).await, Ok(()));
    assert_eq!(store.exchange_device_request(&rid(3), EXP).await, EXPIRED);
    assert_eq!(
        store.device_request_state(&rid(3), EXP - 1).await,
        Ok(Some(S::Approved))
    );

    // 保存されていない ID。
    assert_eq!(store.approve_device_request(&rid(9), 0).await, ALREADY);
    assert_eq!(store.device_request_state(&rid(9), 0).await, Ok(None));

    pool.close().await;
    running.stop().expect("stops");
}

//! PostgreSQL 参照実装の一覧・ハンドルの引き当て・カウンタの更新・名前の変更（TASK-606 2/6・3/6。AUDB-45）。Docker が要るので `#[ignore]`。
//! 参照実装での合格で、組込み先の実装の合格に数えない（ACPT-7）。

use fandhe_auth_adapter_pg::{
    PgCredentialStore, PgWebauthnStateStore, install_schema, install_webauthn_state_schema,
};
use fandhe_auth_core::db_contract::{
    CredentialId, CredentialName, CredentialStore, NewCredential, PrincipalHandle, PrincipalId,
    Rejection, StoreError, WebauthnState, WebauthnStateId, WebauthnStatePayload,
    WebauthnStateStore,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

fn pid(b: u8) -> PrincipalId {
    PrincipalId::new(vec![b; 16]).expect("principal")
}

fn cid(b: u8) -> CredentialId {
    CredentialId::new(vec![b; 32]).expect("credential id")
}

fn handle(s: &str) -> PrincipalHandle {
    PrincipalHandle::new(s).expect("handle")
}

async fn snapshot(pool: &PgPool) -> (Vec<(Vec<u8>, Vec<u8>, Option<String>, i64)>, i64) {
    let creds = sqlx::query_as(
        "SELECT credential_id, principal_id, name, sign_count FROM credentials ORDER BY credential_id",
    )
    .fetch_all(pool)
    .await
    .expect("snapshot");
    let handles = sqlx::query_scalar("SELECT count(*) FROM principal_handles")
        .fetch_one(pool)
        .await
        .expect("handles");
    (creds, handles)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn list_and_handle_lookup() {
    let db = Database::new(DatabaseConfig::new());
    let ep_handle = db.endpoint_handle();
    let running = Harness::start(HarnessConfig::new().with(Box::new(db))).expect("harness starts");
    let ep = ep_handle.get().expect("endpoint");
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
    install_schema(&pool).await.expect("schema");
    let store = PgCredentialStore::new(pool.clone());

    let ty = |col: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, String>(concat!(
                "SELECT data_type FROM information_schema.columns ",
                "WHERE table_name = 'credentials' AND column_name = $1"
            ))
            .bind(col)
            .fetch_one(&pool)
            .await
            .expect("column type")
        }
    };
    assert_eq!(ty("sign_count").await, "bigint");
    assert_eq!(ty("name").await, "text");
    let uniq: i64 = sqlx::query_scalar(concat!(
        "SELECT count(*) FROM information_schema.table_constraints ",
        "WHERE table_name = 'principal_handles' AND constraint_type = 'UNIQUE' ",
        "AND constraint_name = 'principal_handles_handle_key'"
    ))
    .fetch_one(&pool)
    .await
    .expect("constraint");
    assert_eq!(uniq, 1);

    // 一覧: 本人 1 に 2 件、本人 2 に 1 件。
    for (p, c) in [(1u8, 10u8), (1, 11), (2, 20)] {
        store
            .register_credential(&NewCredential::new(pid(p), cid(c)))
            .await
            .expect("register");
    }
    let mut ids: Vec<Vec<u8>> = store
        .list_credentials(&pid(1))
        .await
        .expect("list")
        .iter()
        .map(|c| c.credential_id().as_bytes().to_vec())
        .collect();
    ids.sort();
    assert_eq!(ids, vec![vec![10u8; 32], vec![11u8; 32]]);
    assert_eq!(store.list_credentials(&pid(9)).await, Ok(vec![]));

    // 登録の直後の名前なし・カウンタ 0。
    let one = &store.list_credentials(&pid(2)).await.expect("list")[0];
    assert!(one.name().is_none());
    assert_eq!(one.sign_count(), 0);

    // 準備として SQL で入れた名前と上限のカウンタがそのまま返る。
    sqlx::query(
        "UPDATE credentials SET name = 'key', sign_count = 4294967295 WHERE credential_id = $1",
    )
    .bind(vec![20u8; 32])
    .execute(&pool)
    .await
    .expect("prep");
    let got = &store.list_credentials(&pid(2)).await.expect("list")[0];
    assert_eq!(got.name().map(|n| n.as_str()), Some("key"));
    assert_eq!(got.sign_count(), u32::MAX);

    // 引き当て。
    store
        .seed_handle(&handle("alice"), &pid(1))
        .await
        .expect("seed");
    assert_eq!(
        store.find_principal_by_handle(&handle("alice")).await,
        Ok(Some(pid(1)))
    );
    assert_eq!(
        store.find_principal_by_handle(&handle("nobody")).await,
        Ok(None)
    );
    assert_eq!(
        store.find_principal_by_handle(&handle("ALICE")).await,
        Ok(None)
    );
    assert_eq!(
        store.seed_handle(&handle("alice"), &pid(2)).await,
        Err(StoreError::Unknown)
    );

    // 複数に一致したら誰も返さない。
    sqlx::query("ALTER TABLE principal_handles DROP CONSTRAINT principal_handles_handle_key")
        .execute(&pool)
        .await
        .expect("drop");
    store
        .seed_handle(&handle("alice"), &pid(2))
        .await
        .expect("dup seed");
    assert_eq!(
        store.find_principal_by_handle(&handle("alice")).await,
        Ok(None)
    );

    // 読み取りは行を変えない。
    let before = snapshot(&pool).await;
    store.list_credentials(&pid(1)).await.expect("list");
    store
        .find_principal_by_handle(&handle("alice"))
        .await
        .expect("find");
    assert_eq!(snapshot(&pool).await, before);

    pool.close().await;
    running.stop().expect("stops");
}

fn cname(s: &str) -> CredentialName {
    CredentialName::new(s.to_owned()).expect("name")
}

async fn connect(max: u32) -> (PgPool, fandhe_auth_it_harness::RunningHarness) {
    let db = Database::new(DatabaseConfig::new());
    let ep_handle = db.endpoint_handle();
    let running = Harness::start(HarnessConfig::new().with(Box::new(db))).expect("harness starts");
    let ep = ep_handle.get().expect("endpoint");
    let opts = PgConnectOptions::new()
        .host(&ep.host)
        .port(ep.port)
        .username(&ep.user)
        .database(&ep.dbname)
        .password(ep.password.expose())
        .ssl_mode(PgSslMode::Require);
    let pool = PgPoolOptions::new()
        .max_connections(max)
        .connect_with(opts)
        .await
        .expect("connect");
    install_schema(&pool).await.expect("schema");
    install_webauthn_state_schema(&pool)
        .await
        .expect("state schema");
    (pool, running)
}

async fn counts(store: &PgCredentialStore, p: u8) -> Vec<(Vec<u8>, Option<String>, u32)> {
    store
        .list_credentials(&pid(p))
        .await
        .expect("list")
        .iter()
        .map(|c| {
            (
                c.credential_id().as_bytes().to_vec(),
                c.name().map(|n| n.as_str().to_owned()),
                c.sign_count(),
            )
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn sign_count_update_is_conditional() {
    let (pool, running) = connect(8).await;
    let store = PgCredentialStore::new(pool.clone());
    for (p, c) in [(1u8, 10u8), (2, 20)] {
        store
            .register_credential(&NewCredential::new(pid(p), cid(c)))
            .await
            .expect("register");
    }
    store
        .rename_credential(&pid(1), &cid(10), &cname("k"))
        .await
        .expect("rename");
    let reused = Err(StoreError::Rejected(Rejection::Reused));

    assert_eq!(store.update_sign_count(&pid(1), &cid(10), 0).await, Ok(()));
    assert_eq!(counts(&store, 1).await[0].2, 0);
    assert_eq!(store.update_sign_count(&pid(1), &cid(10), 5).await, Ok(()));
    assert_eq!(counts(&store, 1).await[0].2, 5);

    let before = snapshot(&pool).await;
    for n in [5u32, 4, 0] {
        assert_eq!(store.update_sign_count(&pid(1), &cid(10), n).await, reused);
    }
    let unknown = store.update_sign_count(&pid(1), &cid(99), 9).await;
    let other = store.update_sign_count(&pid(2), &cid(10), 9).await;
    assert_eq!(unknown, reused);
    assert_eq!(other, unknown);
    assert_eq!(snapshot(&pool).await, before);

    // 名前は変わらない。上限と、上限の再提示。
    assert_eq!(
        store.update_sign_count(&pid(1), &cid(10), u32::MAX).await,
        Ok(())
    );
    assert_eq!(
        store.update_sign_count(&pid(1), &cid(10), u32::MAX).await,
        reused
    );
    assert_eq!(
        counts(&store, 1).await,
        vec![(vec![10u8; 32], Some("k".to_owned()), u32::MAX)]
    );

    // 同じ値の同時更新は成功がちょうど 1 件。
    let mut tasks = Vec::new();
    for _ in 0..16 {
        let s = PgCredentialStore::new(pool.clone());
        tasks.push(tokio::spawn(async move {
            s.update_sign_count(&pid(2), &cid(20), 7).await
        }));
    }
    let mut ok = 0;
    for t in tasks {
        match t.await.expect("join") {
            Ok(()) => ok += 1,
            r => assert_eq!(r, reused),
        }
    }
    assert_eq!(ok, 1);

    // 異なる値の同時更新でも最終値は最大で、減らない。
    let mut tasks = Vec::new();
    for n in 8..=40u32 {
        let s = PgCredentialStore::new(pool.clone());
        tasks.push(tokio::spawn(async move {
            s.update_sign_count(&pid(2), &cid(20), n).await
        }));
    }
    for t in tasks {
        match t.await.expect("join") {
            Ok(()) => {}
            r => assert_eq!(r, reused),
        }
    }
    assert_eq!(counts(&store, 2).await[0].2, 40);

    pool.close().await;
    running.stop().expect("stops");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn rename_does_not_touch_state_or_counter() {
    let (pool, running) = connect(4).await;
    let store = PgCredentialStore::new(pool.clone());
    let states = PgWebauthnStateStore::new(pool.clone());
    for (p, c) in [(1u8, 10u8), (2, 20)] {
        store
            .register_credential(&NewCredential::new(pid(p), cid(c)))
            .await
            .expect("register");
    }
    store
        .update_sign_count(&pid(1), &cid(10), 3)
        .await
        .expect("count");
    let sid = WebauthnStateId::new(vec![1; 16]).expect("id");
    states
        .issue_webauthn_state(&WebauthnState::new(
            sid.clone(),
            1000,
            WebauthnStatePayload::new(vec![1, 2, 3]).expect("payload"),
        ))
        .await
        .expect("issue");
    let state_snap = || async {
        sqlx::query_as::<_, (Vec<u8>, i64, Vec<u8>, bool)>(
            "SELECT state_id, expires_at_ms, payload, consumed FROM webauthn_states",
        )
        .fetch_all(&pool)
        .await
        .expect("states")
    };
    let before = state_snap().await;

    assert_eq!(
        store
            .rename_credential(&pid(1), &cid(10), &cname("a"))
            .await,
        Ok(())
    );
    assert_eq!(
        store
            .rename_credential(&pid(1), &cid(10), &cname("a"))
            .await,
        Ok(())
    );
    assert_eq!(
        counts(&store, 1).await,
        vec![(vec![10u8; 32], Some("a".to_owned()), 3)]
    );

    let other_before = counts(&store, 2).await;
    let rejected = Err(StoreError::Rejected(Rejection::AlreadyConsumed));
    let other = store
        .rename_credential(&pid(1), &cid(20), &cname("x"))
        .await;
    let unknown = store
        .rename_credential(&pid(1), &cid(99), &cname("x"))
        .await;
    assert_eq!(other, rejected);
    assert_eq!(unknown, other);
    assert_eq!(counts(&store, 2).await, other_before);
    assert_eq!(state_snap().await, before);

    assert!(states.consume_webauthn_state(&sid, 999).await.is_ok());
    assert_eq!(
        states.consume_webauthn_state(&sid, 999).await.err(),
        Some(StoreError::Rejected(Rejection::AlreadyConsumed))
    );

    pool.close().await;
    running.stop().expect("stops");
}

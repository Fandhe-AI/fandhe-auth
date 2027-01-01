//! 失効 4 口と outbox の記録の PostgreSQL 参照実装の確認（TASK-602 2/6。AUDB-62）。Docker が要るので `#[ignore]`。
//! 正常系だけ。失敗の注入は #802、変異 M13-1 は db-tests の `tests/mutation/revocation_notice_m13_1.rs`（PG の全数は TASK-627）。参照実装での合格で、組込み先の合格にも `AUDB-62` の確定にも数えない（ACPT-7）。
//! 試験の数値は要件の値ではない。失敗メッセージに ID・`jti` の値を出さない（SECR-23〜27）。

use std::collections::{HashMap, HashSet};
use std::num::NonZeroU32;

mod common;
use common::rand_secret;

use fandhe_auth_adapter_pg::{
    PgCredentialStore, PgRevocationStore, PgSessionStore, install_revocation_schema,
};
use fandhe_auth_core::db_contract::{
    ActingSessionAfter, ActingSessionCondition, AgentRegistrationId, AgentRegistrationRevocation,
    AuthenticatedSession, ChangeKind, CredentialId, CredentialRevocation, CredentialStore,
    NewCredential, OutboxEntryId, OutboxJti, OutboxSenderId, OwnSessionRevocation, PrincipalId,
    PrincipalRevocation, Recorded, Rejection, RevocationStore, SessionHandle, SessionId,
    SessionRevocation, StoreError,
};
use fandhe_auth_core::db_contract::{PrincipalSessionsRevocation, SessionStore};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

const REJECTED: Result<(), StoreError> = Err(StoreError::Rejected(Rejection::AlreadyConsumed));

fn pid(b: u8) -> PrincipalId {
    PrincipalId::new(vec![b; 4]).expect("principal")
}

fn rec<C>(c: C) -> Recorded<C> {
    Recorded::new(c, ChangeKind::Revocation)
}

async fn count(pool: &PgPool, table: &'static str) -> i64 {
    let sql = match table {
        "revocation_change_records" => "SELECT count(*) FROM revocation_change_records",
        "outbox_notices" => "SELECT count(*) FROM outbox_notices",
        _ => "SELECT count(*) FROM revocation_notice_targets",
    };
    sqlx::query_scalar(sql)
        .fetch_one(pool)
        .await
        .expect("count")
}

async fn revoked_sessions(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM auth_sessions WHERE revoked_at_ms IS NOT NULL")
        .fetch_one(pool)
        .await
        .expect("revoked")
}

/// (失効した登録, 記録, 通知, 対応表) の件数。
async fn counts(pool: &PgPool) -> (i64, i64, i64, i64) {
    let agents: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM agent_registrations WHERE revoked_at_ms IS NOT NULL",
    )
    .fetch_one(pool)
    .await
    .expect("agents");
    (
        agents,
        count(pool, "revocation_change_records").await,
        count(pool, "outbox_notices").await,
        count(pool, "revocation_notice_targets").await,
    )
}

/// 貸し出せる通知が無くなるまで取り出し、`entry_id` と `jti` の対応を返す。
async fn drain_leases(store: &PgRevocationStore, now_ms: i64) -> HashMap<OutboxEntryId, OutboxJti> {
    let sender = OutboxSenderId::new(vec![1]).expect("sender");
    let lease = NonZeroU32::new(60_000).expect("lease");
    let mut seen = HashMap::new();
    while let Some(notice) = store
        .lease_outbox_notice(&sender, now_ms, lease)
        .await
        .expect("lease")
    {
        let old = seen.insert(notice.entry_id().clone(), notice.jti().clone());
        assert!(old.is_none(), "leased twice");
    }
    seen
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn revoke_with_notice_happy_paths() {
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
    install_revocation_schema(&pool).await.expect("schema");
    let sessions = PgSessionStore::new(pool.clone());
    let store = PgRevocationStore::new(pool.clone());
    let creds = PgCredentialStore::new(pool.clone());

    // 本人 A: セッション 3 件 × クライアント 2 件、認証手段 1 件、登録 2 件。本人 B: セッション 1 件。
    let (a, b) = (pid(1), pid(2));
    let mut sids = Vec::new();
    let mut raw_sids = Vec::new();
    for owner in [&a, &a, &a, &b] {
        let raw = rand_secret(); // SECR-23: 実行時に生成する
        let sid = SessionId::new(raw.clone()).expect("sid");
        raw_sids.push(raw);
        sessions
            .seed_standard_session(&sid, 1, 1, 100_000)
            .await
            .expect("seed");
        store
            .seed_session_principal(&sid, owner)
            .await
            .expect("owner");
        for c in [b"client-1".as_slice(), b"client-2".as_slice()] {
            store.seed_session_client(&sid, c).await.expect("client");
        }
        sids.push(sid);
    }
    let cid = CredentialId::new(vec![9; 4]).expect("cred");
    creds
        .register_credential(&NewCredential::new(a.clone(), cid.clone()))
        .await
        .expect("credential");
    let (g1, g2) = (
        AgentRegistrationId::new(vec![7; 4]).expect("g1"),
        AgentRegistrationId::new(vec![8; 4]).expect("g2"),
    );
    store
        .seed_agent_registration(&g1, &a, b"agent-client-1")
        .await
        .expect("g1");
    store
        .seed_agent_registration(&g2, &b, b"agent-client-2")
        .await
        .expect("g2");

    // (a) セッション: 失効 1・記録 1・通知 2（クライアント分）で、通知は全部対応表にある。
    assert_eq!(
        store
            .revoke_session_with_notice(rec(SessionRevocation::new(sids[0].clone(), 10)))
            .await,
        Ok(())
    );
    assert_eq!(revoked_sessions(&pool).await, 1);
    assert_eq!(counts(&pool).await, (0, 1, 2, 2));
    // 2 回目と未知の ID は同じ拒否で、どの件数も変わらない。
    assert_eq!(
        store
            .revoke_session_with_notice(rec(SessionRevocation::new(sids[0].clone(), 11)))
            .await,
        REJECTED
    );
    let unknown = SessionId::new(rand_secret()).expect("sid");
    assert_eq!(
        store
            .revoke_session_with_notice(rec(SessionRevocation::new(unknown, 11)))
            .await,
        REJECTED
    );
    assert_eq!(revoked_sessions(&pool).await, 1);
    assert_eq!(counts(&pool).await, (0, 1, 2, 2));

    // (c) 認証手段: keep の sid は失効せず通知 0。他のセッションは失効して通知が残る。登録は変わらない。
    let keep = ActingSessionAfter::Keep;
    let acting = |sid: &SessionId, who: &PrincipalId, at_ms| {
        let current = AuthenticatedSession::new(sid.clone(), who.clone());
        ActingSessionCondition::new(current, at_ms)
    };
    let other = CredentialRevocation::new(acting(&sids[3], &b, 20), cid.clone(), keep);
    assert_eq!(
        store.revoke_credential_with_notice(rec(other)).await,
        REJECTED
    );
    let unknown_cred = CredentialId::new(vec![5; 4]).expect("cred");
    let unknown = CredentialRevocation::new(acting(&sids[1], &a, 20), unknown_cred, keep);
    assert_eq!(
        store.revoke_credential_with_notice(rec(unknown)).await,
        REJECTED
    );
    assert_eq!(counts(&pool).await, (0, 1, 2, 2));
    let rev = CredentialRevocation::new(acting(&sids[1], &a, 21), cid.clone(), keep);
    assert_eq!(
        store.revoke_credential_with_notice(rec(rev.clone())).await,
        Ok(())
    );
    assert_eq!(revoked_sessions(&pool).await, 2); // sids[0] と sids[2]
    let kept: Option<i64> =
        sqlx::query_scalar("SELECT revoked_at_ms FROM auth_sessions WHERE session_id_sha256 = $1")
            .bind(common::sha256(&raw_sids[1]))
            .fetch_one(&pool)
            .await
            .expect("kept");
    assert_eq!(kept, None);
    assert_eq!(counts(&pool).await, (0, 2, 4, 4));
    assert_eq!(
        store.revoke_credential_with_notice(rec(rev)).await,
        REJECTED
    );
    assert_eq!(counts(&pool).await, (0, 2, 4, 4));

    // (d) エージェントの登録: 通知ちょうど 1 件で client が登録の値と一致。もう一つは未失効。
    assert_eq!(
        store
            .revoke_agent_registration_with_notice(rec(AgentRegistrationRevocation::new(
                g2.clone(),
                30
            )))
            .await,
        Ok(())
    );
    assert_eq!(counts(&pool).await, (1, 3, 5, 5));
    let client: Vec<u8> = sqlx::query_scalar(
        "SELECT client_id FROM revocation_notice_targets WHERE agent_registration_id = $1",
    )
    .bind(g2.as_bytes())
    .fetch_one(&pool)
    .await
    .expect("target");
    assert_eq!(client, b"agent-client-2");
    assert_eq!(
        store
            .revoke_agent_registration_with_notice(rec(AgentRegistrationRevocation::new(
                g2.clone(),
                31
            )))
            .await,
        REJECTED
    );
    let unknown_g = AgentRegistrationId::new(vec![6; 4]).expect("g");
    assert_eq!(
        store
            .revoke_agent_registration_with_notice(rec(AgentRegistrationRevocation::new(
                unknown_g, 31
            )))
            .await,
        REJECTED
    );
    assert_eq!(counts(&pool).await, (1, 3, 5, 5));

    // (b) 本人 A: 残りの未失効セッション（sids[1]）と登録 g1 が失効し、通知は 2 + 1 件。2 回目は通知が増えない。
    assert_eq!(
        store
            .revoke_principal_with_notice(rec(PrincipalRevocation::new(a.clone(), 40)))
            .await,
        Ok(())
    );
    assert_eq!(counts(&pool).await, (2, 4, 8, 8));
    assert_eq!(
        store
            .revoke_principal_with_notice(rec(PrincipalRevocation::new(a.clone(), 41)))
            .await,
        Ok(())
    );
    assert_eq!(counts(&pool).await, (2, 5, 8, 8));
    // 未知の本人は拒否で何も変わらず、対象が 0 件の既知の本人は成功。
    assert_eq!(
        store
            .revoke_principal_with_notice(rec(PrincipalRevocation::new(pid(77), 42)))
            .await,
        REJECTED
    );
    assert_eq!(counts(&pool).await, (2, 5, 8, 8));
    let empty = pid(3);
    store.seed_principal(&empty).await.expect("principal");
    assert_eq!(
        store
            .revoke_principal_with_notice(rec(PrincipalRevocation::new(empty, 43)))
            .await,
        Ok(())
    );
    assert_eq!(counts(&pool).await, (2, 6, 8, 8));

    // (f) 通知は既存の貸出で取り出せ、jti は outbox に保存した値と一致し、取り直しで変わらない（RVPG-8）。
    let leased = store
        .lease_outbox_notice(
            &OutboxSenderId::new(vec![1]).expect("sender"),
            1_000,
            NonZeroU32::new(60_000).expect("lease"),
        )
        .await
        .expect("lease")
        .expect("one notice");
    let stored: i64 =
        sqlx::query_scalar("SELECT count(*) FROM outbox_notices WHERE entry_id = $1 AND jti = $2")
            .bind(leased.entry_id().as_bytes())
            .bind(leased.jti().as_bytes())
            .fetch_one(&pool)
            .await
            .expect("stored");
    assert_eq!(stored, 1);
    let mut first = drain_leases(&store, 1_000).await;
    first.insert(leased.entry_id().clone(), leased.jti().clone());
    // 期限切れの後に全件を取り直す。取り出す順序は保証されないので対応表で比べる。
    let again = drain_leases(&store, 61_000).await;
    assert_eq!((first.len(), again.len()), (8, 8));
    assert!(first == again, "jti changed on re-lease");
    assert_eq!(again.values().collect::<HashSet<_>>().len(), 8);

    // (g) どの表にも平文のセッション ID の列が無い。
    let plain: i64 = sqlx::query_scalar(concat!(
        "SELECT count(*) FROM information_schema.columns ",
        "WHERE table_name IN ('session_principals','session_token_clients','credential_revocations',",
        "'agent_registrations','revocation_change_records','revocation_notice_targets','outbox_notices') ",
        "AND column_name IN ('session_id','sid','session_id_plain')"
    ))
    .fetch_one(&pool)
    .await
    .expect("columns");
    assert_eq!(plain, 0);

    drop(running);
}

/// TASK-608 2/8: 本人の全セッションの失効と一覧（AUDB-47・SESS-28）。参照実装での合格で、確定の根拠にしない（ACPT-7）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn principal_sessions_revoke_and_list() {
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
    install_revocation_schema(&pool).await.expect("schema");
    let sessions = PgSessionStore::new(pool.clone());
    let store = PgRevocationStore::new(pool.clone());

    // 本人 A: セッション 3 件（うち 1 件は期限切れ）× クライアント 2 件。本人 B: 1 件。
    let (a, b) = (pid(1), pid(2));
    let mut sids = Vec::new();
    for (owner, exp) in [(&a, 100_000), (&a, 100_000), (&a, 5), (&b, 100_000)] {
        let sid = SessionId::new(rand_secret()).expect("sid"); // SECR-23: 実行時に生成する
        // 他の端末の失効は、残すセッションに通常のスコープを求める（`SESS-28`）。
        sessions
            .seed_standard_session(&sid, 1, 1, exp)
            .await
            .expect("seed");
        store
            .seed_session_principal(&sid, owner)
            .await
            .expect("owner");
        for c in [b"client-1".as_slice(), b"client-2".as_slice()] {
            store.seed_session_client(&sid, c).await.expect("client");
        }
        sids.push(sid);
    }

    // 一覧: 期限切れ・他の本人の行は出ない。is_current は自分の有効な 1 件だけ。未知の本人は空。
    let list = sessions
        .list_principal_sessions(&a, Some(&sids[0]), 10)
        .await
        .expect("list");
    assert_eq!(list.len(), 2);
    assert_eq!(list.iter().filter(|s| s.is_current()).count(), 1);
    let foreign = sessions
        .list_principal_sessions(&a, Some(&sids[3]), 10)
        .await
        .expect("list");
    assert!(foreign.iter().all(|s| !s.is_current()));
    assert!(
        sessions
            .list_principal_sessions(&pid(9), None, 10)
            .await
            .expect("list")
            .is_empty()
    );

    // 本人 B の行は変わらない。失効は未失効の 3 件（期限切れも未失効）の
    // うち keep 以外で、通知はクライアントごと。
    assert_eq!(
        store
            .revoke_principal_sessions_with_notice(rec(PrincipalSessionsRevocation::new(
                a.clone(),
                Some(sids[0].clone()),
                20
            )))
            .await,
        Ok(())
    );
    assert_eq!(revoked_sessions(&pool).await, 2); // sids[1] と sids[2]
    assert_eq!(counts(&pool).await, (0, 1, 4, 4));
    let after = sessions
        .list_principal_sessions(&a, Some(&sids[0]), 21)
        .await
        .expect("list");
    assert_eq!(after.len(), 1);
    assert!(after[0].is_current());
    // 2 回目は成功で何も増えない。未知の本人は拒否で何も変わらない。
    assert_eq!(
        store
            .revoke_principal_sessions_with_notice(rec(PrincipalSessionsRevocation::new(
                a.clone(),
                Some(sids[0].clone()),
                22
            )))
            .await,
        Ok(())
    );
    assert_eq!(counts(&pool).await.2, 4);
    assert_eq!(
        store
            .revoke_principal_sessions_with_notice(rec(PrincipalSessionsRevocation::new(
                pid(9),
                None,
                23
            )))
            .await,
        REJECTED
    );
    assert_eq!(revoked_sessions(&pool).await, 2);
    // keep なしなら残りも失効し、本人 B は残る。
    assert_eq!(
        store
            .revoke_principal_sessions_with_notice(rec(PrincipalSessionsRevocation::new(
                a.clone(),
                None,
                24
            )))
            .await,
        Ok(())
    );
    assert_eq!(revoked_sessions(&pool).await, 3);
    drop(running);
}

/// HOST-11・HOST-12（#8083）: `Revocation` の無い記録の失効は、何も書かず `Unknown`。参照実装の確認で、確定の根拠にしない（ACPT-7）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn revocation_without_revocation_record_changes_nothing() {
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
    install_revocation_schema(&pool).await.expect("schema");
    let sessions = PgSessionStore::new(pool.clone());
    let store = PgRevocationStore::new(pool.clone());
    let creds = PgCredentialStore::new(pool.clone());

    let a = pid(1);
    let sid = SessionId::new(rand_secret()).expect("sid"); // SECR-23: 実行時に生成する
    sessions
        .seed_session(&sid, 1, 1, 100_000)
        .await
        .expect("seed");
    store.seed_session_principal(&sid, &a).await.expect("owner");
    let cid = CredentialId::new(vec![9; 4]).expect("cred");
    creds
        .register_credential(&NewCredential::new(a.clone(), cid.clone()))
        .await
        .expect("credential");
    let g = AgentRegistrationId::new(vec![7; 4]).expect("g");
    store
        .seed_agent_registration(&g, &a, b"agent-client-1")
        .await
        .expect("registration");

    fn issued<C>(c: C) -> Recorded<C> {
        Recorded::new(c, ChangeKind::Issuance)
    }
    let unknown = Err(StoreError::Unknown);
    let r = SessionRevocation::new(sid.clone(), 10);
    assert_eq!(store.revoke_session_with_notice(issued(r)).await, unknown);
    let r = PrincipalRevocation::new(a.clone(), 10);
    assert_eq!(store.revoke_principal_with_notice(issued(r)).await, unknown);
    let r = PrincipalSessionsRevocation::new(a.clone(), None, 10);
    assert_eq!(
        store.revoke_principal_sessions_with_notice(issued(r)).await,
        unknown
    );
    let current = AuthenticatedSession::new(sid.clone(), a.clone());
    let acting = ActingSessionCondition::new(current, 10);
    let r = CredentialRevocation::new(acting, cid, ActingSessionAfter::Revoke);
    assert_eq!(
        store.revoke_credential_with_notice(issued(r)).await,
        unknown
    );
    let r = AgentRegistrationRevocation::new(g, 10);
    assert_eq!(
        store.revoke_agent_registration_with_notice(issued(r)).await,
        unknown
    );
    // 種別の検査は対象の引き当てより先なので、識別子は形が合えば何でもよい。
    let target = SessionHandle::new("A".repeat(22)).expect("handle");
    let r = OwnSessionRevocation::new(a, target, sid, 10);
    assert_eq!(
        store
            .revoke_own_session_with_notice(issued(r))
            .await
            .map(|_| ()),
        unknown
    );

    assert_eq!(revoked_sessions(&pool).await, 0);
    assert_eq!(counts(&pool).await, (0, 0, 0, 0));

    drop(running);
}

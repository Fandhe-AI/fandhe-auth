//! 系列の失効の口と、回転でのセッションの有効性の確認（TASK-609 4/8。AUDB-48・OPRV-53）。Docker が要るので `#[ignore]`。
//! 参照実装での合格で、組込み先の合格に数えず、AUDB-48 を確定にしない（ACPT-7）。汎用の契約ケースは `token_contract_pg.rs`（TASK-609 7/8）。

mod common;

use common::rand_secret;
use fandhe_auth_adapter_pg::{
    PgRevocationStore, PgSessionStore, PgTokenStore, ReuseFault, install_revocation_schema,
    install_token_schema,
};
use fandhe_auth_core::db_contract::{
    ChangeKind, NewRefresh, PresentedRefresh, Recorded, RefreshJti, RefreshLineageRevocation,
    RefreshRotation, RefreshRotationOutcome, Rejection, SessionId, SessionRevocation, SessionScope,
    SessionScopeAssignment, SessionStore, StoreError, TokenStore,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

/// 試験の系列の発行先。
fn client() -> fandhe_auth_core::db_contract::AuthCodeClientId {
    fandhe_auth_core::db_contract::AuthCodeClientId::new(b"pg-test-client".to_vec())
        .expect("client id")
}

const REJECTED: StoreError = StoreError::Rejected(Rejection::Expired);

fn refresh(jti: u8, plain: &str, exp: i64) -> NewRefresh {
    NewRefresh::new(
        RefreshJti::new(vec![jti; 16]).expect("jti"),
        SecretString::new(plain.to_owned()),
        exp,
    )
    .expect("refresh")
}

fn rotate(from: &str, jti: u8, to: &str, now: i64) -> Recorded<RefreshRotation> {
    let r = RefreshRotation::new(
        PresentedRefresh::new(SecretString::new(from.to_owned())).expect("presented"),
        client(),
        refresh(jti, to, 1_000_000),
        now,
    )
    .expect("rotation");
    Recorded::new(r, ChangeKind::Issuance).with_kind(ChangeKind::Revocation)
}

fn revoke(v: &str, at: i64) -> Recorded<RefreshLineageRevocation> {
    let p = PresentedRefresh::new(SecretString::new(v.to_owned())).expect("presented");
    Recorded::new(
        RefreshLineageRevocation::new(p, client(), at),
        ChangeKind::Revocation,
    )
}

async fn start() -> (fandhe_auth_it_harness::RunningHarness, PgPool) {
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
    install_token_schema(&pool).await.expect("token schema");
    install_revocation_schema(&pool)
        .await
        .expect("revocation schema");
    (running, pool)
}

async fn assign(sessions: &PgSessionStore, id: &SessionId) {
    let change = SessionScopeAssignment::standard(id.clone(), 1);
    sessions
        .assign_session_scope(Recorded::new(change, ChangeKind::Issuance))
        .await
        .expect("scope");
}

/// 期限が `expires_at_ms` の通常のスコープのセッションを置く。
async fn seed_standard(sessions: &PgSessionStore, id: &SessionId, expires_at_ms: i64) {
    sessions
        .seed_session(id, 1, 1, expires_at_ms)
        .await
        .expect("session");
    assign(sessions, id).await;
}

/// 失効の観測: (未失効の系列数, jti の失効の記録数, 通知の結び付き数)。
async fn counts(pool: &PgPool) -> (i64, i64, i64) {
    let one = |sql: &'static str| async move {
        sqlx::query_scalar::<_, i64>(sql)
            .fetch_one(pool)
            .await
            .expect("count")
    };
    (
        one("SELECT count(*) FROM refresh_lineages WHERE revoked_at_ms IS NULL").await,
        one("SELECT count(*) FROM refresh_change_records WHERE kind = 'revocation'").await,
        one("SELECT count(*) FROM refresh_lineage_notice_targets").await,
    )
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn lineage_revocation_is_atomic_idempotent_and_uniform() {
    let (running, pool) = start().await;
    let store = PgTokenStore::new(pool.clone());
    let (r0, r1, r2, unknown) = (rand_secret(), rand_secret(), rand_secret(), rand_secret());
    store
        .seed_refresh(&refresh(1, &r0, 1_000_000), &client())
        .await
        .expect("seed");
    assert_eq!(
        store.rotate_refresh(rotate(&r0, 2, &r1, 10)).await,
        Ok(RefreshRotationOutcome::Rotated)
    );
    let before = counts(&pool).await;
    assert_eq!(before, (1, 0, 0));

    // 記録に Revocation が無ければ状態を変える前に Unknown。
    let p = PresentedRefresh::new(SecretString::new(r1.clone())).expect("presented");
    let no_kind = Recorded::new(
        RefreshLineageRevocation::new(p, client(), 20),
        ChangeKind::Issuance,
    );
    assert_eq!(
        store.revoke_refresh_lineage(no_kind).await,
        Err(StoreError::Unknown)
    );
    assert_eq!(counts(&pool).await, before);

    // 未知の値は一様の拒否で、何も変わらない。
    assert_eq!(
        store.revoke_refresh_lineage(revoke(&unknown, 20)).await,
        Err(REJECTED)
    );
    assert_eq!(counts(&pool).await, before);

    // 注入点ごとに rollback して状態が不変。
    for at in [
        ReuseFault::AfterRevokeLineage,
        ReuseFault::AfterRevocationRecords,
        ReuseFault::AfterNotice,
    ] {
        assert_eq!(
            store
                .revoke_refresh_lineage_interrupted(revoke(&r1, 20), at)
                .await,
            Err(StoreError::Unknown),
            "{at:?}"
        );
        assert_eq!(counts(&pool).await, before, "{at:?}");
    }

    // 消費済みの旧い値の提示でも失効させる。jti の記録は系列の全件（2 件）、通知は 1 件。
    assert_eq!(store.revoke_refresh_lineage(revoke(&r0, 30)).await, Ok(()));
    assert_eq!(counts(&pool).await, (0, 2, 1));
    let first: i64 = sqlx::query_scalar("SELECT revoked_at_ms FROM refresh_lineages LIMIT 1")
        .fetch_one(&pool)
        .await
        .expect("time");
    assert_eq!(first, 30);

    // 2 回目は一様の拒否で、記録も通知も増えず、時刻も保たれる。
    assert_eq!(
        store.revoke_refresh_lineage(revoke(&r1, 40)).await,
        Err(REJECTED)
    );
    assert_eq!(counts(&pool).await, (0, 2, 1));
    let second: i64 = sqlx::query_scalar("SELECT revoked_at_ms FROM refresh_lineages LIMIT 1")
        .fetch_one(&pool)
        .await
        .expect("time");
    assert_eq!(second, 30);
    // 失効後の回転は拒否。
    assert_eq!(
        store.rotate_refresh(rotate(&r1, 3, &r2, 50)).await,
        Err(REJECTED)
    );
    pool.close().await;
    running.stop().expect("stops");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn rotation_requires_a_valid_owner_session() {
    let (running, pool) = start().await;
    let store = PgTokenStore::new(pool.clone());
    let rev = PgRevocationStore::new(pool.clone());
    let sessions = PgSessionStore::new(pool.clone());
    let exp = 500;
    let sid = |s: &str| SessionId::new(s.to_owned()).expect("session");

    // 陽性の対照: 有効なセッションの系列は回転できる。
    let (s1, a0, a1) = (rand_secret(), rand_secret(), rand_secret());
    seed_standard(&sessions, &sid(&s1), exp).await;
    rev.seed_session_lineage(&sid(&s1), &refresh(10, &a0, 1_000_000), &client())
        .await
        .expect("lineage");
    assert_eq!(
        store.rotate_refresh(rotate(&a0, 11, &a1, 100)).await,
        Ok(RefreshRotationOutcome::Rotated)
    );

    // 期限の境界: exp-1 は成立、exp と exp+1 は一様の拒否で行は変わらない。
    let (s2, b0, b1) = (rand_secret(), rand_secret(), rand_secret());
    seed_standard(&sessions, &sid(&s2), exp).await;
    rev.seed_session_lineage(&sid(&s2), &refresh(20, &b0, 1_000_000), &client())
        .await
        .expect("lineage");
    for now in [exp, exp + 1] {
        assert_eq!(
            store.rotate_refresh(rotate(&b0, 21, &b1, now)).await,
            Err(REJECTED)
        );
    }
    assert_eq!(
        store.rotate_refresh(rotate(&b0, 21, &b1, exp - 1)).await,
        Ok(RefreshRotationOutcome::Rotated)
    );

    // セッションの失効（系列を失効させない口）の後の回転は拒否。行は変わらない。
    let (s3, c0, c1) = (rand_secret(), rand_secret(), rand_secret());
    seed_standard(&sessions, &sid(&s3), 10_000).await;
    rev.seed_session_lineage(&sid(&s3), &refresh(30, &c0, 1_000_000), &client())
        .await
        .expect("lineage");
    let rec = Recorded::new(SessionRevocation::new(sid(&s3), 60), ChangeKind::Revocation);
    assert_eq!(sessions.revoke_session(rec).await, Ok(()));
    let consumed = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM refresh_tokens WHERE consumed_at_ms IS NOT NULL",
        )
        .fetch_one(&pool)
        .await
        .expect("count")
    };
    let n0 = consumed().await;
    assert_eq!(
        store.rotate_refresh(rotate(&c0, 31, &c1, 100)).await,
        Err(REJECTED)
    );
    assert_eq!(consumed().await, n0);

    // 復旧スコープ・スコープ未保存の持ち主の回転は拒否し、行は変わらない（LIFE-29）。
    let tokens = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM refresh_tokens")
            .fetch_one(&pool)
            .await
            .expect("count")
    };
    for (jti, scope) in [
        (50, Some(SessionScope::RecoveryPasskeyRegistration)),
        (60, None),
    ] {
        let (s, e0, e1) = (rand_secret(), rand_secret(), rand_secret());
        sessions
            .seed_session(&sid(&s), 1, 1, 10_000)
            .await
            .expect("session");
        match scope {
            Some(SessionScope::RecoveryPasskeyRegistration) => {
                common::recovery_scope::seed_recovery_scope(&pool, &sid(&s))
                    .await
                    .expect("recovery scope");
            }
            None => {}
            Some(_) => panic!("unexpected scope in setup"),
        }
        rev.seed_session_lineage(&sid(&s), &refresh(jti, &e0, 1_000_000), &client())
            .await
            .expect("lineage");
        let before = (consumed().await, counts(&pool).await, tokens().await);
        assert_eq!(
            store.rotate_refresh(rotate(&e0, jti + 1, &e1, 100)).await,
            Err(REJECTED),
            "{scope:?}"
        );
        assert_eq!(
            (consumed().await, counts(&pool).await, tokens().await),
            before,
            "{scope:?}"
        );
    }

    // 持ち主の無い系列の回転は拒否（安全側）。
    let d0 = rand_secret();
    store
        .seed_refresh(&refresh(40, &d0, 1_000_000), &client())
        .await
        .expect("seed");
    sqlx::query("DELETE FROM refresh_lineage_owners WHERE lineage_id = (SELECT max(lineage_id) FROM refresh_lineages)")
        .execute(&pool)
        .await
        .expect("orphan");
    assert_eq!(
        store
            .rotate_refresh(rotate(&d0, 41, &rand_secret(), 100))
            .await,
        Err(REJECTED)
    );
    pool.close().await;
    running.stop().expect("stops");
}

//! 復旧の開始と完了の PostgreSQL 参照実装の確認（TASK-621 2/6。AUDB-54）。Docker が要るので `#[ignore]`。
//!
//! 参照実装での合格で、組込み先の合格にも AUDB-54・LIFE-30〜LIFE-33 の確定にも数えない（ACPT-7）。
//! 各段の後の失敗の注入は 3/6、復旧セッションでの再試行の正式な試験は 4/6、全削除と通知の記録は 5/6、一式は 6/6 の範囲。
//! 試験の数値は要件の値ではない。失敗メッセージに ID・秘密部の値を出さない（SECR-23〜27）。

mod common;

use common::rand_secret;
use fandhe_auth_adapter_pg::{
    PgCredentialStore, PgRecoveryCodeStore, PgRecoveryFlowStore, PgRevocationStore, PgSessionStore,
    install_recovery_flow_schema,
};
use fandhe_auth_core::db_contract::{
    ChangeKind, CredentialId, NewCredential, NewRecoveryCode, PresentedRecoveryCode,
    PresentedSession, PrincipalId, Recorded, RecoveryCodeId, RecoveryCompletion, RecoveryFlowStore,
    RecoveryStart, Rejection, SessionId, SessionScope, SessionStore, StoreError,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig, RunningHarness};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

const REJECTED: Result<(), StoreError> = Err(StoreError::Rejected(Rejection::AlreadyConsumed));
const T0: i64 = 1_000;
const EXPIRES: i64 = 100_000;

async fn setup() -> (RunningHarness, PgPool) {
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
        .max_connections(10)
        .connect_with(opts)
        .await
        .expect("connect");
    install_recovery_flow_schema(&pool).await.expect("schema");
    (running, pool)
}

fn pid(b: u8) -> PrincipalId {
    PrincipalId::new(vec![b; 16]).expect("principal")
}

fn presented(p: u8, id: u8, secret: &str) -> PresentedRecoveryCode {
    PresentedRecoveryCode::new(
        pid(p),
        RecoveryCodeId::new(vec![id; 16]).expect("id"),
        SecretString::new(secret.to_owned()),
    )
    .expect("code")
}

fn new_codes(tag: u8, n: u8) -> Vec<NewRecoveryCode> {
    (0..n)
        .map(|i| {
            NewRecoveryCode::new(
                RecoveryCodeId::new(vec![tag, i]).expect("id"),
                SecretString::new(rand_secret()),
            )
            .expect("code")
        })
        .collect()
}

fn rec<C>(c: C) -> Recorded<C> {
    Recorded::new(c, ChangeKind::Revocation).with_kind(ChangeKind::Issuance)
}

fn completion(
    session: &SessionId,
    p: u8,
    cred: u8,
    codes: Vec<NewRecoveryCode>,
) -> Recorded<RecoveryCompletion> {
    completion_with(
        session,
        p,
        CredentialId::new(vec![cred; 8]).expect("cid"),
        codes,
    )
}

fn completion_with(
    session: &SessionId,
    p: u8,
    cid: CredentialId,
    codes: Vec<NewRecoveryCode>,
) -> Recorded<RecoveryCompletion> {
    let credential = NewCredential::new(pid(p), cid);
    rec(RecoveryCompletion::new(session.clone(), credential, codes, T0 + 10).expect("completion"))
}

/// 本人 `p` の旧い passkey 2 件・未使用のコード 3 件（識別部 1〜3）・他セッション 1 件（クライアント付き）を入れる。
async fn seed_principal(pool: &PgPool, p: u8, secrets: &[String; 3]) {
    let creds = PgCredentialStore::new(pool.clone());
    for c in [10u8, 11] {
        use fandhe_auth_core::db_contract::CredentialStore;
        creds
            .register_credential(&NewCredential::new(pid(p), old_cid(p, c)))
            .await
            .expect("old credential");
    }
    let codes = PgRecoveryCodeStore::new(pool.clone());
    for (i, s) in secrets.iter().enumerate() {
        codes
            .seed_recovery_code(&presented(p, (p - 1) * 10 + i as u8 + 1, s))
            .await
            .expect("code");
    }
    let sessions = PgSessionStore::new(pool.clone());
    let revoc = PgRevocationStore::new(pool.clone());
    let other = SessionId::new(rand_secret()).expect("sid");
    sessions
        .seed_session(&other, 1, 1, EXPIRES)
        .await
        .expect("other");
    revoc
        .seed_session_principal(&other, &pid(p))
        .await
        .expect("owner");
    revoc
        .seed_session_client(&other, b"client-1")
        .await
        .expect("client");
}

fn old_cid(p: u8, c: u8) -> CredentialId {
    CredentialId::new(vec![c, p, c, p, c, p, c, p]).expect("cid")
}

fn secrets() -> [String; 3] {
    [rand_secret(), rand_secret(), rand_secret()]
}

/// 復旧セッションを開始で作る。
async fn start(pool: &PgPool, p: u8, id: u8, secret: &str) -> SessionId {
    let sid = SessionId::new(rand_secret()).expect("sid");
    let start =
        RecoveryStart::new(presented(p, id, secret), sid.clone(), EXPIRES, T0).expect("start");
    PgRecoveryFlowStore::new(pool.clone())
        .start_recovery(rec(start))
        .await
        .expect("start ok");
    sid
}

/// 状態の写し。値は出さず件数だけ。
async fn snapshot(pool: &PgPool) -> Vec<i64> {
    let mut v = Vec::new();
    for sql in [
        "SELECT count(*) FROM auth_sessions",
        "SELECT count(*) FROM auth_sessions WHERE revoked_at_ms IS NOT NULL",
        "SELECT count(*) FROM session_change_records",
        "SELECT count(*) FROM credentials",
        "SELECT count(*) FROM credential_revocations",
        "SELECT count(*) FROM recovery_codes",
        "SELECT count(*) FROM recovery_codes WHERE consumed",
        "SELECT count(*) FROM recovery_codes WHERE revoked",
        "SELECT count(*) FROM recovery_code_change_records",
        "SELECT count(*) FROM revocation_change_records",
        "SELECT count(*) FROM outbox_notices",
        "SELECT count(*) FROM revocation_notice_targets",
    ] {
        v.push(
            sqlx::query_scalar(sql)
                .fetch_one(pool)
                .await
                .expect("count"),
        );
    }
    v
}

async fn count(pool: &PgPool, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql)
        .fetch_one(pool)
        .await
        .expect("count")
}

async fn scalar(pool: &PgPool, sql: &'static str, bind: &[u8]) -> i64 {
    sqlx::query_scalar(sql)
        .bind(bind)
        .fetch_one(pool)
        .await
        .expect("scalar")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn complete_success_changes_everything_in_one_unit() {
    let (running, pool) = setup().await;
    let s = secrets();
    seed_principal(&pool, 1, &s).await;
    let sid = start(&pool, 1, 1, &s[0]).await;
    let flow = PgRecoveryFlowStore::new(pool.clone());

    flow.complete_recovery(completion(&sid, 1, 50, new_codes(7, 8)))
        .await
        .expect("complete");

    // 公開の一覧は新しい passkey だけを返す（失効済みは除く。AUDB-54）。
    {
        use fandhe_auth_core::db_contract::CredentialStore;
        let listed = PgCredentialStore::new(pool.clone())
            .list_credentials(&pid(1))
            .await
            .expect("list");
        assert_eq!(listed.len(), 1);
    }
    // 復旧セッションが使用済み。旧い passkey 2 件に失効の印があり、新しい passkey に印は無い。
    assert_eq!(count(&pool, "SELECT count(*) FROM auth_sessions WHERE scope = 'recovery_passkey_registration' AND revoked_at_ms IS NOT NULL ").await, 1);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM credential_revocations").await,
        2
    );
    assert_eq!(scalar(&pool, "SELECT count(*) FROM credentials c WHERE c.principal_id = $1 AND NOT EXISTS (SELECT 1 FROM credential_revocations r WHERE r.credential_id = c.credential_id)", pid(1).as_bytes()).await, 1);
    // 使用済みの 1 本は使用済みのまま、残り 2 本は失効、新しい 8 本は未使用。
    assert_eq!(
        scalar(
            &pool,
            "SELECT count(*) FROM recovery_codes WHERE principal_id = $1 AND consumed",
            pid(1).as_bytes()
        )
        .await,
        1
    );
    assert_eq!(scalar(&pool, "SELECT count(*) FROM recovery_codes WHERE principal_id = $1 AND revoked AND NOT consumed", pid(1).as_bytes()).await, 2);
    assert_eq!(scalar(&pool, "SELECT count(*) FROM recovery_codes WHERE principal_id = $1 AND NOT revoked AND NOT consumed", pid(1).as_bytes()).await, 8);
    // 他のセッションは失効し、outbox に通知が 1 件。
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM auth_sessions WHERE revoked_at_ms IS NULL "
        )
        .await,
        0
    );
    assert_eq!(count(&pool, "SELECT count(*) FROM outbox_notices").await, 1);
    // 記録が各表に残る。
    assert!(count(&pool, "SELECT count(*) FROM session_change_records").await >= 2);
    assert!(count(&pool, "SELECT count(*) FROM revocation_change_records").await >= 2);

    // 2 回目は拒否され、何も変わらない。
    let before = snapshot(&pool).await;
    assert_eq!(
        flow.complete_recovery(completion(&sid, 1, 51, new_codes(8, 8)))
            .await,
        REJECTED
    );
    assert_eq!(snapshot(&pool).await, before);
    running.stop().expect("stops");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn complete_rejections_are_uniform_and_change_nothing() {
    let (running, pool) = setup().await;
    let (sa, sb) = (secrets(), secrets());
    seed_principal(&pool, 1, &sa).await;
    seed_principal(&pool, 2, &sb).await;
    let flow = PgRecoveryFlowStore::new(pool.clone());
    let sid_a = start(&pool, 1, 1, &sa[0]).await;

    // 別の本人の credential で完了しようとする。
    let before = snapshot(&pool).await;
    assert_eq!(
        flow.complete_recovery(completion(&sid_a, 2, 60, new_codes(7, 3)))
            .await,
        REJECTED
    );
    assert_eq!(snapshot(&pool).await, before);
    // 未知のセッション。
    let unknown = SessionId::new(rand_secret()).expect("sid");
    assert_eq!(
        flow.complete_recovery(completion(&unknown, 1, 61, new_codes(7, 3)))
            .await,
        REJECTED
    );
    // 復旧のスコープでないセッション（スコープ未保存と standard）。
    let plain = SessionId::new(rand_secret()).expect("sid");
    let sessions = PgSessionStore::new(pool.clone());
    let revoc = PgRevocationStore::new(pool.clone());
    sessions
        .seed_session(&plain, 1, 1, EXPIRES)
        .await
        .expect("seed");
    revoc
        .seed_session_principal(&plain, &pid(1))
        .await
        .expect("owner");
    let before_plain = snapshot(&pool).await;
    assert_eq!(
        flow.complete_recovery(completion(&plain, 1, 62, new_codes(7, 3)))
            .await,
        REJECTED
    );
    sqlx::query("UPDATE auth_sessions SET scope = 'standard' WHERE scope IS NULL")
        .execute(&pool)
        .await
        .expect("scope");
    assert_eq!(
        flow.complete_recovery(completion(&plain, 1, 62, new_codes(7, 3)))
            .await,
        REJECTED
    );
    assert_eq!(snapshot(&pool).await, before_plain);
    // 期限切れ（at_ms == expires_at_ms を含む）。
    let short = SessionId::new(rand_secret()).expect("sid");
    let st =
        RecoveryStart::new(presented(1, 2, &sa[1]), short.clone(), T0 + 10, T0).expect("start");
    flow.start_recovery(rec(st)).await.expect("start short");
    let mid = snapshot(&pool).await;
    assert_eq!(
        flow.complete_recovery(completion(&short, 1, 63, new_codes(7, 3)))
            .await,
        REJECTED
    );
    assert_eq!(snapshot(&pool).await, mid);
    running.stop().expect("stops");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn failed_complete_rolls_back_including_used_mark_and_retry_succeeds() {
    let (running, pool) = setup().await;
    let s = secrets();
    seed_principal(&pool, 1, &s).await;
    let sid = start(&pool, 1, 1, &s[0]).await;
    let flow = PgRecoveryFlowStore::new(pool.clone());
    let before = snapshot(&pool).await;

    // 新しい passkey の ID が旧い passkey と衝突し、使用済み化・全削除・コードの失効の後で失敗する。
    let clash = completion_with(&sid, 1, old_cid(1, 11), new_codes(7, 3));
    assert_eq!(
        flow.complete_recovery(clash).await,
        Err(StoreError::Rejected(Rejection::AlreadyRegistered))
    );
    assert_eq!(snapshot(&pool).await, before, "全部が元に戻る");

    // 新しいコードの識別部が既存の行と衝突しても同じ（旧いコードの識別部 [1;16] とは別形で、衝突させるため seed と同じ値を使う）。
    let dup = NewRecoveryCode::new(
        RecoveryCodeId::new(vec![2; 16]).expect("id"),
        SecretString::new(rand_secret()),
    )
    .expect("code");
    assert_eq!(
        flow.complete_recovery(completion(&sid, 1, 52, vec![dup]))
            .await,
        Err(StoreError::Rejected(Rejection::AlreadyRegistered))
    );
    assert_eq!(snapshot(&pool).await, before);

    // 同じ復旧セッションで、衝突を直した完了が成功する（正式な試験は 4/6）。
    flow.complete_recovery(completion(&sid, 1, 53, new_codes(7, 3)))
        .await
        .expect("retry");
    running.stop().expect("stops");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn concurrent_complete_succeeds_exactly_once() {
    let (running, pool) = setup().await;
    let s = secrets();
    seed_principal(&pool, 1, &s).await;
    // 同じ本人の復旧セッション 2 本。
    let sid1 = start(&pool, 1, 1, &s[0]).await;
    let sid2 = start(&pool, 1, 2, &s[1]).await;
    let flow = std::sync::Arc::new(PgRecoveryFlowStore::new(pool.clone()));

    let mut tasks = Vec::new();
    for i in 0..8u8 {
        let flow = flow.clone();
        let sid = if i % 2 == 0 {
            sid1.clone()
        } else {
            sid2.clone()
        };
        tasks.push(tokio::spawn(async move {
            flow.complete_recovery(completion(&sid, 1, 70 + i, new_codes(20 + i, 3)))
                .await
        }));
    }
    let mut ok = 0;
    for t in tasks {
        match t.await.expect("join") {
            Ok(()) => ok += 1,
            Err(e) => assert_eq!(Err::<(), _>(e), REJECTED),
        }
    }
    assert_eq!(ok, 1, "同時の完了の成功はちょうど 1 件");
    // 新しい passkey は印なしでちょうど 1 件。
    assert_eq!(scalar(&pool, "SELECT count(*) FROM credentials c WHERE c.principal_id = $1 AND NOT EXISTS (SELECT 1 FROM credential_revocations r WHERE r.credential_id = c.credential_id)", pid(1).as_bytes()).await, 1);
    running.stop().expect("stops");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn start_consumes_code_and_issues_one_recovery_session() {
    let (running, pool) = setup().await;
    let (sa, sb) = (secrets(), secrets());
    seed_principal(&pool, 1, &sa).await;
    seed_principal(&pool, 2, &sb).await;
    let flow = PgRecoveryFlowStore::new(pool.clone());

    let sid = SessionId::new(rand_secret()).expect("sid");
    let ok = RecoveryStart::new(presented(1, 1, &sa[0]), sid.clone(), EXPIRES, T0).expect("start");
    flow.start_recovery(rec(ok)).await.expect("start");
    assert_eq!(
        scalar(
            &pool,
            "SELECT count(*) FROM recovery_codes WHERE principal_id = $1 AND consumed",
            pid(1).as_bytes()
        )
        .await,
        1
    );
    assert_eq!(scalar(&pool, "SELECT count(*) FROM auth_sessions s JOIN session_principals p ON p.session_row_id = s.row_id WHERE p.principal_id = $1 AND s.scope = 'recovery_passkey_registration' AND s.revoked_at_ms IS NULL", pid(1).as_bytes()).await, 1);

    // 不一致・消費済み・別の本人のコードは同じ拒否で、復旧セッションは増えない。
    let before = snapshot(&pool).await;
    for (p, id, secret) in [
        (1u8, 1u8, sa[0].clone()),
        (1, 2, rand_secret()),
        (2, 2, sa[1].clone()),
        (1, 99, rand_secret()),
    ] {
        let s2 = SessionId::new(rand_secret()).expect("sid");
        let st = RecoveryStart::new(presented(p, id, &secret), s2, EXPIRES, T0).expect("start");
        assert_eq!(flow.start_recovery(rec(st)).await, REJECTED);
    }
    assert_eq!(snapshot(&pool).await, before);
    // 別の本人の提示は拒否され、本人 1 の未消費のコードは消費済みにならない（LIFE-24・THRT-25）。
    assert_eq!(
        scalar(
            &pool,
            "SELECT count(*) FROM recovery_codes WHERE principal_id = $1 AND consumed",
            pid(1).as_bytes()
        )
        .await,
        1
    );

    // セッション ID の衝突で失敗したら、コードは未消費のまま。
    let clash =
        RecoveryStart::new(presented(1, 2, &sa[1]), sid.clone(), EXPIRES, T0).expect("start");
    assert_eq!(
        flow.start_recovery(rec(clash)).await,
        Err(StoreError::Unknown)
    );
    assert_eq!(snapshot(&pool).await, before);

    // 同じコードの並行の開始は成功がちょうど 1 件で、復旧セッションもちょうど 1 つ増える。
    let flow = std::sync::Arc::new(flow);
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let flow = flow.clone();
        let secret = sa[2].clone();
        tasks.push(tokio::spawn(async move {
            let s3 = SessionId::new(rand_secret()).expect("sid");
            let st = RecoveryStart::new(presented(1, 3, &secret), s3, EXPIRES, T0).expect("start");
            flow.start_recovery(rec(st)).await
        }));
    }
    let mut okc = 0;
    for t in tasks {
        if t.await.expect("join").is_ok() {
            okc += 1;
        }
    }
    assert_eq!(okc, 1);
    assert_eq!(snapshot(&pool).await[0], before[0] + 1);
    running.stop().expect("stops");
}

// SESS-18・AUDB-28・THRT-25: 上限を超える期限の開始は、コードの正否に依らず同じ確定した拒否で、コードは消費されない。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn start_longer_than_the_lifetime_limit_is_rejected_and_keeps_the_code() {
    const LIMIT_MS: i64 = 86_400_000;
    let (running, pool) = setup().await;
    let s = secrets();
    seed_principal(&pool, 1, &s).await;
    let flow = PgRecoveryFlowStore::new(pool.clone());
    let before = snapshot(&pool).await;

    let sid = SessionId::new(rand_secret()).expect("sid");
    let wrong = rand_secret();
    for secret in [&s[0], &wrong] {
        let long = RecoveryStart::new(presented(1, 1, secret), sid.clone(), T0 + LIMIT_MS + 1, T0)
            .expect("start");
        assert_eq!(
            flow.start_recovery(rec(long)).await,
            Err(StoreError::Rejected(Rejection::Expired))
        );
        assert_eq!(snapshot(&pool).await, before);
    }

    // 同じコードは未消費のままで、ちょうど上限の開始は通る。
    let exact = RecoveryStart::new(presented(1, 1, &s[0]), sid, T0 + LIMIT_MS, T0).expect("start");
    flow.start_recovery(rec(exact)).await.expect("start");
    running.stop().expect("stops");
}

// SESS-10・AUDB-54: 復旧の完了の後は、復旧セッションの値で認証できない。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn completed_recovery_value_no_longer_authenticates() {
    let (running, pool) = setup().await;
    let s = secrets();
    seed_principal(&pool, 1, &s).await;
    let sessions = PgSessionStore::new(pool.clone());
    let flow = PgRecoveryFlowStore::new(pool.clone());
    let value = PresentedSession::new(SecretString::new(rand_secret())).expect("value");
    let sid = sessions.session_id_for_presented(&value);
    let st = RecoveryStart::new(presented(1, 1, &s[0]), sid.clone(), EXPIRES, T0).expect("start");
    flow.start_recovery(rec(st)).await.expect("start ok");

    let owner = sessions
        .authenticate_session(&value, T0 + 1)
        .await
        .expect("authenticate");
    assert!(
        owner.is_some_and(|a| a.principal().as_bytes() == pid(1).as_bytes()),
        "live before the completion"
    );
    let auth = sessions
        .session_authentication(&sid, T0 + 1)
        .await
        .expect("read")
        .expect("live");
    assert!(
        auth.scope() == Some(SessionScope::RecoveryPasskeyRegistration),
        "recovery scope"
    );
    // 別の本人の完了は使用済みの印を付けない。
    assert_eq!(
        flow.complete_recovery(completion(&sid, 2, 80, new_codes(7, 3)))
            .await,
        REJECTED
    );
    assert!(
        sessions
            .authenticate_session(&value, T0 + 10)
            .await
            .expect("authenticate")
            .is_some(),
        "still live"
    );

    flow.complete_recovery(completion(&sid, 1, 81, new_codes(8, 3)))
        .await
        .expect("complete");
    // 完了の時刻と、期限内の後の時刻。
    for at in [T0 + 10, EXPIRES - 1] {
        assert!(
            sessions
                .authenticate_session(&value, at)
                .await
                .expect("authenticate")
                .is_none(),
            "no authentication"
        );
        assert!(
            sessions
                .session_authentication(&sid, at)
                .await
                .expect("read")
                .is_none(),
            "no scope"
        );
    }
    running.stop().expect("stops");
}

// SESS-19: 1 時間を超える期限の復旧セッションも、無操作の上限（1 時間）ちょうどで照会を通らない。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn recovery_session_idle_is_capped_at_one_hour() {
    const HOUR_MS: i64 = 3_600_000;
    let (running, pool) = setup().await;
    let s = secrets();
    seed_principal(&pool, 1, &s).await;
    let sessions = PgSessionStore::new(pool.clone());
    let value = PresentedSession::new(SecretString::new(rand_secret())).expect("value");
    let sid = sessions.session_id_for_presented(&value);
    let st = RecoveryStart::new(presented(1, 1, &s[0]), sid, T0 + 2 * HOUR_MS, T0).expect("start");
    PgRecoveryFlowStore::new(pool.clone())
        .start_recovery(rec(st))
        .await
        .expect("start ok");
    for (at, live) in [(T0 + HOUR_MS - 1, true), (T0 + HOUR_MS, false)] {
        let found = sessions
            .authenticate_session(&value, at)
            .await
            .expect("authenticate");
        assert_eq!(found.is_some(), live, "offset {}", at - T0);
    }
    running.stop().expect("stops");
}

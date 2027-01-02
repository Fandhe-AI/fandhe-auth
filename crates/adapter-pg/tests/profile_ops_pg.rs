//! TASK-610 5/8: 追加した操作（復旧コードの所有者・失効・再発行、再招待、登録の冪等、再認証・スコープ、連絡先・role）を
//! PostgreSQL 参照実装に流す（AUDB-49）。Docker が要るので `#[ignore]`。
//! 参照実装での合格で、組込み先の合格にも `AUDB-49`（検討中）の確定にも数えない（ACPT-7）。
//! 契約テストの本体は #840・#841、一連の流れの結果の記録は `docs/records/task-610-profile-ops.md`（#842）。
//! 書き込みの記録は試験の準備（トリガ）で、migration ではない。試験の秘密値は実行ごとに変わる値から作る（SECR-23）。

mod common;

use common::recovery_acting::standard_session;

use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};

use common::{rand_reinvitation, rand_secret};
use fandhe_auth_adapter_pg::{
    PgInvitationStore, PgPrincipalStore, PgRecoveryCodeStore, PgRecoveryFlowStore, PgSessionStore,
    install_invitation_schema, install_principal_schema, install_recovery_code_schema,
    install_recovery_flow_schema, install_session_schema,
};
use fandhe_auth_core::db_contract::{
    ActingSessionCondition, AuthenticatedSession, ChangeKind, Contact, ContactRegistration,
    CredentialId, InvitationStore, NewRecoveryCode, PresentedInvitation, PresentedRecoveryCode,
    PresentedReinvitation, PrincipalId, PrincipalRole, PrincipalStore, Recorded, RecoveryCodeId,
    RecoveryCodeReissue, RecoveryCodeRevocation, RecoveryCodeStore, RecoveryFlowStore,
    RecoveryStart, RegistrationAttempt, RegistrationBinding, RegistrationReplay,
    ReinvitationRedemption, Rejection, RoleAssignment, SecretString, SessionId,
    SessionReauthentication, SessionScope, SessionScopeAssignment, SessionStore, StoreError,
    WebauthnStateId,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

const LOG_TABLE: &str =
    "CREATE TABLE IF NOT EXISTS profile_write_log (tbl text NOT NULL, op text NOT NULL)";
const LOG_FUNCTION: &str = "CREATE OR REPLACE FUNCTION profile_log_write() RETURNS trigger \
    LANGUAGE plpgsql AS $f$ BEGIN \
    INSERT INTO profile_write_log (tbl, op) VALUES (TG_TABLE_NAME, TG_OP); RETURN NULL; END $f$";
/// ログの表以外の全ての表に、行の変更と TRUNCATE のトリガを付ける。識別子は `format('%I')` で引用する。
const ATTACH_TRIGGERS: &str = "DO $d$ DECLARE t text; BEGIN \
    FOR t IN SELECT table_name FROM information_schema.tables \
        WHERE table_schema = current_schema() AND table_type = 'BASE TABLE' \
        AND table_name <> 'profile_write_log' LOOP \
        EXECUTE format('CREATE TRIGGER profile_rows AFTER INSERT OR UPDATE OR DELETE ON %I \
            FOR EACH ROW EXECUTE FUNCTION profile_log_write()', t); \
        EXECUTE format('CREATE TRIGGER profile_truncate AFTER TRUNCATE ON %I \
            FOR EACH STATEMENT EXECUTE FUNCTION profile_log_write()', t); \
    END LOOP; END $d$";

/// 操作ごとに宣言した、書いてよい表の集合。
/// 復旧コードの再発行・失効は、本人の復旧セッションの失効で `auth_sessions` にも書く（LIFE-28）。
const RECOVERY: &[&str] = &[
    "recovery_codes",
    "recovery_code_change_records",
    "auth_sessions",
];
/// 消費は発行者の状態の行を置く（LIFE-40）。
const REINVITATION: &[&str] = &[
    "principal_ledger_states",
    "reinvitations",
    "credentials",
    "principal_enrollments",
    "change_records",
];
const SESSION: &[&str] = &["auth_sessions", "session_change_records"];
const PRINCIPAL: &[&str] = &[
    "principal_contacts",
    "principal_roles",
    "change_records",
    "registration_attempts",
];

/// ログを空にして `fut` を流し、書き込みのあった表が `allowed` に含まれることを確かめる。
async fn watched<T>(
    pool: &PgPool,
    allowed: &[&str],
    seen: &AtomicU64,
    fut: impl Future<Output = T>,
) -> T {
    sqlx::query("TRUNCATE profile_write_log")
        .execute(pool)
        .await
        .expect("clear");
    let out = fut.await;
    let all: i64 = sqlx::query_scalar("SELECT count(*) FROM profile_write_log")
        .fetch_one(pool)
        .await
        .expect("count");
    seen.fetch_add(u64::try_from(all).expect("non-negative"), Ordering::SeqCst);
    let allowed: Vec<String> = allowed.iter().map(|s| (*s).to_owned()).collect();
    let outside: i64 =
        sqlx::query_scalar("SELECT count(*) FROM profile_write_log WHERE tbl <> ALL($1::text[])")
            .bind(allowed)
            .fetch_one(pool)
            .await
            .expect("outside");
    assert_eq!(outside, 0, "write outside the declared tables");
    out
}

fn pid(n: u8) -> PrincipalId {
    PrincipalId::new(vec![n; 16]).expect("principal")
}

fn rid(n: u8) -> RecoveryCodeId {
    RecoveryCodeId::new(vec![n; 16]).expect("id")
}

fn secret(s: &str) -> SecretString {
    SecretString::new(s.to_owned())
}

fn present(p: u8, id: u8, s: &str) -> PresentedRecoveryCode {
    PresentedRecoveryCode::new(pid(p), rid(id), secret(s)).expect("code")
}

/// `current` を操作中にした再発行の入力。セッションは監視の外で作る。
fn reissue(current: &AuthenticatedSession, ids: &[(u8, &str)]) -> Recorded<RecoveryCodeReissue> {
    let codes = ids
        .iter()
        .map(|(i, s)| NewRecoveryCode::new(rid(*i), secret(s)).expect("code"))
        .collect();
    Recorded::new(
        RecoveryCodeReissue::new(ActingSessionCondition::new(current.clone(), 1_000), codes)
            .expect("reissue"),
        ChangeKind::Revocation,
    )
    .with_kind(ChangeKind::Issuance)
}

async fn count(pool: &PgPool, table: &str) -> i64 {
    // 動的な文を作らず、試験が使う表だけを固定の文で引く。
    let sql = match table {
        "recovery_code_change_records" => "SELECT count(*) FROM recovery_code_change_records",
        "principals" => "SELECT count(*) FROM principals",
        "credentials" => "SELECT count(*) FROM credentials",
        "principal_contacts" => "SELECT count(*) FROM principal_contacts",
        "registration_attempts" => "SELECT count(*) FROM registration_attempts",
        _ => panic!("unexpected table"),
    };
    sqlx::query_scalar(sql)
        .fetch_one(pool)
        .await
        .expect("count")
}

/// 識別番号 `code` のコードを足して本人の復旧セッションを 1 つ始め、有効な件数が 1 増えることを見る。
async fn recovery_session(pool: &PgPool, principal: u8, code: u8) {
    let secret = rand_secret();
    PgRecoveryCodeStore::new(pool.clone())
        .seed_recovery_code(&present(principal, code, &secret))
        .await
        .expect("seed");
    let session = SessionId::new(rand_secret()).expect("session");
    let start = RecoveryStart::new(present(principal, code, &secret), session, 61_000, 1_000)
        .expect("start");
    let before = live_recovery_sessions(pool).await;
    PgRecoveryFlowStore::new(pool.clone())
        .start_recovery(Recorded::new(start, ChangeKind::Issuance))
        .await
        .expect("start recovery");
    assert_eq!(live_recovery_sessions(pool).await, before + 1);
}

async fn live_recovery_sessions(pool: &PgPool) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM auth_sessions \
        WHERE scope = 'recovery_passkey_registration' AND revoked_at_ms IS NULL",
    )
    .fetch_one(pool)
    .await
    .expect("count")
}

const REJECT_CONSUMED: StoreError = StoreError::Rejected(Rejection::AlreadyConsumed);
const REJECT_REGISTERED: StoreError = StoreError::Rejected(Rejection::AlreadyRegistered);
const REJECT_EXPIRED: StoreError = StoreError::Rejected(Rejection::Expired);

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
        .max_connections(8)
        .connect_with(opts)
        .await
        .expect("connect");
    install_recovery_code_schema(&pool).await.expect("schema");
    install_invitation_schema(&pool).await.expect("schema");
    install_session_schema(&pool).await.expect("schema");
    install_recovery_flow_schema(&pool).await.expect("schema");
    install_principal_schema(&pool).await.expect("schema");
    for ddl in [LOG_TABLE, LOG_FUNCTION, ATTACH_TRIGGERS] {
        sqlx::query(ddl).execute(&pool).await.expect("write log");
    }
    (running, pool)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn recovery_code_reissue_revokes_old_codes() {
    let (running, pool) = start().await;
    let seen = AtomicU64::new(0);
    let store = PgRecoveryCodeStore::new(pool.clone());
    let current1 = standard_session(&pool, &pid(1)).await;
    let current2 = standard_session(&pool, &pid(2)).await;
    let (s1, s2, s3, s5) = (rand_secret(), rand_secret(), rand_secret(), rand_secret());
    store
        .seed_recovery_code(&present(1, 1, &s1))
        .await
        .expect("seed");
    store
        .seed_recovery_code(&present(1, 2, &s2))
        .await
        .expect("seed");
    store
        .seed_recovery_code(&present(2, 5, &s5))
        .await
        .expect("seed");

    let found = store.find_recovery_code_owner(&rid(1), &secret(&s1)).await;
    assert_eq!(found, Ok(Some(pid(1))));
    // 秘密部の不一致・識別部が無いは区別せず `None`。
    assert_eq!(
        store.find_recovery_code_owner(&rid(1), &secret(&s2)).await,
        Ok(None)
    );
    assert_eq!(
        store.find_recovery_code_owner(&rid(9), &secret(&s1)).await,
        Ok(None)
    );

    recovery_session(&pool, 1, 7).await;

    // 再発行: 旧い 2 本は消費でも所有者の読み取りでも受理されず、新しい 1 本は有効。別の本人は変わらない。
    let r = watched(
        &pool,
        RECOVERY,
        &seen,
        store.reissue_recovery_codes(reissue(&current1, &[(3, &s3)])),
    )
    .await;
    assert_eq!(r, Ok(()));
    assert_eq!(live_recovery_sessions(&pool).await, 0);
    for (id, s) in [(1u8, &s1), (2, &s2)] {
        assert_eq!(
            store.find_recovery_code_owner(&rid(id), &secret(s)).await,
            Ok(None)
        );
        assert_eq!(
            store.consume_recovery_code(&present(1, id, s)).await,
            Err(REJECT_CONSUMED)
        );
    }
    assert_eq!(
        store.find_recovery_code_owner(&rid(3), &secret(&s3)).await,
        Ok(Some(pid(1)))
    );
    assert_eq!(
        store.find_recovery_code_owner(&rid(5), &secret(&s5)).await,
        Ok(Some(pid(2)))
    );
    assert_eq!(count(&pool, "recovery_code_change_records").await, 2);
    assert_eq!(
        store.consume_recovery_code(&present(1, 3, &s3)).await,
        Ok(())
    );
    assert_eq!(
        store.find_recovery_code_owner(&rid(3), &secret(&s3)).await,
        Ok(None)
    );

    // 識別部の衝突: 操作全体が拒否され、旧いコードは失効せず、記録も増えない。
    let before = count(&pool, "recovery_code_change_records").await;
    let s6 = rand_secret();
    let r = watched(
        &pool,
        RECOVERY,
        &seen,
        store.reissue_recovery_codes(reissue(&current2, &[(6, &s6), (3, &s6)])),
    )
    .await;
    assert_eq!(r, Err(REJECT_REGISTERED));
    assert_eq!(
        store.find_recovery_code_owner(&rid(5), &secret(&s5)).await,
        Ok(Some(pid(2)))
    );
    assert_eq!(
        store.find_recovery_code_owner(&rid(6), &secret(&s6)).await,
        Ok(None)
    );
    assert_eq!(count(&pool, "recovery_code_change_records").await, before);

    recovery_session(&pool, 2, 8).await;

    // 失効だけ: 全部が受理されなくなり、対象が 0 件のときは行も記録も変えない。
    let revoke = || {
        Recorded::new(
            RecoveryCodeRevocation::new(pid(2), 2_000),
            ChangeKind::Revocation,
        )
    };
    assert_eq!(
        watched(
            &pool,
            RECOVERY,
            &seen,
            store.revoke_unused_recovery_codes(revoke())
        )
        .await,
        Ok(())
    );
    assert_eq!(live_recovery_sessions(&pool).await, 0);
    assert_eq!(
        store.find_recovery_code_owner(&rid(5), &secret(&s5)).await,
        Ok(None)
    );
    assert_eq!(
        store.consume_recovery_code(&present(2, 5, &s5)).await,
        Err(REJECT_CONSUMED)
    );
    let after = count(&pool, "recovery_code_change_records").await;
    assert_eq!(
        watched(
            &pool,
            RECOVERY,
            &seen,
            store.revoke_unused_recovery_codes(revoke())
        )
        .await,
        Ok(())
    );
    assert_eq!(count(&pool, "recovery_code_change_records").await, after);

    // 0 件の空振りを合格に数えない。
    assert!(seen.load(Ordering::SeqCst) > 0);
    pool.close().await;
    running.stop().expect("stops");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn concurrent_reissue_keeps_one_valid_set() {
    let (running, pool) = start().await;
    let store = std::sync::Arc::new(PgRecoveryCodeStore::new(pool.clone()));
    let secrets: Vec<String> = (0..8).map(|_| rand_secret()).collect();
    let current = standard_session(&pool, &pid(1)).await;
    let mut tasks = Vec::new();
    for (i, s) in secrets.iter().enumerate() {
        let (store, s, current) = (store.clone(), s.clone(), current.clone());
        let id = u8::try_from(i + 1).expect("small");
        tasks.push(tokio::spawn(async move {
            store
                .reissue_recovery_codes(reissue(&current, &[(id, &s)]))
                .await
        }));
    }
    for t in tasks {
        assert_eq!(t.await.expect("join"), Ok(()));
    }
    // 直列化されていれば、有効なコードは最後の 1 本だけ。
    let valid: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM recovery_codes WHERE principal_id = $1 AND NOT consumed AND NOT revoked",
    )
    .bind(vec![1u8; 16])
    .fetch_one(&pool)
    .await
    .expect("valid");
    assert_eq!(valid, 1);
    pool.close().await;
    running.stop().expect("stops");
}

fn reinvitation(s: &str) -> PresentedReinvitation {
    PresentedReinvitation::new(secret(s)).expect("reinvitation")
}

fn redeem(s: &str, cred: u8) -> Recorded<ReinvitationRedemption> {
    Recorded::new(
        ReinvitationRedemption::new(
            reinvitation(s),
            CredentialId::new(vec![cred; 16]).expect("cred"),
        ),
        ChangeKind::Link,
    )
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn reinvitation_binds_existing_principal_without_creating_one() {
    let (running, pool) = start().await;
    let seen = AtomicU64::new(0);
    let store = PgInvitationStore::new(pool.clone());
    let principals = PgPrincipalStore::new(pool.clone());
    principals.seed_principal(&pid(4)).await.expect("seed");
    let [r1, r2, r3, r4] = [(); 4].map(|()| rand_reinvitation());
    store
        .seed_reinvitation(&reinvitation(&r1), &pid(4), 1_000)
        .await
        .expect("seed");
    store
        .seed_reinvitation(&reinvitation(&r2), &pid(4), 100)
        .await
        .expect("seed");
    // 結び付いた本人が居ない再招待。
    store
        .seed_reinvitation(&reinvitation(&r3), &pid(99), 1_000)
        .await
        .expect("seed");
    store
        .seed_reinvitation(&reinvitation(&r4), &pid(4), 1_000)
        .await
        .expect("seed");

    let before = count(&pool, "principals").await;
    let out = watched(
        &pool,
        REINVITATION,
        &seen,
        store.redeem_reinvitation(redeem(&r1, 1), 500),
    )
    .await;
    assert_eq!(out, Ok(pid(4)));
    assert_eq!(count(&pool, "principals").await, before);
    assert_eq!(count(&pool, "credentials").await, 1);
    // 2 回目・未知は同じ拒否。期限切れ（ちょうども）だけ `Expired`。
    assert_eq!(
        store.redeem_reinvitation(redeem(&r1, 2), 500).await,
        Err(REJECT_CONSUMED)
    );
    assert_eq!(
        store
            .redeem_reinvitation(redeem(&rand_reinvitation(), 2), 500)
            .await,
        Err(REJECT_CONSUMED)
    );
    assert_eq!(
        store.redeem_reinvitation(redeem(&r2, 2), 100).await,
        Err(REJECT_EXPIRED)
    );
    // 本人が居ない再招待は本人を作らず、拒否する。
    let out = watched(
        &pool,
        REINVITATION,
        &seen,
        store.redeem_reinvitation(redeem(&r3, 3), 500),
    )
    .await;
    assert_eq!(out, Err(REJECT_CONSUMED));
    assert_eq!(count(&pool, "principals").await, before);
    // credential が衝突したら全部が戻り、再招待は未消費のまま残る。
    assert_eq!(
        store.redeem_reinvitation(redeem(&r4, 1), 500).await,
        Err(REJECT_REGISTERED)
    );
    assert_eq!(
        store.redeem_reinvitation(redeem(&r4, 4), 500).await,
        Ok(pid(4))
    );
    assert!(seen.load(Ordering::SeqCst) > 0);
    pool.close().await;
    running.stop().expect("stops");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn session_reauthentication_and_scope() {
    let (running, pool) = start().await;
    let seen = AtomicU64::new(0);
    let store = PgSessionStore::new(pool.clone());
    let id = SessionId::new(rand_secret()).expect("id");
    store.seed_session(&id, 100, 90, 1_000).await.expect("seed");
    let reauth = |at: i64| {
        Recorded::new(
            SessionReauthentication::new(id.clone(), at),
            ChangeKind::Issuance,
        )
    };
    let assign = |sid: &SessionId, at: i64| {
        Recorded::new(
            SessionScopeAssignment::standard(sid.clone(), at),
            ChangeKind::Issuance,
        )
    };

    let a = store
        .session_authentication(&id, 200)
        .await
        .expect("read")
        .expect("some");
    assert_eq!((a.auth_time_ms(), a.scope()), (Some(90), None));

    // LIFE-29: スコープ未保存の行は再認証しない。
    assert_eq!(
        store.record_session_reauthentication(reauth(400)).await,
        Err(REJECT_EXPIRED)
    );
    assert_eq!(store.assign_session_scope(assign(&id, 450)).await, Ok(()));
    assert_eq!(
        watched(
            &pool,
            SESSION,
            &seen,
            store.record_session_reauthentication(reauth(500))
        )
        .await,
        Ok(())
    );
    // 小さい時刻では戻らない。
    assert_eq!(
        store.record_session_reauthentication(reauth(300)).await,
        Ok(())
    );
    let a = store
        .session_authentication(&id, 600)
        .await
        .expect("read")
        .expect("some");
    assert_eq!(a.auth_time_ms(), Some(500));
    // 期限・最終操作の時刻・スコープは変えない。
    let row: (i64, i64, Option<String>) =
        sqlx::query_as("SELECT expires_at_ms, last_active_at_ms, scope FROM auth_sessions")
            .fetch_one(&pool)
            .await
            .expect("row");
    assert_eq!(row, (1_000, 100, Some("standard".to_owned())));
    // 期限ちょうどは拒否され、読み取りも `None`。
    assert_eq!(
        store.record_session_reauthentication(reauth(1_000)).await,
        Err(REJECT_EXPIRED)
    );
    assert_eq!(store.session_authentication(&id, 1_000).await, Ok(None));

    // スコープは 1 度だけ。同じ値でも上書きせず、復旧の行は広げない。
    let fresh = SessionId::new(rand_secret()).expect("id");
    store
        .seed_session(&fresh, 100, 90, 1_000)
        .await
        .expect("seed");
    let r = watched(
        &pool,
        SESSION,
        &seen,
        store.assign_session_scope(assign(&fresh, 600)),
    )
    .await;
    assert_eq!(r, Ok(()));
    assert_eq!(
        store.assign_session_scope(assign(&fresh, 620)).await,
        Err(REJECT_REGISTERED)
    );
    let recovery = SessionId::new(rand_secret()).expect("id");
    store
        .seed_session(&recovery, 100, 90, 1_000)
        .await
        .expect("seed");
    common::recovery_scope::seed_recovery_scope(&pool, &recovery)
        .await
        .expect("recovery scope");
    assert_eq!(
        store.assign_session_scope(assign(&recovery, 650)).await,
        Err(REJECT_REGISTERED)
    );
    // LIFE-29: 復旧のスコープの行は再認証しない。
    assert_eq!(
        store
            .record_session_reauthentication(Recorded::new(
                SessionReauthentication::new(recovery.clone(), 660),
                ChangeKind::Issuance,
            ))
            .await,
        Err(REJECT_EXPIRED)
    );
    let a = store
        .session_authentication(&recovery, 700)
        .await
        .expect("read")
        .expect("some");
    assert_eq!(a.scope(), Some(SessionScope::RecoveryPasskeyRegistration));
    // 未知・期限切れは同じ拒否。
    let unknown = SessionId::new(rand_secret()).expect("id");
    assert_eq!(
        store.assign_session_scope(assign(&unknown, 10)).await,
        Err(REJECT_EXPIRED)
    );
    assert_eq!(
        store.assign_session_scope(assign(&id, 1_000)).await,
        Err(REJECT_EXPIRED)
    );
    assert!(seen.load(Ordering::SeqCst) > 0);
    pool.close().await;
    running.stop().expect("stops");
}

fn contact(s: &str) -> Contact {
    Contact::new(s.to_owned()).expect("contact")
}

fn register(p: u8, c: &str) -> Recorded<ContactRegistration> {
    Recorded::new(
        ContactRegistration::new(pid(p), contact(c), 10),
        ChangeKind::Link,
    )
}

fn role(p: u8, r: PrincipalRole) -> Recorded<RoleAssignment> {
    Recorded::new(RoleAssignment::new(pid(p), r, 10), ChangeKind::Link)
}

fn attempt(state: u8, inv: &str, cred: u8, bind: &str, p: u8) -> Recorded<RegistrationAttempt> {
    Recorded::new(
        RegistrationAttempt::new(
            WebauthnStateId::new(vec![state; 16]).expect("state"),
            PresentedInvitation::new(secret(inv)).expect("inv"),
            pid(p),
            CredentialId::new(vec![cred; 16]).expect("cred"),
            RegistrationBinding::new(secret(bind)).expect("bind"),
            10,
        ),
        ChangeKind::Link,
    )
}

fn replay(state: u8, inv: &str, cred: u8, bind: &str) -> RegistrationReplay {
    RegistrationReplay::new(
        WebauthnStateId::new(vec![state; 16]).expect("state"),
        PresentedInvitation::new(secret(inv)).expect("inv"),
        CredentialId::new(vec![cred; 16]).expect("cred"),
        RegistrationBinding::new(secret(bind)).expect("bind"),
    )
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn contact_role_and_registration_attempt() {
    let (running, pool) = start().await;
    let seen = AtomicU64::new(0);
    let principals = PgPrincipalStore::new(pool.clone());
    let invitations = PgInvitationStore::new(pool.clone());
    for p in [5, 6, 7] {
        principals.seed_principal(&pid(p)).await.expect("seed");
    }

    // 連絡先: 1 本人 1 件で、別の本人も同じ値を持てない。本人が居なければ行を作らない。
    let c = format!("{}@example.invalid", rand_secret());
    let other = format!("{}@example.invalid", rand_secret());
    assert_eq!(
        watched(
            &pool,
            PRINCIPAL,
            &seen,
            principals.register_principal_contact(register(5, &c))
        )
        .await,
        Ok(())
    );
    assert_eq!(
        principals.register_principal_contact(register(5, &c)).await,
        Err(REJECT_REGISTERED)
    );
    assert_eq!(
        principals.register_principal_contact(register(6, &c)).await,
        Err(REJECT_REGISTERED)
    );
    assert_eq!(
        principals
            .register_principal_contact(register(5, &other))
            .await,
        Err(REJECT_REGISTERED)
    );
    let n = count(&pool, "principal_contacts").await;
    assert_eq!(
        principals
            .register_principal_contact(register(99, &other))
            .await,
        Err(REJECT_CONSUMED)
    );
    assert_eq!(count(&pool, "principal_contacts").await, n);

    // role: 1 度だけ。上書きしない。
    assert_eq!(
        watched(
            &pool,
            PRINCIPAL,
            &seen,
            principals.assign_principal_role(role(5, PrincipalRole::Member))
        )
        .await,
        Ok(())
    );
    assert_eq!(
        principals
            .assign_principal_role(role(5, PrincipalRole::Administrator))
            .await,
        Err(REJECT_REGISTERED)
    );
    let saved: String = sqlx::query_scalar("SELECT role FROM principal_roles")
        .fetch_one(&pool)
        .await
        .expect("role");
    assert_eq!(saved, "member");
    assert_eq!(
        principals
            .assign_principal_role(role(99, PrincipalRole::Member))
            .await,
        Err(REJECT_CONSUMED)
    );

    // 登録の冪等の記録: 4 つ全てが一致したときだけ本人を返す。
    let (inv, bind) = (rand_secret(), rand_secret());
    let r = watched(
        &pool,
        PRINCIPAL,
        &seen,
        invitations.record_registration_attempt(attempt(1, &inv, 1, &bind, 7)),
    )
    .await;
    assert_eq!(r, Ok(()));
    assert_eq!(
        invitations
            .match_registration_attempt(&replay(1, &inv, 1, &bind))
            .await,
        Ok(Some(pid(7)))
    );
    for r in [
        replay(2, &inv, 1, &bind),
        replay(1, &rand_secret(), 1, &bind),
        replay(1, &inv, 2, &bind),
        replay(1, &inv, 1, &rand_secret()),
    ] {
        assert_eq!(invitations.match_registration_attempt(&r).await, Ok(None));
    }
    assert_eq!(
        invitations
            .record_registration_attempt(attempt(1, &inv, 9, &bind, 7))
            .await,
        Err(REJECT_REGISTERED)
    );
    assert_eq!(
        invitations
            .record_registration_attempt(attempt(3, &inv, 3, &bind, 99))
            .await,
        Err(REJECT_CONSUMED)
    );
    assert_eq!(count(&pool, "registration_attempts").await, 1);
    assert!(seen.load(Ordering::SeqCst) > 0);
    pool.close().await;
    running.stop().expect("stops");
}

const PROBE_DDL: [&str; 3] = [
    "CREATE TABLE outside_contract_probe (n int NOT NULL)",
    "CREATE TRIGGER profile_rows AFTER INSERT OR UPDATE OR DELETE ON outside_contract_probe \
        FOR EACH ROW EXECUTE FUNCTION profile_log_write()",
    "CREATE TRIGGER profile_truncate AFTER TRUNCATE ON outside_contract_probe \
        FOR EACH STATEMENT EXECUTE FUNCTION profile_log_write()",
];

async fn log_counts(pool: &PgPool) -> std::collections::BTreeMap<String, i64> {
    let rows: Vec<(String, i64)> =
        sqlx::query_as("SELECT tbl, count(*) FROM profile_write_log GROUP BY tbl")
            .fetch_all(pool)
            .await
            .expect("log");
    rows.into_iter().collect()
}

/// 前後のログの差（段ごとの書き込み）。表名と件数だけを返す。
fn delta(
    before: &std::collections::BTreeMap<String, i64>,
    after: &std::collections::BTreeMap<String, i64>,
) -> std::collections::BTreeMap<String, i64> {
    after
        .iter()
        .filter_map(|(t, n)| {
            let d = n - before.get(t).copied().unwrap_or(0);
            (d > 0).then(|| (t.clone(), d))
        })
        .collect()
}

/// AUDB-49: 一連の流れを 1 つのログ窓で流し、契約の外の表への書き込みが 0 件であることを確かめる。
/// 許可表は試験の宣言。拒否になる呼び出しも窓の中で流す。陽性対照は別の窓で行う（ACPT-7・AUDB-6）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn whole_flow_writes_only_contract_tables() {
    let (running, pool) = start().await;
    let principals = PgPrincipalStore::new(pool.clone());
    let invitations = PgInvitationStore::new(pool.clone());
    let sessions = PgSessionStore::new(pool.clone());
    let codes = PgRecoveryCodeStore::new(pool.clone());

    // 準備（監視の外）。再招待の発行は TASK-263 の範囲で、seed で代える。
    for p in [1, 2, 3] {
        principals.seed_principal(&pid(p)).await.expect("seed");
    }
    let s_id = SessionId::new(rand_secret()).expect("id");
    let s2_id = SessionId::new(rand_secret()).expect("id");
    sessions
        .seed_session(&s_id, 100, 90, 1_000)
        .await
        .expect("seed");
    sessions
        .seed_session(&s2_id, 100, 90, 1_000)
        .await
        .expect("seed");
    // LIFE-29: 再認証は通常のスコープの行だけを書く。
    sessions
        .assign_session_scope(Recorded::new(
            SessionScopeAssignment::standard(s_id.clone(), 100),
            ChangeKind::Issuance,
        ))
        .await
        .expect("assign scope");
    let (c1, c2, c9) = (rand_secret(), rand_secret(), rand_secret());
    codes
        .seed_recovery_code(&present(2, 1, &c1))
        .await
        .expect("seed");
    codes
        .seed_recovery_code(&present(2, 2, &c2))
        .await
        .expect("seed");
    codes
        .seed_recovery_code(&present(3, 9, &c9))
        .await
        .expect("seed");
    let rein = rand_reinvitation();
    invitations
        .seed_reinvitation(&reinvitation(&rein), &pid(2), 1_000)
        .await
        .expect("seed");
    let current2 = standard_session(&pool, &pid(2)).await;
    for ddl in PROBE_DDL {
        sqlx::query(ddl).execute(&pool).await.expect("probe");
    }
    sqlx::query("TRUNCATE profile_write_log")
        .execute(&pool)
        .await
        .expect("clear");

    let union: Vec<&str> = [RECOVERY, REINVITATION, SESSION, PRINCIPAL].concat();
    let mut stages: Vec<(&str, &[&str], std::collections::BTreeMap<String, i64>)> = Vec::new();
    let mut prev = log_counts(&pool).await;
    let mut mark = |name: &'static str, allowed: &'static [&'static str], pool_counts| {
        let d = delta(&prev, &pool_counts);
        prev = pool_counts;
        stages.push((name, allowed, d));
    };

    // 段 a: 役割と連絡先。連絡先の一意で拒否になる呼び出しも流す。
    assert_eq!(
        principals
            .assign_principal_role(role(1, PrincipalRole::Administrator))
            .await,
        Ok(())
    );
    assert_eq!(
        principals
            .assign_principal_role(role(2, PrincipalRole::Member))
            .await,
        Ok(())
    );
    let contact_value = format!("{}@example.invalid", rand_secret());
    assert_eq!(
        principals
            .register_principal_contact(register(2, &contact_value))
            .await,
        Ok(())
    );
    assert_eq!(
        principals
            .register_principal_contact(register(3, &contact_value))
            .await,
        Err(REJECT_REGISTERED)
    );
    mark("a_role_contact", PRINCIPAL, log_counts(&pool).await);

    // 段 b: 重要操作の前の再認証。時刻の記録と参照だけを見る（鮮度の判定は TASK-236・TASK-237）。
    let reauth = |sid: &SessionId, at: i64| {
        Recorded::new(
            SessionReauthentication::new(sid.clone(), at),
            ChangeKind::Issuance,
        )
    };
    assert_eq!(
        sessions
            .record_session_reauthentication(reauth(&s_id, 500))
            .await,
        Ok(())
    );
    let a = sessions
        .session_authentication(&s_id, 600)
        .await
        .expect("read")
        .expect("some");
    assert_eq!(a.auth_time_ms(), Some(500));
    mark("b_reauthentication", SESSION, log_counts(&pool).await);

    // 段 c: 復旧コードの再発行。旧い 2 本は受理されず、新しい 8 本は所有者で引け、別の本人は変わらない。
    let fresh: Vec<(u8, String)> = (10u8..18).map(|i| (i, rand_secret())).collect();
    let fresh_ref: Vec<(u8, &str)> = fresh.iter().map(|(i, s)| (*i, s.as_str())).collect();
    assert_eq!(
        codes
            .reissue_recovery_codes(reissue(&current2, &fresh_ref))
            .await,
        Ok(())
    );
    for (id, s) in [(1u8, &c1), (2, &c2)] {
        assert_eq!(
            codes.find_recovery_code_owner(&rid(id), &secret(s)).await,
            Ok(None)
        );
        assert_eq!(
            codes.consume_recovery_code(&present(2, id, s)).await,
            Err(REJECT_CONSUMED)
        );
    }
    for (id, s) in &fresh {
        assert_eq!(
            codes.find_recovery_code_owner(&rid(*id), &secret(s)).await,
            Ok(Some(pid(2)))
        );
    }
    assert_eq!(
        codes.find_recovery_code_owner(&rid(9), &secret(&c9)).await,
        Ok(Some(pid(3)))
    );
    mark("c_recovery_reissue", RECOVERY, log_counts(&pool).await);

    // 段 d: 管理者による再招待の消費。本人 ID は変わらず、本人は増えない。2 回目は拒否される。
    let principals_before = count(&pool, "principals").await;
    assert_eq!(
        invitations.redeem_reinvitation(redeem(&rein, 1), 500).await,
        Ok(pid(2))
    );
    assert_eq!(count(&pool, "principals").await, principals_before);
    assert_eq!(
        invitations.redeem_reinvitation(redeem(&rein, 2), 500).await,
        Err(REJECT_CONSUMED)
    );
    mark("d_reinvitation", REINVITATION, log_counts(&pool).await);
    // 参照実装での観測（契約の期待ではない）: 連絡先と role の行は消費で変わらない。
    let kept: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM principal_contacts), (SELECT count(*) FROM principal_roles \
        WHERE principal_id <> convert_to('seed-invitation-issuer', 'UTF8'))",
    )
    .fetch_one(&pool)
    .await
    .expect("kept");
    assert_eq!(kept, (1, 2));

    // 段 e: セッションのスコープと、登録の冪等の記録。
    let assign = Recorded::new(
        SessionScopeAssignment::standard(s2_id.clone(), 600),
        ChangeKind::Issuance,
    );
    assert_eq!(sessions.assign_session_scope(assign).await, Ok(()));
    let (inv, bind) = (rand_secret(), rand_secret());
    assert_eq!(
        invitations
            .record_registration_attempt(attempt(1, &inv, 5, &bind, 3))
            .await,
        Ok(())
    );
    assert_eq!(
        invitations
            .match_registration_attempt(&replay(1, &inv, 5, &bind))
            .await,
        Ok(Some(pid(3)))
    );
    mark(
        "e_scope_registration",
        &[
            "auth_sessions",
            "session_change_records",
            "registration_attempts",
            "change_records",
        ],
        log_counts(&pool).await,
    );

    // 段 f: 2 回目の再認証。時刻が進む。
    assert_eq!(
        sessions
            .record_session_reauthentication(reauth(&s_id, 700))
            .await,
        Ok(())
    );
    let a = sessions
        .session_authentication(&s_id, 800)
        .await
        .expect("read")
        .expect("some");
    assert_eq!(a.auth_time_ms(), Some(700));
    mark("f_reauthentication_again", SESSION, log_counts(&pool).await);

    // 判定。表名と件数だけを出す（記録ファイルへの転記用。秘密値は出さない）。
    let mut outside = 0i64;
    for (name, allowed, d) in &stages {
        assert!(!d.is_empty(), "stage {name} wrote nothing");
        eprintln!("stage {name}: {d:?}");
        for (t, n) in d {
            assert!(
                allowed.contains(&t.as_str()),
                "stage {name}: write outside its tables"
            );
            if !union.contains(&t.as_str()) {
                outside += n;
            }
        }
    }
    let total = log_counts(&pool).await;
    eprintln!("flow total: {total:?}; outside: {outside}");
    assert_eq!(outside, 0);
    assert!(
        total.keys().all(|t| union.contains(&t.as_str())),
        "write outside the declared union"
    );

    // 陽性対照: 別の窓で、契約の外の表への書き込みが数えられることを示す。
    sqlx::query("TRUNCATE profile_write_log")
        .execute(&pool)
        .await
        .expect("clear");
    sqlx::query("INSERT INTO outside_contract_probe (n) VALUES (1)")
        .execute(&pool)
        .await
        .expect("probe");
    let probe = log_counts(&pool).await;
    eprintln!("positive control: {probe:?}");
    assert_eq!(probe.get("outside_contract_probe").copied(), Some(1));
    assert_eq!(probe.len(), 1);

    pool.close().await;
    running.stop().expect("stops");
}

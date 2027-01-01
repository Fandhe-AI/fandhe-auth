//! 登録状態を credential の保存と同じ文で更新する確認（TASK-758 2/6。`AUDB-79`・`IDLK-21`・`IDLK-25`）。
//! Docker が要るので `#[ignore]`。参照実装の合格で、組込み先の合格に数えず、これらの ID を確定にしない（ACPT-7）。
//! 許可の消費の経路は `TASK-759`（#5573）で結線する。秘密値は実行ごとに作る（SECR-23）。

mod common;

use common::{rand_reinvitation, rand_secret};
use fandhe_auth_adapter_pg::{
    PgCredentialStore, PgEnrollmentStore, PgInvitationStore, PgPrincipalStore, PgRecoveryCodeStore,
    PgRecoveryFlowStore, install_invitation_schema, install_recovery_flow_schema,
};
use fandhe_auth_core::db_contract::{
    ChangeKind, Contact, CredentialEnrollment, CredentialId, CredentialStore, EnrollmentStore,
    InvitationRedemption, InvitationStore, NewCredential, NewRecoveryCode, PresentedInvitation,
    PresentedRecoveryCode, PresentedReinvitation, PrincipalId, Recorded, RecoveryCodeId,
    RecoveryCompletion, RecoveryFlowStore, RecoveryStart, RegistrationBinding,
    ReinvitationRedemption, Rejection, SessionId, StoreError, WebauthnStateId,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig, RunningHarness};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

const NOT: Result<Option<CredentialEnrollment>, StoreError> =
    Ok(Some(CredentialEnrollment::NotEnrolled));
const ENR: Result<Option<CredentialEnrollment>, StoreError> =
    Ok(Some(CredentialEnrollment::Enrolled));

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
    install_invitation_schema(&pool).await.expect("schema");
    (running, pool)
}

fn pid(b: u8) -> PrincipalId {
    PrincipalId::new(vec![b; 16]).expect("principal")
}

fn cid(b: u8) -> CredentialId {
    CredentialId::new(vec![b; 16]).expect("cid")
}

async fn state(pool: &PgPool, p: u8) -> Result<Option<CredentialEnrollment>, StoreError> {
    PgEnrollmentStore::new(pool.clone())
        .credential_enrollment(&pid(p))
        .await
}

async fn seed_not_enrolled(pool: &PgPool, p: u8) {
    PgEnrollmentStore::new(pool.clone())
        .seed_not_enrolled(&pid(p))
        .await
        .expect("seed");
}

async fn count(pool: &PgPool, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql)
        .fetch_one(pool)
        .await
        .expect("count")
}

fn reinvitation(s: &str) -> PresentedReinvitation {
    PresentedReinvitation::new(SecretString::new(s.to_owned())).expect("reinvitation")
}

fn redeem_re(s: &str, c: u8) -> Recorded<ReinvitationRedemption> {
    Recorded::new(
        ReinvitationRedemption::new(reinvitation(s), cid(c)),
        ChangeKind::Link,
    )
}

async fn seed_reinvitation(pool: &PgPool, p: u8, expires: i64) -> String {
    let s = rand_reinvitation();
    PgInvitationStore::new(pool.clone())
        .seed_reinvitation(&reinvitation(&s), &pid(p), expires)
        .await
        .expect("seed reinvitation");
    s
}

/// 復旧セッションを開始で作る（コードは本人の分を 1 本だけ入れる）。
async fn recovery_session(pool: &PgPool, p: u8) -> SessionId {
    let secret = rand_secret();
    let code = PresentedRecoveryCode::new(
        pid(p),
        RecoveryCodeId::new(vec![p; 16]).expect("id"),
        SecretString::new(secret),
    )
    .expect("code");
    PgRecoveryCodeStore::new(pool.clone())
        .seed_recovery_code(&code)
        .await
        .expect("seed code");
    let sid = SessionId::new(rand_secret()).expect("sid");
    let start = RecoveryStart::new(code, sid.clone(), 100_000, 1_000).expect("start");
    PgRecoveryFlowStore::new(pool.clone())
        .start_recovery(
            Recorded::new(start, ChangeKind::Revocation).with_kind(ChangeKind::Issuance),
        )
        .await
        .expect("start ok");
    sid
}

fn completion(sid: &SessionId, p: u8, c: u8) -> Recorded<RecoveryCompletion> {
    let codes = vec![
        NewRecoveryCode::new(
            RecoveryCodeId::new(vec![0xEE, p]).expect("id"),
            SecretString::new(rand_secret()),
        )
        .expect("code"),
    ];
    let cred = NewCredential::new(pid(p), cid(c));
    Recorded::new(
        RecoveryCompletion::new(sid.clone(), cred, codes, 1_010).expect("completion"),
        ChangeKind::Revocation,
    )
    .with_kind(ChangeKind::Issuance)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn every_credential_saving_path_marks_enrolled() {
    let (running, pool) = setup().await;

    // 記録が無い本人は None（NotEnrolled に倒さない）。
    assert_eq!(state(&pool, 9).await, Ok(None));

    // 再招待の消費。
    seed_not_enrolled(&pool, 1).await;
    PgPrincipalStore::new(pool.clone())
        .seed_principal(&pid(1))
        .await
        .expect("principal");
    let r = seed_reinvitation(&pool, 1, 10_000).await;
    assert_eq!(state(&pool, 1).await, NOT);
    PgInvitationStore::new(pool.clone())
        .redeem_reinvitation(redeem_re(&r, 1), 500)
        .await
        .expect("redeem");
    assert_eq!(state(&pool, 1).await, ENR);

    // 復旧の完了。旧い passkey は作らない。
    seed_not_enrolled(&pool, 2).await;
    let sid = recovery_session(&pool, 2).await;
    assert_eq!(state(&pool, 2).await, NOT);
    PgRecoveryFlowStore::new(pool.clone())
        .complete_recovery(completion(&sid, 2, 2))
        .await
        .expect("complete");
    assert_eq!(state(&pool, 2).await, ENR);

    // 招待の受諾（本人も作る）。
    let inv = PresentedInvitation::new(SecretString::new(rand_secret())).expect("inv");
    let store = PgInvitationStore::new(pool.clone());
    // 連絡先の無い招待は消費されない（IDLK-26）ので、連絡先つきで置く。
    let contact = Contact::new(format!("{}@mail.invalid", &rand_secret()[..16])).expect("contact");
    store
        .seed_invitation_with_contact(&inv, &contact, 10_000)
        .await
        .expect("seed");
    let again =
        PresentedInvitation::new(SecretString::new(inv.secret().expose().to_owned())).expect("inv");
    let red = InvitationRedemption::new(
        again,
        pid(3),
        cid(3),
        WebauthnStateId::new(vec![0xE0, 3]).expect("state"),
        RegistrationBinding::new(SecretString::new(rand_secret())).expect("binding"),
    );
    store
        .redeem_invitation(Recorded::new(red, ChangeKind::PrincipalCreation), 500)
        .await
        .expect("redeem invitation");
    assert_eq!(state(&pool, 3).await, ENR);

    // register_credential。
    seed_not_enrolled(&pool, 4).await;
    let creds = PgCredentialStore::new(pool.clone());
    creds
        .register_credential(&NewCredential::new(pid(4), cid(4)))
        .await
        .expect("register");
    assert_eq!(state(&pool, 4).await, ENR);

    // 登録済みの本人でも成功し、状態は変わらない。
    creds
        .register_credential(&NewCredential::new(pid(4), cid(0x44)))
        .await
        .expect("register again");
    assert_eq!(state(&pool, 4).await, ENR);

    pool.close().await;
    running.stop().expect("stops");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn failed_saves_leave_enrollment_unchanged() {
    let (running, pool) = setup().await;
    let creds = PgCredentialStore::new(pool.clone());

    // 期限切れ・消費済みの再招待。
    seed_not_enrolled(&pool, 1).await;
    PgPrincipalStore::new(pool.clone())
        .seed_principal(&pid(1))
        .await
        .expect("principal");
    let expired = seed_reinvitation(&pool, 1, 100).await;
    let store = PgInvitationStore::new(pool.clone());
    assert!(
        store
            .redeem_reinvitation(redeem_re(&expired, 1), 500)
            .await
            .is_err()
    );
    assert_eq!(state(&pool, 1).await, NOT);
    let ok = seed_reinvitation(&pool, 1, 10_000).await;
    store
        .redeem_reinvitation(redeem_re(&ok, 1), 500)
        .await
        .expect("redeem");
    assert!(
        store
            .redeem_reinvitation(redeem_re(&ok, 2), 500)
            .await
            .is_err()
    );
    assert_eq!(count(&pool, "SELECT count(*) FROM credentials").await, 1);

    // credential ID の重複: 別の未登録の本人は NotEnrolled のまま。
    seed_not_enrolled(&pool, 2).await;
    assert_eq!(
        creds
            .register_credential(&NewCredential::new(pid(2), cid(1)))
            .await,
        Err(StoreError::Rejected(Rejection::AlreadyRegistered))
    );
    assert_eq!(state(&pool, 2).await, NOT);

    pool.close().await;
    running.stop().expect("stops");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn enrollment_is_stored_state_not_derived_from_credentials() {
    let (running, pool) = setup().await;
    let creds = PgCredentialStore::new(pool.clone());

    // credentials の行を消しても Enrolled のまま。
    seed_not_enrolled(&pool, 1).await;
    creds
        .register_credential(&NewCredential::new(pid(1), cid(1)))
        .await
        .expect("register");
    sqlx::query("DELETE FROM credentials")
        .execute(&pool)
        .await
        .expect("delete");
    assert_eq!(state(&pool, 1).await, ENR);

    // credentials の行だけを直接入れても NotEnrolled のまま。
    seed_not_enrolled(&pool, 2).await;
    sqlx::query("INSERT INTO credentials (credential_id, principal_id) VALUES ($1, $2)")
        .bind(cid(2).as_bytes())
        .bind(pid(2).as_bytes())
        .execute(&pool)
        .await
        .expect("direct insert");
    assert_eq!(state(&pool, 2).await, NOT);

    pool.close().await;
    running.stop().expect("stops");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn concurrent_registrations_for_one_principal_all_succeed() {
    let (running, pool) = setup().await;
    seed_not_enrolled(&pool, 1).await;
    let mut tasks = Vec::new();
    for i in 0..8u8 {
        let creds = PgCredentialStore::new(pool.clone());
        tasks.push(tokio::spawn(async move {
            creds
                .register_credential(&NewCredential::new(pid(1), cid(0x10 + i)))
                .await
        }));
    }
    for t in tasks {
        assert_eq!(t.await.expect("join"), Ok(()));
    }
    assert_eq!(count(&pool, "SELECT count(*) FROM credentials").await, 8);
    assert_eq!(state(&pool, 1).await, ENR);
    pool.close().await;
    running.stop().expect("stops");
}

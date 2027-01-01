//! 登録状態が登録済みから戻らないことの確認（TASK-758 3/6。`IDLK-21`・`IDLK-25`・`AUDB-79`）。
//! Docker が要るので `#[ignore]`。参照実装の合格で、組込み先の合格に数えず、これらの ID を確定にしない（ACPT-7）。
//! 秘密値は実行ごとに作る（SECR-23）。失敗の文に ID・値を出さない。

mod common;

use common::rand_secret;
use fandhe_auth_adapter_pg::{
    PgCredentialStore, PgEnrollmentStore, PgInvitationStore, PgPrincipalStore, PgRecoveryCodeStore,
    PgRecoveryFlowStore, PgRevocationStore, PgSessionStore, install_invitation_schema,
    install_recovery_flow_schema, install_revocation_schema,
};
use fandhe_auth_core::db_contract::{
    ActingSessionAfter, ActingSessionCondition, AuthenticatedSession, ChangeKind,
    CredentialEnrollment, CredentialId, CredentialName, CredentialRevocation, CredentialStore,
    EnrollmentStore, InvitationStore, NewCredential, NewRecoveryCode, PresentedRecoveryCode,
    PresentedReinvitation, PrincipalId, PrincipalRevocation, PrincipalSessionsRevocation, Recorded,
    RecoveryCodeId, RecoveryCompletion, RecoveryFlowStore, RecoveryStart, ReinvitationRedemption,
    RevocationStore, SessionId, StoreError,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig, RunningHarness};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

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
        .max_connections(12)
        .connect_with(opts)
        .await
        .expect("connect");
    install_recovery_flow_schema(&pool).await.expect("schema");
    install_invitation_schema(&pool).await.expect("schema");
    install_revocation_schema(&pool).await.expect("schema");
    (running, pool)
}

fn pid(b: u8) -> PrincipalId {
    PrincipalId::new(vec![b; 16]).expect("principal")
}

fn cid(b: u8) -> CredentialId {
    CredentialId::new(vec![b; 16]).expect("cid")
}

/// 本人 `p` の操作中にする通常のスコープのセッションを置く。
async fn acting_session(pool: &PgPool, p: u8) -> AuthenticatedSession {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    let sid = SessionId::new(format!("monotonic-{p}-{n}")).expect("sid");
    PgSessionStore::new(pool.clone())
        .seed_standard_session(&sid, 1, 1, 1_000_000)
        .await
        .expect("session");
    PgRevocationStore::new(pool.clone())
        .seed_session_principal(&sid, &pid(p))
        .await
        .expect("owner");
    AuthenticatedSession::new(sid, pid(p))
}

/// 操作中のセッションを残す削除の入力。
fn removal(
    current: &AuthenticatedSession,
    target: CredentialId,
    at_ms: i64,
) -> CredentialRevocation {
    let acting = ActingSessionCondition::new(current.clone(), at_ms);
    CredentialRevocation::new(acting, target, ActingSessionAfter::Keep)
}

async fn state(pool: &PgPool, p: u8) -> Result<Option<CredentialEnrollment>, StoreError> {
    PgEnrollmentStore::new(pool.clone())
        .credential_enrollment(&pid(p))
        .await
}

async fn seed_not_enrolled(pool: &PgPool, p: u8) -> Result<(), StoreError> {
    PgEnrollmentStore::new(pool.clone())
        .seed_not_enrolled(&pid(p))
        .await
}

async fn register(pool: &PgPool, p: u8, c: u8) -> Result<(), StoreError> {
    PgCredentialStore::new(pool.clone())
        .register_credential(&NewCredential::new(pid(p), cid(c)))
        .await
}

async fn listed(pool: &PgPool, p: u8) -> usize {
    PgCredentialStore::new(pool.clone())
        .list_credentials(&pid(p))
        .await
        .expect("list")
        .len()
}

/// 競合による `Retryable`・`Rejected` は想定内。それ以外の失敗は想定外。
fn is_unexpected(r: &Result<(), StoreError>) -> bool {
    matches!(r, Err(StoreError::Unknown))
}

fn rec<C>(c: C) -> Recorded<C> {
    Recorded::new(c, ChangeKind::Revocation)
}

fn reinvitation(s: &str) -> PresentedReinvitation {
    PresentedReinvitation::new(SecretString::new(s.to_owned())).expect("reinvitation")
}

async fn seed_principal(pool: &PgPool, p: u8) {
    PgPrincipalStore::new(pool.clone())
        .seed_principal(&pid(p))
        .await
        .expect("principal");
}

/// 復旧セッションを開始で作る（コードは本人の分を 1 本だけ入れる）。
async fn recovery_session(pool: &PgPool, p: u8) -> SessionId {
    let code = PresentedRecoveryCode::new(
        pid(p),
        RecoveryCodeId::new(vec![p; 16]).expect("id"),
        SecretString::new(rand_secret()),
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
    Recorded::new(
        RecoveryCompletion::new(
            sid.clone(),
            NewCredential::new(pid(p), cid(c)),
            codes,
            1_010,
        )
        .expect("completion"),
        ChangeKind::Revocation,
    )
    .with_kind(ChangeKind::Issuance)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn enrolled_never_reverts_through_any_write_operation() {
    let (running, pool) = setup().await;
    let creds = PgCredentialStore::new(pool.clone());
    let rev = PgRevocationStore::new(pool.clone());

    // 登録済みにする。
    seed_not_enrolled(&pool, 1).await.expect("seed");
    seed_principal(&pool, 1).await;
    assert_eq!(state(&pool, 1).await, NOT);
    register(&pool, 1, 1).await.expect("register");
    assert_eq!(state(&pool, 1).await, ENR);

    // 名前の変更と署名カウンタの更新。
    let name = CredentialName::new("k".to_owned()).expect("name");
    assert_eq!(
        creds.rename_credential(&pid(1), &cid(1), &name).await,
        Ok(())
    );
    assert_eq!(creds.update_sign_count(&pid(1), &cid(1), 5).await, Ok(()));
    assert_eq!(state(&pool, 1).await, ENR);

    // 唯一の credential を失効させる。有効な passkey が 0 件でも登録済みのまま（IDLK-25）。
    assert_eq!(listed(&pool, 1).await, 1);
    let acting1 = acting_session(&pool, 1).await;
    assert_eq!(
        rev.revoke_credential_with_notice(rec(removal(&acting1, cid(1), 20)))
            .await,
        Ok(())
    );
    assert_eq!(listed(&pool, 1).await, 0);
    assert_eq!(state(&pool, 1).await, ENR);

    // 準備の再実行は主キー違反で失敗し、状態は変わらない。
    assert!(seed_not_enrolled(&pool, 1).await.is_err());
    assert_eq!(state(&pool, 1).await, ENR);

    // 有効 0 件の登録済みの本人に再招待を消費する。
    let r = rand_secret();
    PgInvitationStore::new(pool.clone())
        .seed_reinvitation(&reinvitation(&r), &pid(1), 10_000)
        .await
        .expect("seed reinvitation");
    PgInvitationStore::new(pool.clone())
        .redeem_reinvitation(
            Recorded::new(
                ReinvitationRedemption::new(reinvitation(&r), cid(2)),
                ChangeKind::Link,
            ),
            500,
        )
        .await
        .expect("redeem");
    assert_eq!(state(&pool, 1).await, ENR);

    // credential ID の重複の登録は失敗し、状態は変わらない。
    assert!(register(&pool, 1, 2).await.is_err());
    assert_eq!(state(&pool, 1).await, ENR);

    // セッション全体の失効と本人の失効。
    assert_eq!(
        rev.revoke_principal_sessions_with_notice(rec(PrincipalSessionsRevocation::new(
            pid(1),
            None,
            30
        )))
        .await,
        Ok(())
    );
    assert_eq!(state(&pool, 1).await, ENR);
    assert_eq!(
        rev.revoke_principal_with_notice(rec(PrincipalRevocation::new(pid(1), 40)))
            .await,
        Ok(())
    );
    assert_eq!(state(&pool, 1).await, ENR);

    // 復旧の完了（旧 credential の全失効と新規登録）。その後に新しい credential も失効させる。
    seed_not_enrolled(&pool, 2).await.expect("seed");
    seed_principal(&pool, 2).await;
    register(&pool, 2, 0x21).await.expect("register");
    let sid = recovery_session(&pool, 2).await;
    PgRecoveryFlowStore::new(pool.clone())
        .complete_recovery(completion(&sid, 2, 0x22))
        .await
        .expect("complete");
    assert_eq!(state(&pool, 2).await, ENR);
    let acting2 = acting_session(&pool, 2).await;
    assert_eq!(
        rev.revoke_credential_with_notice(rec(removal(&acting2, cid(0x22), 50)))
            .await,
        Ok(())
    );
    assert_eq!(listed(&pool, 2).await, 0);
    assert_eq!(state(&pool, 2).await, ENR);

    pool.close().await;
    running.stop().expect("stops");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn enrollment_changes_do_not_spill_to_other_principals() {
    let (running, pool) = setup().await;
    let rev = PgRevocationStore::new(pool.clone());
    seed_not_enrolled(&pool, 1).await.expect("seed");
    seed_not_enrolled(&pool, 2).await.expect("seed");
    seed_principal(&pool, 1).await;
    register(&pool, 1, 1).await.expect("register");
    let acting1 = acting_session(&pool, 1).await;
    assert_eq!(
        rev.revoke_credential_with_notice(rec(removal(&acting1, cid(1), 20)))
            .await,
        Ok(())
    );
    // 対照: 本人 1 は登録済み、本人 2 は未登録のまま、記録の無い本人 3 は None。
    assert_eq!(state(&pool, 1).await, ENR);
    assert_eq!(state(&pool, 2).await, NOT);
    assert_eq!(state(&pool, 3).await, Ok(None));
    pool.close().await;
    running.stop().expect("stops");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn concurrent_writes_never_revert_enrollment() {
    let (running, pool) = setup().await;
    seed_not_enrolled(&pool, 1).await.expect("seed");
    seed_principal(&pool, 1).await;
    register(&pool, 1, 0xA0).await.expect("register");

    let done = Arc::new(AtomicBool::new(false));
    let reader = {
        let pool = pool.clone();
        let done = Arc::clone(&done);
        tokio::spawn(async move {
            let (mut seen_enrolled, mut bad, mut reads) = (false, 0u32, 0u32);
            loop {
                let finished = done.load(Ordering::SeqCst);
                match state(&pool, 1).await {
                    Ok(Some(CredentialEnrollment::Enrolled)) => seen_enrolled = true,
                    // 一時的な失敗は成功に数えず、戻りにも数えない。
                    Err(StoreError::Retryable) => {}
                    _ => bad += 1,
                }
                reads += 1;
                if finished {
                    return (seen_enrolled, bad, reads);
                }
                tokio::task::yield_now().await;
            }
        })
    };

    let acting1 = acting_session(&pool, 1).await;
    let mut writers = Vec::new();
    for i in 0..6u8 {
        let pool = pool.clone();
        let acting1 = acting1.clone();
        writers.push(tokio::spawn(async move {
            let rev = PgRevocationStore::new(pool.clone());
            // (登録の成功, 失効の成功, 想定外の失敗) の件数。競合による Retryable・Rejected は想定内。
            let (mut reg_ok, mut rev_ok, mut unexpected) = (0u32, 0u32, 0u32);
            for j in 0..5u8 {
                let c = 0x10 + i * 8 + j;
                let r = register(&pool, 1, c).await;
                reg_ok += u32::from(r.is_ok());
                unexpected += u32::from(is_unexpected(&r));
                let r = rev
                    .revoke_credential_with_notice(rec(removal(&acting1, cid(c), 100)))
                    .await;
                rev_ok += u32::from(r.is_ok());
                unexpected += u32::from(is_unexpected(&r));
                // 準備の再実行は主キー違反で失敗するのが正しい（種類は問わない）。成功は巻き戻しの疑い。
                let r = seed_not_enrolled(&pool, 1).await;
                unexpected += u32::from(r.is_ok());
            }
            (reg_ok, rev_ok, unexpected)
        }));
    }
    let (mut reg_ok, mut rev_ok, mut unexpected) = (0u32, 0u32, 0u32);
    for w in writers {
        let (a, b, c) = w.await.expect("join");
        reg_ok += a;
        rev_ok += b;
        unexpected += c;
    }
    done.store(true, Ordering::SeqCst);
    let (seen_enrolled, bad, reads) = reader.await.expect("join");
    assert_eq!(unexpected, 0, "unexpected write failures");
    assert!(
        reg_ok > 0 && rev_ok > 0,
        "writers must succeed at least once"
    );
    assert!(reads > 0 && seen_enrolled, "reader must observe Enrolled");
    assert_eq!(bad, 0, "enrollment reverted after being observed");
    assert_eq!(state(&pool, 1).await, ENR);

    pool.close().await;
    running.stop().expect("stops");
}

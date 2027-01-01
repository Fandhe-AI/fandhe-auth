//! 台帳の記録を伴う passkey の削除と復旧の完了の PostgreSQL 参照実装（TASK-616 6/8。AUDB-68）。
//! Docker が要るので `#[ignore]`。参照実装の合格は組込み先の合格に数えず、AUDB-68・ORST-12 の確定にならない（ACPT-7）。
//! 出力は件数と番号だけで、ID・秘密部・DB の誤りの文を出さない（SECR-23）。
//! 契約テストの表 `ledger_backed::cases`・`effects::effect_cases`・`lineages::lineage_cases` も、参照実装の各 store をまとめた包みで流す。

mod common;
mod ledger_rows;

use common::rand_secret;
use common::recovery_observe::{observe_recovery, recovery_fault, revocation_fault};
use fandhe_auth_adapter_pg::{
    PgCredentialStore, PgLedgerApplicationStore, PgRecoveryCodeStore, PgRecoveryFlowStore,
    PgRevocationStore, PgSessionStore, PgTokenStore, PgTombstoneLedger, RecoveryFault,
    RevocationFault, install_ledger_application_schema, install_recovery_flow_schema,
    install_signing_key_schema, install_tombstone_ledger_schema,
};
use fandhe_auth_core::db_contract::{
    ActingSessionAfter, ActingSessionCondition, AgentRegistrationId, AgentRegistrationRevocation,
    AuthCodeClientId, AuthenticatedSession, ChangeKind, CredentialId, CredentialRevocation,
    CredentialStore, LeasedOutboxNotice, LedgerActor, LedgerApplicationStore, LedgerApplyError,
    LedgerChange, LedgerGapSettlement, LedgerGaps, LedgerHead, LedgerId, LedgerIdRegistration,
    LedgerOperatorId, LedgerPage, LedgerReapplyBatch, LedgerReapplyReport, LedgerReceipt,
    LedgerRecord, LedgerSeq, LedgerSeqMatch, LedgerTip, LedgerWriterId, NewCredential,
    NewLedgerEntry, NewRecoveryCode, NewRefresh, OutboxEntryId, OutboxSenderId,
    PresentedRecoveryCode, PrincipalId, PrincipalRevocation, PrincipalSessionsRevocation, Recorded,
    RecoveryCodeId, RecoveryCompletion, RecoveryFlowStore, RecoveryStart, RefreshJti,
    RefreshLineageRevocation, RefreshRotation, RefreshRotationOutcome, Rejection, RevocationStore,
    SessionId, SessionRevocation, SessionScopeAssignment, SessionStore, SigningKeyId, StoreError,
    TokenStore, TombstoneLedger,
};
use fandhe_auth_db_tests::contract::ledger_backed::lineages::{
    AgentRevocationMarkSeed, LedgerIdUnreadableSeed, RefreshLineageNoticeReadBack,
    SessionRevocationMarkSeed,
};
use fandhe_auth_db_tests::contract::ledger_backed::{UnusableSession, UnusableSessionSeed};
use fandhe_auth_db_tests::contract::ledger_effects::{
    LedgerEffectReadBack, LedgerPrincipalEffects, LedgerPrincipalState,
};
use fandhe_auth_db_tests::contract::recovery_flow::{
    CompleteInjection, RecoveryFlowInterruptedComplete, RecoveryFlowReadBack, RecoveryFlowSeed,
    RecoveryObservation, RecoverySeedPlan,
};
use fandhe_auth_db_tests::contract::revocation::credential_delete::{
    CredentialDeleteSessionTimes, CredentialDeleteSessionTimesReadBack,
};
use fandhe_auth_db_tests::contract::revocation::principal_injection::{
    PrincipalInterruptedRevoke, PrincipalRevokeInjection,
};
use fandhe_auth_db_tests::contract::token::agent_reuse::AgentLineageSeed;
use fandhe_auth_db_tests::contract::token::session_validity::SessionOwnedRefreshSeed;
use fandhe_auth_db_tests::contract::token::{RefreshReuseEffects, RefreshReuseReadBack};
use fandhe_auth_db_tests::suite;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig, RunningHarness};
use fandhe_auth_secret::SecretString;
use ledger_rows::{ROWS_LEDGER, batch_of};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::future::Future;
use std::num::NonZeroU32;
use std::sync::OnceLock;

const REJECTED: Result<(), StoreError> = Err(StoreError::Rejected(Rejection::AlreadyConsumed));
const T0: i64 = 1_000;
const EXPIRES: i64 = 100_000;

/// [`ROWS_LEDGER`] を登録した業務の DB。
async fn setup() -> (RunningHarness, PgPool) {
    let (running, pool, _) = setup_with_options().await;
    register(&pool, ROWS_LEDGER).await;
    (running, pool)
}

async fn connect(opts: PgConnectOptions) -> PgPool {
    PgPoolOptions::new()
        .max_connections(10)
        .connect_with(opts)
        .await
        .expect("connect")
}

/// 業務の DB の接続の設定も返す（台帳のデータベースと読み取り専用の接続を作るため）。
async fn setup_with_options() -> (RunningHarness, PgPool, PgConnectOptions) {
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
    let pool = connect(opts.clone()).await;
    install_recovery_flow_schema(&pool).await.expect("schema");
    install_signing_key_schema(&pool).await.expect("keys");
    install_ledger_application_schema(&pool)
        .await
        .expect("ledger application");
    (running, pool, opts)
}

fn pid(p: u8) -> PrincipalId {
    PrincipalId::new(vec![p; 16]).expect("principal")
}

fn cid(p: u8, c: u8) -> CredentialId {
    CredentialId::new(vec![c, p, c, p]).expect("cid")
}

/// passkey 2 件と他のセッション 1 件を持つ本人を入れる。
async fn seed(pool: &PgPool, p: u8) {
    let creds = PgCredentialStore::new(pool.clone());
    for c in [10u8, 11] {
        creds
            .register_credential(&NewCredential::new(pid(p), cid(p, c)))
            .await
            .expect("credential");
    }
    let sid = acting_sid(p);
    PgSessionStore::new(pool.clone())
        .seed_standard_session(&sid, 1, 1, EXPIRES)
        .await
        .expect("session");
    PgRevocationStore::new(pool.clone())
        .seed_session_principal(&sid, &pid(p))
        .await
        .expect("owner");
}

/// 本人 `p` の操作中のセッション。値は実行ごとに作る（SECR-23）。
fn acting_sid(p: u8) -> SessionId {
    static SALT: OnceLock<String> = OnceLock::new();
    let salt = SALT.get_or_init(rand_secret);
    SessionId::new(format!("{salt}-{p}")).expect("sid")
}

/// 本人 `p` の操作中のセッションを条件にした削除の入力。
fn change_of(
    p: u8,
    target: CredentialId,
    sid: SessionId,
    after: ActingSessionAfter,
) -> CredentialRevocation {
    let current = AuthenticatedSession::new(sid, pid(p));
    let acting = ActingSessionCondition::new(current, T0 + 1);
    CredentialRevocation::new(acting, target, after)
}

fn record(seq: i64, p: u8, change: LedgerChange) -> LedgerRecord {
    let seq = LedgerSeq::new(seq).expect("seq");
    let actor = Some(LedgerActor::Principal(pid(p)));
    LedgerRecord::new(ROWS_LEDGER, seq, change, actor, T0, None)
}

fn removal_record(seq: i64, p: u8, c: u8) -> LedgerRecord {
    record(seq, p, LedgerChange::credential_removal(cid(p, c)))
}

fn recovery_record(seq: i64, p: u8, c: u8) -> LedgerRecord {
    record(seq, p, LedgerChange::recovery_credential_removal(cid(p, c)))
}

/// 本人 `p` が、`record` を添えて自分か他人の passkey `target` を削除する。
fn removal(p: u8, target: CredentialId, record: LedgerRecord) -> Recorded<CredentialRevocation> {
    let change = change_of(p, target, acting_sid(p), ActingSessionAfter::Revoke)
        .with_ledger_entry(record)
        .expect("record matches");
    Recorded::new(change, ChangeKind::Revocation)
}

fn code(p: u8, id: u8, secret: &str) -> PresentedRecoveryCode {
    PresentedRecoveryCode::new(
        pid(p),
        RecoveryCodeId::new(vec![id; 16]).expect("id"),
        SecretString::new(secret.to_owned()),
    )
    .expect("code")
}

/// 復旧コードを入れて開始し、復旧セッションを返す。
async fn start(pool: &PgPool, p: u8) -> SessionId {
    let secret = rand_secret();
    PgRecoveryCodeStore::new(pool.clone())
        .seed_recovery_code(&code(p, p, &secret))
        .await
        .expect("code");
    let sid = SessionId::new(rand_secret()).expect("sid");
    let start = RecoveryStart::new(code(p, p, &secret), sid.clone(), EXPIRES, T0).expect("start");
    PgRecoveryFlowStore::new(pool.clone())
        .start_recovery(Recorded::new(start, ChangeKind::Issuance))
        .await
        .expect("start ok");
    sid
}

fn completion(
    session: &SessionId,
    p: u8,
    records: Vec<LedgerRecord>,
) -> Recorded<RecoveryCompletion> {
    let new_code = NewRecoveryCode::new(
        RecoveryCodeId::new(vec![200, p]).expect("id"),
        SecretString::new(rand_secret()),
    )
    .expect("new code");
    let completion = RecoveryCompletion::new(
        session.clone(),
        NewCredential::new(pid(p), cid(p, 50)),
        vec![new_code],
        T0 + 10,
    )
    .expect("completion")
    .with_ledger_records(records)
    .expect("records");
    Recorded::new(completion, ChangeKind::Revocation).with_kind(ChangeKind::Issuance)
}

/// 状態と番号の件数の写し。
async fn snapshot(pool: &PgPool) -> Vec<i64> {
    let mut v = Vec::new();
    for sql in [
        "SELECT applied_seq FROM ledger_application_state WHERE state_id = 1",
        "SELECT count(*) FROM ledger_applied_records",
        "SELECT count(*) FROM credentials",
        "SELECT count(*) FROM credential_revocations",
        "SELECT count(*) FROM auth_sessions WHERE revoked_at_ms IS NOT NULL",
        "SELECT count(*) FROM revocation_change_records",
        "SELECT count(*) FROM outbox_notices",
        "SELECT count(*) FROM recovery_codes WHERE revoked",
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

async fn applied(pool: &PgPool) -> Option<i64> {
    PgLedgerApplicationStore::new(pool.clone())
        .applied_ledger_seq()
        .await
        .expect("applied")
        .map(LedgerSeq::get)
}

/// [`ROWS_LEDGER`] を登録する（運用担当の役）。
async fn register(pool: &PgPool, id: LedgerId) {
    let got = PgLedgerApplicationStore::new(pool.clone())
        .register_ledger_id(id)
        .await
        .expect("register");
    assert_eq!(got, LedgerIdRegistration::Registered);
}

async fn reapply(pool: &PgPool, records: Vec<LedgerRecord>) {
    register(pool, ROWS_LEDGER).await;
    let batch = batch_of(None, records);
    let report = PgLedgerApplicationStore::new(pool.clone())
        .reapply_ledger_records(&batch)
        .await
        .expect("reapply");
    assert!(report.halted_at_skipped().is_none());
}

async fn live_sessions(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM auth_sessions WHERE revoked_at_ms IS NULL")
        .fetch_one(pool)
        .await
        .expect("count")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn removal_and_recovery_advance_the_applied_number() {
    let (running, pool) = setup().await;
    seed(&pool, 1).await;
    let store = PgRevocationStore::new(pool.clone());
    store
        .revoke_credential_with_notice(removal(1, cid(1, 10), removal_record(1, 1, 10)))
        .await
        .expect("removal");
    assert_eq!(applied(&pool).await, Some(1));
    assert_eq!(live_sessions(&pool).await, 0);

    let sid = start(&pool, 1).await;
    PgRecoveryFlowStore::new(pool.clone())
        .complete_recovery(completion(&sid, 1, vec![recovery_record(2, 1, 11)]))
        .await
        .expect("complete");
    assert_eq!(applied(&pool).await, Some(2));
    drop(running);
}

/// 確かめた番号は、記録を添えた通常の操作では進まない（AUDB-70）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn removal_and_recovery_keep_the_confirmed_number() {
    let (running, pool) = setup().await;
    seed(&pool, 1).await;
    let application = PgLedgerApplicationStore::new(pool.clone());
    let one = LedgerSeq::new(1).expect("seq");
    reapply(&pool, vec![removal_record(1, 1, 99)]).await;
    assert_eq!(
        application
            .advance_confirmed_ledger_seq(
                LedgerHead::new(ROWS_LEDGER, Some(one)).tip().expect("tip")
            )
            .await,
        Ok(LedgerSeqMatch::Matched)
    );

    PgRevocationStore::new(pool.clone())
        .revoke_credential_with_notice(removal(1, cid(1, 10), removal_record(2, 1, 10)))
        .await
        .expect("removal");
    assert_eq!(applied(&pool).await, Some(2));
    assert_eq!(application.confirmed_ledger_seq().await, Ok(Some(one)));

    let sid = start(&pool, 1).await;
    PgRecoveryFlowStore::new(pool.clone())
        .complete_recovery(completion(&sid, 1, vec![recovery_record(3, 1, 11)]))
        .await
        .expect("complete");
    assert_eq!(applied(&pool).await, Some(3));
    assert_eq!(application.confirmed_ledger_seq().await, Ok(Some(one)));
    drop(running);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn interrupted_removal_changes_nothing_and_reapply_resolves_it() {
    let (running, pool) = setup().await;
    seed(&pool, 1).await;
    let before = snapshot(&pool).await;
    let result = PgRevocationStore::new(pool.clone())
        .revoke_credential_with_notice_interrupted(
            removal(1, cid(1, 10), removal_record(1, 1, 10)),
            RevocationFault::BeforeCommit,
        )
        .await;
    assert_eq!(result, Err(StoreError::Unknown));
    assert_eq!(snapshot(&pool).await, before);

    reapply(&pool, vec![removal_record(1, 1, 10)]).await;
    assert_eq!(applied(&pool).await, Some(1));
    drop(running);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn interrupted_recovery_changes_nothing() {
    let (running, pool) = setup().await;
    seed(&pool, 1).await;
    let sid = start(&pool, 1).await;
    let before = snapshot(&pool).await;
    let records = vec![recovery_record(1, 1, 10), recovery_record(2, 1, 11)];
    let result = PgRecoveryFlowStore::new(pool.clone())
        .complete_recovery_interrupted(completion(&sid, 1, records), RecoveryFault::AfterRevocation)
        .await;
    assert_eq!(result, Err(StoreError::Unknown));
    assert_eq!(snapshot(&pool).await, before);
    drop(running);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn removal_after_reapply_still_revokes_sessions() {
    let (running, pool) = setup().await;
    seed(&pool, 1).await;
    reapply(&pool, vec![removal_record(1, 1, 10)]).await;
    assert_eq!(live_sessions(&pool).await, 1);
    PgRevocationStore::new(pool.clone())
        .revoke_credential_with_notice(removal(1, cid(1, 10), removal_record(1, 1, 10)))
        .await
        .expect("removal");
    assert_eq!(live_sessions(&pool).await, 0);
    assert_eq!(applied(&pool).await, Some(1));
    drop(running);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn numbers_confirmed_out_of_order_reach_the_end() {
    let (running, pool) = setup().await;
    seed(&pool, 1).await;
    seed(&pool, 2).await;
    let store = PgRevocationStore::new(pool.clone());
    store
        .revoke_credential_with_notice(removal(2, cid(2, 10), removal_record(2, 2, 10)))
        .await
        .expect("second number first");
    assert_eq!(applied(&pool).await, None);
    store
        .revoke_credential_with_notice(removal(1, cid(1, 10), removal_record(1, 1, 10)))
        .await
        .expect("first number");
    assert_eq!(applied(&pool).await, Some(2));
    drop(running);
}

/// 1 回の読み取りの上限（1000）を超える続きの番号も、次の欠番の手前まで進める。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn applied_number_advances_past_one_page_and_stops_at_a_gap() {
    let (running, pool) = setup().await;
    seed(&pool, 1).await;
    sqlx::query(
        "INSERT INTO ledger_applied_records (seq) \
        SELECT g FROM generate_series(2, 2500) AS g WHERE g <> 2400",
    )
    .execute(&pool)
    .await
    .expect("applied records");
    PgRevocationStore::new(pool.clone())
        .revoke_credential_with_notice(removal(1, cid(1, 10), removal_record(1, 1, 10)))
        .await
        .expect("removal");
    assert_eq!(applied(&pool).await, Some(2399));
    drop(running);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn unmatched_records_are_refused_and_change_nothing() {
    let (running, pool) = setup().await;
    seed(&pool, 1).await;
    seed(&pool, 2).await;
    let sid = start(&pool, 1).await;
    let before = snapshot(&pool).await;

    // 他人の passkey の削除。
    let result = PgRevocationStore::new(pool.clone())
        .revoke_credential_with_notice(removal(1, cid(2, 10), removal_record(1, 2, 10)))
        .await;
    assert_eq!(result, REJECTED);

    let flow = PgRecoveryFlowStore::new(pool.clone());
    // 記録に無い passkey がある。
    let missing = vec![recovery_record(1, 1, 10)];
    assert_eq!(
        flow.complete_recovery(completion(&sid, 1, missing)).await,
        REJECTED
    );
    // 他人の passkey の記録が混じる。
    let foreign = vec![
        recovery_record(1, 1, 10),
        recovery_record(2, 1, 11),
        recovery_record(3, 2, 10),
    ];
    assert_eq!(
        flow.complete_recovery(completion(&sid, 1, foreign)).await,
        REJECTED
    );
    assert_eq!(snapshot(&pool).await, before);
    drop(running);
}

/// 同じ passkey の並行の削除は、操作中のセッションを残すなら 2 件とも成功し、記録は 2 件になる。通知は増えない。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn concurrent_removals_of_one_passkey_both_succeed() {
    let (second, applied_seq, live, rows) = concurrent_removals(ActingSessionAfter::Keep).await;
    assert_eq!(second, Ok(()));
    assert_eq!((applied_seq, live), (Some(2), 1));
    // [適用済み, 番号の記録, passkey, 失効の印, 失効セッション, 変更の記録, 通知, 失効コード]
    assert_eq!(rows, [2, 2, 2, 1, 1, 2, 1, 0]);
}

/// SESS-38: 先の削除が操作中のセッションを失効させたら、後の削除は拒否され、何も残さない。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn a_concurrent_removal_from_the_revoked_session_is_refused() {
    let (second, applied_seq, live, rows) = concurrent_removals(ActingSessionAfter::Revoke).await;
    assert_eq!(second, REJECTED);
    assert_eq!((applied_seq, live), (Some(1), 0));
    assert_eq!(rows, [1, 1, 2, 1, 2, 1, 1, 0]);
}

/// 同じ passkey の削除 2 件を順に並ばせ、後の結果・適用済みの番号・有効なセッション数・行数を返す。
async fn concurrent_removals(
    after: ActingSessionAfter,
) -> (Result<(), StoreError>, Option<i64>, i64, Vec<i64>) {
    let (running, pool) = setup().await;
    seed(&pool, 1).await;
    let sid = SessionId::new(rand_secret()).expect("sid");
    PgSessionStore::new(pool.clone())
        .seed_session(&sid, 1, 1, EXPIRES)
        .await
        .expect("session");
    let store = PgRevocationStore::new(pool.clone());
    store
        .seed_session_principal(&sid, &pid(1))
        .await
        .expect("owner");
    store
        .seed_session_client(&sid, b"client")
        .await
        .expect("client");

    // 番号の行を押さえ、先の削除が確定する前に後の削除を並ばせる。
    let mut blocker = pool.begin().await.expect("begin");
    sqlx::query("SELECT applied_seq FROM ledger_application_state FOR UPDATE")
        .execute(&mut *blocker)
        .await
        .expect("lock");
    let spawn = |seq: i64| {
        let store = PgRevocationStore::new(pool.clone());
        let change = change_of(1, cid(1, 10), acting_sid(1), after)
            .with_ledger_entry(removal_record(seq, 1, 10))
            .expect("record matches");
        tokio::spawn(async move {
            store
                .revoke_credential_with_notice(Recorded::new(change, ChangeKind::Revocation))
                .await
        })
    };
    let first = spawn(1);
    wait_for_lock_waiters(&pool, 1).await;
    let second = spawn(2);
    wait_for_lock_waiters(&pool, 2).await;
    blocker.commit().await.expect("release");

    assert_eq!(first.await.expect("join"), Ok(()));
    let second = second.await.expect("join");
    let out = (
        second,
        applied(&pool).await,
        live_sessions(&pool).await,
        snapshot(&pool).await,
    );
    drop(running);
    out
}

/// ロック待ちの接続が `count` 件になるまで待つ。
async fn wait_for_lock_waiters(pool: &PgPool, count: i64) {
    for _ in 0..500 {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity \
            WHERE datname = current_database() AND wait_event_type = 'Lock'",
        )
        .fetch_one(pool)
        .await
        .expect("activity");
        if waiting >= count {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("lock waiters did not reach {count}");
}

/// 適用済みの番号と同じ番号で書き手が違う記録は、成功にせず何も変えない。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn a_reused_number_from_another_writer_is_refused() {
    let (running, pool) = setup().await;
    seed(&pool, 1).await;
    let by = |writer: u8, c: u8| {
        LedgerRecord::new(
            ROWS_LEDGER,
            LedgerSeq::new(1).expect("seq"),
            LedgerChange::credential_removal(cid(1, c)),
            Some(LedgerActor::Principal(pid(1))),
            T0,
            Some(LedgerWriterId::new([writer; 16])),
        )
    };
    reapply(&pool, vec![by(1, 10)]).await;
    let before = snapshot(&pool).await;

    let result = PgRevocationStore::new(pool.clone())
        .revoke_credential_with_notice(removal(1, cid(1, 11), by(2, 11)))
        .await;
    assert_eq!(result, Err(StoreError::Unknown));
    let batch = batch_of(None, vec![by(2, 11)]);
    let result = PgLedgerApplicationStore::new(pool.clone())
        .reapply_ledger_records(&batch)
        .await;
    assert_eq!(
        result.err(),
        Some(LedgerApplyError::Store(StoreError::Unknown))
    );
    assert_eq!(snapshot(&pool).await, before);

    // 同じ書き手なら続けて通る。
    PgRevocationStore::new(pool.clone())
        .revoke_credential_with_notice(removal(1, cid(1, 10), by(1, 10)))
        .await
        .expect("same writer");
    assert_eq!(live_sessions(&pool).await, 0);
    drop(running);
}

/// 先の削除で失効したセッションからの削除は、2 件とも判定を通った後の順でも DB が拒否し、何も変えない
/// （`SESS-38`・`D-2026-12-26-1` の (3)(l)）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn a_removal_from_a_just_revoked_session_is_refused() {
    let (running, pool) = setup().await;
    seed(&pool, 1).await;
    let store = PgRevocationStore::new(pool.clone());
    let mut sids = Vec::new();
    for _ in 0..2 {
        let sid = SessionId::new(rand_secret()).expect("sid");
        PgSessionStore::new(pool.clone())
            .seed_standard_session(&sid, 1, 1, EXPIRES)
            .await
            .expect("session");
        store
            .seed_session_principal(&sid, &pid(1))
            .await
            .expect("owner");
        sids.push(sid);
    }
    let keeping = |seq: i64, sid: &SessionId| {
        let change = change_of(1, cid(1, 10), sid.clone(), ActingSessionAfter::Keep)
            .with_ledger_entry(removal_record(seq, 1, 10))
            .expect("record matches");
        Recorded::new(change, ChangeKind::Revocation)
    };

    store
        .revoke_credential_with_notice(keeping(1, &sids[0]))
        .await
        .expect("first removal");
    assert_eq!(live_sessions(&pool).await, 1);
    let before = snapshot(&pool).await;
    assert_eq!(
        store
            .revoke_credential_with_notice(keeping(2, &sids[1]))
            .await,
        Err(StoreError::Rejected(Rejection::AlreadyConsumed))
    );
    assert_eq!(live_sessions(&pool).await, 1);
    assert_eq!(snapshot(&pool).await, before);
    drop(running);
}

/// 記録 1 件だけを返す台帳（欠番の証拠を手で作る）。追記はしない。
struct OneRecord(LedgerRecord);

impl TombstoneLedger for OneRecord {
    async fn append_ledger_entry(&self, _: &NewLedgerEntry) -> Result<LedgerReceipt, StoreError> {
        Err(StoreError::Unknown)
    }
    async fn ledger_head(&self) -> Result<LedgerHead, StoreError> {
        Ok(LedgerHead::new(ROWS_LEDGER, Some(self.0.seq())))
    }
    async fn read_ledger_records_after(
        &self,
        after: Option<LedgerSeq>,
        _: NonZeroU32,
    ) -> Result<LedgerPage, StoreError> {
        let after_it = Some(self.0.seq()) > after;
        let records = after_it.then(|| self.0.clone()).into_iter().collect();
        Ok(LedgerPage::new(ROWS_LEDGER, records))
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn audb70_a_settlement_and_a_removal_of_one_number_never_both_succeed() {
    let (running, pool) = setup().await;
    let application = PgLedgerApplicationStore::new(pool.clone());
    register(&pool, ROWS_LEDGER).await;
    let revocation = PgRevocationStore::new(pool.clone());
    for n in 1..=10u8 {
        seed(&pool, n).await;
        // 番号 `seq` を削除の記録と欠番の両方が取り合う。前の番号は前の回で済んでいる。
        let seq = i64::from(n);
        let after_it = OneRecord(removal_record(seq + 1, n, 11));
        let gaps = LedgerGaps::from_ledger(
            &after_it,
            LedgerSeq::new(seq - 1),
            NonZeroU32::new(10).expect("limit"),
        )
        .await
        .expect("gaps");
        let (ledger, shown) = (gaps.ledger(), gaps.numbers().to_vec());
        let operator = LedgerOperatorId::new(b"operator".to_vec()).expect("operator");
        let gaps = LedgerGapSettlement::new(gaps, ledger, &shown, operator, 1).expect("gaps");
        let target = removal(n, cid(n, 10), removal_record(seq, n, 10));
        let (settled, removed) = tokio::join!(
            application.settle_ledger_gaps(&gaps),
            revocation.revoke_credential_with_notice(target),
        );
        assert_ne!(settled.is_ok(), removed.is_ok(), "seq {seq}");
        let applied = application.applied_ledger_seq().await.expect("applied");
        assert_eq!(applied, LedgerSeq::new(seq), "seq {seq}");
    }
    drop(running);
}

/// 参照実装の各 store をまとめる包み（孤児規則のため）。契約の操作と固有の準備へ委譲するだけ。
struct Backed {
    ledger: PgTombstoneLedger,
    application: PgLedgerApplicationStore,
    revocation: PgRevocationStore,
    recovery: PgRecoveryFlowStore,
    tokens: PgTokenStore,
    pool: PgPool,
}

impl Backed {
    fn new(pool: &PgPool) -> Self {
        Self {
            ledger: PgTombstoneLedger::new(pool.clone()),
            application: PgLedgerApplicationStore::new(pool.clone()),
            revocation: PgRevocationStore::new(pool.clone()),
            recovery: PgRecoveryFlowStore::new(pool.clone()),
            tokens: PgTokenStore::new(pool.clone()),
            pool: pool.clone(),
        }
    }
}

impl TombstoneLedger for Backed {
    fn append_ledger_entry(
        &self,
        entry: &NewLedgerEntry,
    ) -> impl Future<Output = Result<LedgerReceipt, StoreError>> + Send {
        self.ledger.append_ledger_entry(entry)
    }
    fn ledger_head(&self) -> impl Future<Output = Result<LedgerHead, StoreError>> + Send {
        self.ledger.ledger_head()
    }
    fn read_ledger_records_after(
        &self,
        after: Option<LedgerSeq>,
        limit: NonZeroU32,
    ) -> impl Future<Output = Result<LedgerPage, StoreError>> + Send {
        self.ledger.read_ledger_records_after(after, limit)
    }
}

impl LedgerApplicationStore for Backed {
    fn register_ledger_id(
        &self,
        id: LedgerId,
    ) -> impl Future<Output = Result<LedgerIdRegistration, StoreError>> + Send {
        self.application.register_ledger_id(id)
    }
    fn registered_ledger_id(
        &self,
    ) -> impl Future<Output = Result<Option<LedgerId>, StoreError>> + Send {
        self.application.registered_ledger_id()
    }
    fn applied_ledger_seq(
        &self,
    ) -> impl Future<Output = Result<Option<LedgerSeq>, StoreError>> + Send {
        self.application.applied_ledger_seq()
    }
    fn reapply_ledger_records(
        &self,
        batch: &LedgerReapplyBatch,
    ) -> impl Future<Output = Result<LedgerReapplyReport, LedgerApplyError>> + Send {
        self.application.reapply_ledger_records(batch)
    }
    fn apply_ledger_mark(
        &self,
        mark: &LedgerRecord,
    ) -> impl Future<Output = Result<(), LedgerApplyError>> + Send {
        self.application.apply_ledger_mark(mark)
    }
    fn settle_ledger_gaps(
        &self,
        settlement: &LedgerGapSettlement,
    ) -> impl Future<Output = Result<(), LedgerApplyError>> + Send {
        self.application.settle_ledger_gaps(settlement)
    }
    fn confirmed_ledger_seq(
        &self,
    ) -> impl Future<Output = Result<Option<LedgerSeq>, StoreError>> + Send {
        self.application.confirmed_ledger_seq()
    }
    fn advance_confirmed_ledger_seq(
        &self,
        tip: LedgerTip,
    ) -> impl Future<Output = Result<LedgerSeqMatch, StoreError>> + Send {
        self.application.advance_confirmed_ledger_seq(tip)
    }
}

impl RevocationStore for Backed {
    fn lease_outbox_notice(
        &self,
        sender: &OutboxSenderId,
        now_ms: i64,
        lease_ms: NonZeroU32,
    ) -> impl Future<Output = Result<Option<LeasedOutboxNotice>, StoreError>> + Send {
        self.revocation
            .lease_outbox_notice(sender, now_ms, lease_ms)
    }
    fn complete_outbox_notice(
        &self,
        entry_id: &OutboxEntryId,
        now_ms: i64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        self.revocation.complete_outbox_notice(entry_id, now_ms)
    }
    fn revoke_session_with_notice(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.revocation.revoke_session_with_notice(revocation)
    }
    fn revoke_principal_with_notice(
        &self,
        revocation: Recorded<PrincipalRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.revocation.revoke_principal_with_notice(revocation)
    }
    fn revoke_principal_sessions_with_notice(
        &self,
        revocation: Recorded<PrincipalSessionsRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.revocation
            .revoke_principal_sessions_with_notice(revocation)
    }
    fn revoke_credential_with_notice(
        &self,
        revocation: Recorded<CredentialRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.revocation.revoke_credential_with_notice(revocation)
    }
    fn revoke_agent_registration_with_notice(
        &self,
        revocation: Recorded<AgentRegistrationRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.revocation
            .revoke_agent_registration_with_notice(revocation)
    }
}

impl RecoveryFlowStore for Backed {
    fn start_recovery(
        &self,
        start: Recorded<RecoveryStart>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.recovery.start_recovery(start)
    }
    fn complete_recovery(
        &self,
        completion: Recorded<RecoveryCompletion>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.recovery.complete_recovery(completion)
    }
}

impl UnusableSessionSeed for Backed {
    fn seed_unusable_session(
        &self,
        who: &PrincipalId,
        kind: UnusableSession,
        at_ms: i64,
    ) -> impl Future<Output = Result<SessionId, StoreError>> + Send {
        let (pool, who) = (self.pool.clone(), who.clone());
        async move {
            let idle = fandhe_auth_core::auth_config::AuthConfig::new().session_idle_timeout();
            let idle = i64::try_from(idle.as_millis()).map_err(|_| StoreError::Unknown)?;
            let id = SessionId::new(rand_secret()).ok_or(StoreError::Unknown)?;
            // 行の最後の操作の時刻は作成時刻。
            let (created, expires) = match kind {
                UnusableSession::AbsoluteExpiry => (at_ms - 60_000, at_ms),
                UnusableSession::IdleExpiry => (at_ms - idle, at_ms + idle),
                UnusableSession::RecoveryScope => (at_ms - 60_000, at_ms + idle),
                _ => return Err(StoreError::Unknown),
            };
            let sessions = PgSessionStore::new(pool.clone());
            if kind == UnusableSession::RecoveryScope {
                sessions
                    .seed_session(&id, created, created, expires)
                    .await?;
                common::recovery_scope::seed_recovery_scope(&pool, &id).await?;
            } else {
                sessions
                    .seed_standard_session(&id, created, created, expires)
                    .await?;
            }
            PgRevocationStore::new(pool)
                .seed_session_principal(&id, &who)
                .await?;
            Ok(id)
        }
    }
}

impl RecoveryFlowSeed for Backed {
    fn seed_recovery_flow(
        &self,
        plan: RecoverySeedPlan,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let pool = self.pool.clone();
        async move {
            let creds = PgCredentialStore::new(pool.clone());
            for id in &plan.credentials {
                creds
                    .register_credential(&NewCredential::new(plan.principal.clone(), id.clone()))
                    .await?;
            }
            let codes = PgRecoveryCodeStore::new(pool.clone());
            for code in &plan.codes {
                codes.seed_recovery_code(code).await?;
            }
            PgSessionStore::new(pool.clone())
                .seed_session(&plan.other_session, 1, 1, EXPIRES)
                .await?;
            // 通常のスコープの有効なセッションにする。
            let scope = SessionScopeAssignment::standard(plan.other_session.clone(), 1);
            PgSessionStore::new(pool.clone())
                .assign_session_scope(Recorded::new(scope, ChangeKind::Issuance))
                .await?;
            let revocation = PgRevocationStore::new(pool);
            revocation
                .seed_session_principal(&plan.other_session, &plan.principal)
                .await?;
            revocation
                .seed_session_client(&plan.other_session, &plan.other_client)
                .await
        }
    }
}

impl RecoveryFlowReadBack for Backed {
    fn observe_recovery(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<RecoveryObservation, StoreError>> + Send {
        observe_recovery(&self.pool, principal)
    }
}

impl RecoveryFlowInterruptedComplete for Backed {
    fn complete_recovery_interrupted(
        &self,
        completion: Recorded<RecoveryCompletion>,
        at: CompleteInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.recovery
            .complete_recovery_interrupted(completion, recovery_fault(at))
    }
}

impl PrincipalInterruptedRevoke for Backed {
    fn revoke_principal_interrupted(
        &self,
        revocation: Recorded<PrincipalRevocation>,
        at: PrincipalRevokeInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.revocation
            .revoke_principal_with_notice_interrupted(revocation, revocation_fault(at))
    }
    fn revoke_principal_sessions_interrupted(
        &self,
        revocation: Recorded<PrincipalSessionsRevocation>,
        at: PrincipalRevokeInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.revocation
            .revoke_principal_sessions_with_notice_interrupted(revocation, revocation_fault(at))
    }
    fn revoke_credential_interrupted(
        &self,
        revocation: Recorded<CredentialRevocation>,
        at: PrincipalRevokeInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.revocation
            .revoke_credential_with_notice_interrupted(revocation, revocation_fault(at))
    }
}

impl TokenStore for Backed {
    fn rotate_refresh(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> impl Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send {
        self.tokens.rotate_refresh(rotation)
    }
    fn revoke_refresh_lineage(
        &self,
        revocation: Recorded<RefreshLineageRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.tokens.revoke_refresh_lineage(revocation)
    }
}

impl SessionOwnedRefreshSeed for Backed {
    fn seed_session_refresh(
        &self,
        session: &SessionId,
        first: &NewRefresh,
        client: &AuthCodeClientId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.revocation.seed_session_lineage(session, first, client)
    }
}

/// 失効の印だけを立てる文（`principal_scope_pg.rs` と同じ形。試験専用）。
const MARK_SESSION_ONLY: &str = "UPDATE auth_sessions SET revoked_at_ms = $2 \
    WHERE session_id_sha256 = $1 AND revoked_at_ms IS NULL";

impl SessionRevocationMarkSeed for Backed {
    fn mark_session_revoked(
        &self,
        session: &SessionId,
        at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        // 平文のセッション値は DB へ送らず、SHA-256 だけを渡す（SECR-16）。
        let hash = ring::digest::digest(&ring::digest::SHA256, session.expose().as_bytes());
        async move {
            let done = sqlx::query(MARK_SESSION_ONLY)
                .bind(hash.as_ref().to_vec())
                .bind(at_ms)
                .execute(&self.pool)
                .await
                .map_err(|_| StoreError::Unknown)?;
            if done.rows_affected() == 1 {
                Ok(())
            } else {
                Err(StoreError::Unknown)
            }
        }
    }
}

const SESSION_TIMES: &str =
    "SELECT created_at_ms, expires_at_ms FROM auth_sessions WHERE session_id_sha256 = $1";

impl CredentialDeleteSessionTimesReadBack for Backed {
    fn read_session_times(
        &self,
        session: &SessionId,
    ) -> impl Future<Output = Result<CredentialDeleteSessionTimes, StoreError>> + Send {
        // 平文のセッション値は DB へ送らず、SHA-256 だけを渡す（SECR-16）。
        let hash = ring::digest::digest(&ring::digest::SHA256, session.expose().as_bytes());
        async move {
            let (created_at_ms, expires_at_ms): (i64, i64) = sqlx::query_as(SESSION_TIMES)
                .bind(hash.as_ref().to_vec())
                .fetch_one(&self.pool)
                .await
                .map_err(|_| StoreError::Unknown)?;
            Ok(CredentialDeleteSessionTimes {
                created_at_ms,
                expires_at_ms,
            })
        }
    }
}

/// 登録の失効の印だけを立てる文（試験専用）。
const MARK_AGENT_ONLY: &str = "UPDATE agent_registrations SET revoked_at_ms = $2 \
    WHERE registration_id = $1 AND revoked_at_ms IS NULL";

/// 台帳の ID の列の名前を変えて読めなくする。行の値・番号はそのまま残る。
const HIDE_LEDGER_ID: &str =
    "ALTER TABLE public.ledger_application_state RENAME COLUMN ledger_id TO ledger_id_hidden";
const SHOW_LEDGER_ID: &str =
    "ALTER TABLE public.ledger_application_state RENAME COLUMN ledger_id_hidden TO ledger_id";

impl LedgerIdUnreadableSeed for Backed {
    fn make_ledger_id_unreadable(&self) -> impl Future<Output = Result<(), StoreError>> + Send {
        alter(&self.pool, HIDE_LEDGER_ID)
    }
    fn restore_ledger_id(&self) -> impl Future<Output = Result<(), StoreError>> + Send {
        alter(&self.pool, SHOW_LEDGER_ID)
    }
}

async fn alter(pool: &PgPool, sql: &'static str) -> Result<(), StoreError> {
    sqlx::query(sql)
        .execute(pool)
        .await
        .map(|_| ())
        .map_err(|_| StoreError::Unknown)
}

impl AgentRevocationMarkSeed for Backed {
    fn mark_agent_registration_revoked(
        &self,
        registration: &AgentRegistrationId,
        at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let id = registration.as_bytes().to_vec();
        async move {
            let done = sqlx::query(MARK_AGENT_ONLY)
                .bind(id)
                .bind(at_ms)
                .execute(&self.pool)
                .await
                .map_err(|_| StoreError::Unknown)?;
            if done.rows_affected() == 1 {
                Ok(())
            } else {
                Err(StoreError::Unknown)
            }
        }
    }
}

impl AgentLineageSeed for Backed {
    fn seed_agent(
        &self,
        registration: &AgentRegistrationId,
        principal: &PrincipalId,
        client_id: &[u8],
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.revocation
            .seed_agent_registration(registration, principal, client_id)
    }
    fn seed_agent_lineage(
        &self,
        registration: &AgentRegistrationId,
        first: &NewRefresh,
        client: &AuthCodeClientId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.revocation
            .seed_agent_lineage(registration, first, client)
    }
    // 系列の失効の表は呼ばない。
    async fn revoke_lineage_only(&self, _: &RefreshJti, _: i64) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }
}

/// 読み返し（試験専用）。`$n` 束縛だけで、時刻は引数で渡す（AUDB-16）。誤りは `Unknown` に畳む（AUDB-5）。
impl RefreshReuseReadBack for Backed {
    async fn count_refresh_effects(
        &self,
        jtis: &[RefreshJti],
        now_ms: i64,
    ) -> Result<RefreshReuseEffects, StoreError> {
        let ids: Vec<Vec<u8>> = jtis.iter().map(|j| j.as_bytes().to_vec()).collect();
        let (stored, active, revoked_records): (i64, i64, i64) = sqlx::query_as(concat!(
            "SELECT (SELECT count(*) FROM refresh_tokens WHERE jti = ANY($1)), ",
            "(SELECT count(*) FROM refresh_tokens t ",
            "JOIN refresh_lineages l ON l.lineage_id = t.lineage_id ",
            "WHERE t.jti = ANY($1) AND t.consumed_at_ms IS NULL ",
            "AND l.revoked_at_ms IS NULL AND $2 < t.expires_at_ms), ",
            "(SELECT count(DISTINCT jti) FROM refresh_change_records ",
            "WHERE kind = 'revocation' AND jti = ANY($1))"
        ))
        .bind(ids)
        .bind(now_ms)
        .fetch_one(&self.pool)
        .await
        .map_err(|_| StoreError::Unknown)?;
        let count = |n: i64| usize::try_from(n).map_err(|_| StoreError::Unknown);
        Ok(RefreshReuseEffects {
            stored: count(stored)?,
            active: count(active)?,
            revoked_records: count(revoked_records)?,
        })
    }
}

/// - 前提: 系列を `refresh_tokens` の行から引くので、行を消さないこの参照実装だけに使う。行を消す保存先に
///   写すと、通知があっても 0 件と読む。
impl RefreshLineageNoticeReadBack for Backed {
    async fn count_lineage_notices(&self, jtis: &[RefreshJti]) -> Result<usize, StoreError> {
        let ids: Vec<Vec<u8>> = jtis.iter().map(|j| j.as_bytes().to_vec()).collect();
        let count: i64 = sqlx::query_scalar(concat!(
            "SELECT count(*) FROM refresh_lineage_notice_targets WHERE lineage_id IN ",
            "(SELECT lineage_id FROM refresh_tokens WHERE jti = ANY($1))"
        ))
        .bind(ids)
        .fetch_one(&self.pool)
        .await
        .map_err(|_| StoreError::Unknown)?;
        usize::try_from(count).map_err(|_| StoreError::Unknown)
    }
}

type PrincipalRow = (Option<String>, Option<i64>, bool);

/// 読み返し（試験専用。`ledger_contract_pg.rs` と同じ問い合わせ）。
impl LedgerEffectReadBack for Backed {
    async fn read_ledger_principal_effects(
        &self,
        principal: &PrincipalId,
    ) -> Result<LedgerPrincipalEffects, StoreError> {
        let row: Option<PrincipalRow> = sqlx::query_as(
            "SELECT state, api_keys_revoked_seq, contact_reconfirm_seq IS NOT NULL FROM principal_ledger_states WHERE principal_id = $1",
        )
        .bind(principal.as_bytes())
        .fetch_optional(&self.pool)
        .await
        .map_err(|_| StoreError::Unknown)?;
        let (state, api_keys, contact) = row.unwrap_or((None, None, false));
        let state = match state.as_deref() {
            None | Some("active") => LedgerPrincipalState::Active,
            Some("suspended") => LedgerPrincipalState::Suspended,
            Some("deleted") => LedgerPrincipalState::Deleted,
            Some(_) => return Err(StoreError::Unknown),
        };
        Ok(LedgerPrincipalEffects {
            state,
            api_keys_revoked_through: api_keys.and_then(LedgerSeq::new),
            contact_needs_reconfirmation: contact,
        })
    }

    async fn read_ledger_credential_revoked_at(
        &self,
        credential: &CredentialId,
    ) -> Result<Option<i64>, StoreError> {
        sqlx::query_scalar(
            "SELECT revoked_at_ms FROM credential_revocations WHERE credential_id = $1",
        )
        .bind(credential.as_bytes())
        .fetch_optional(&self.pool)
        .await
        .map_err(|_| StoreError::Unknown)
    }

    // 行が無ければ `Err`（退役していないと読まない）。
    async fn read_ledger_signing_key_retired_at(
        &self,
        kid: &SigningKeyId,
    ) -> Result<Option<i64>, StoreError> {
        sqlx::query_scalar("SELECT retired_at FROM signing_keys WHERE kid = $1")
            .bind(kid.as_str())
            .fetch_one(&self.pool)
            .await
            .map_err(|_| StoreError::Unknown)
    }
}

/// ケースごとに新しいデータベースを使い、確かめた番号の未確認の出発点も流す。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn ledger_backed_contract_table_runs() {
    const DATABASES: [&str; 45] = [
        "CREATE DATABASE ledger_backed_0",
        "CREATE DATABASE ledger_backed_1",
        "CREATE DATABASE ledger_backed_2",
        "CREATE DATABASE ledger_backed_3",
        "CREATE DATABASE ledger_backed_4",
        "CREATE DATABASE ledger_backed_5",
        "CREATE DATABASE ledger_backed_6",
        "CREATE DATABASE ledger_backed_7",
        "CREATE DATABASE ledger_backed_8",
        "CREATE DATABASE ledger_backed_9",
        "CREATE DATABASE ledger_backed_10",
        "CREATE DATABASE ledger_backed_11",
        "CREATE DATABASE ledger_backed_12",
        "CREATE DATABASE ledger_backed_13",
        "CREATE DATABASE ledger_backed_14",
        "CREATE DATABASE ledger_backed_15",
        "CREATE DATABASE ledger_backed_16",
        "CREATE DATABASE ledger_backed_17",
        "CREATE DATABASE ledger_backed_18",
        "CREATE DATABASE ledger_backed_19",
        "CREATE DATABASE ledger_backed_20",
        "CREATE DATABASE ledger_backed_21",
        "CREATE DATABASE ledger_backed_22",
        "CREATE DATABASE ledger_backed_23",
        "CREATE DATABASE ledger_backed_24",
        "CREATE DATABASE ledger_backed_25",
        "CREATE DATABASE ledger_backed_26",
        "CREATE DATABASE ledger_backed_27",
        "CREATE DATABASE ledger_backed_28",
        "CREATE DATABASE ledger_backed_29",
        "CREATE DATABASE ledger_backed_30",
        "CREATE DATABASE ledger_backed_31",
        "CREATE DATABASE ledger_backed_32",
        "CREATE DATABASE ledger_backed_33",
        "CREATE DATABASE ledger_backed_34",
        "CREATE DATABASE ledger_backed_35",
        "CREATE DATABASE ledger_backed_36",
        "CREATE DATABASE ledger_backed_37",
        "CREATE DATABASE ledger_backed_38",
        "CREATE DATABASE ledger_backed_39",
        "CREATE DATABASE ledger_backed_40",
        "CREATE DATABASE ledger_backed_41",
        "CREATE DATABASE ledger_backed_42",
        "CREATE DATABASE ledger_backed_43",
        "CREATE DATABASE ledger_backed_44",
    ];
    let (running, admin) = setup().await;
    let mut pools = Vec::new();
    for (n, create) in DATABASES.into_iter().enumerate() {
        sqlx::query(create).execute(&admin).await.expect("database");
        let options = (*admin.connect_options())
            .clone()
            .database(&format!("ledger_backed_{n}"));
        let pool = PgPoolOptions::new()
            .max_connections(4)
            .connect_with(options)
            .await
            .expect("connect");
        install_recovery_flow_schema(&pool).await.expect("schema");
        install_signing_key_schema(&pool).await.expect("keys");
        install_ledger_application_schema(&pool)
            .await
            .expect("ledger application");
        install_tombstone_ledger_schema(&pool)
            .await
            .expect("ledger");
        pools.push(pool);
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let report = suite::ledger_backed_report("adapter-pg", || {
        Backed::new(&pools[next.fetch_add(1, std::sync::atomic::Ordering::Relaxed)])
    })
    .await;
    report.assert_clean();
    assert_eq!(report.executed(), DATABASES.len());
    drop(running);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn audb70_a_removal_recorded_at_a_settled_gap_is_refused() {
    let (running, pool) = setup().await;
    seed(&pool, 1).await;
    // 欠番の行は書き手なしで、書き手なしの記録と区分でだけ見分ける。
    sqlx::query("INSERT INTO ledger_applied_records (seq, disposition) VALUES (1, 'gap')")
        .execute(&pool)
        .await
        .expect("gap row");
    let before = snapshot(&pool).await;
    let result = PgRevocationStore::new(pool.clone())
        .revoke_credential_with_notice(removal(1, cid(1, 10), removal_record(1, 1, 10)))
        .await;
    assert_eq!(result, Err(StoreError::Unknown));
    assert_eq!(snapshot(&pool).await, before);
    drop(running);
}

/// 同じインスタンスの別のデータベースに台帳を置く。
async fn ledger_database(pool: &PgPool, opts: &PgConnectOptions) -> PgTombstoneLedger {
    sqlx::query("CREATE DATABASE ledger_ahead")
        .execute(pool)
        .await
        .expect("database");
    let ledger = connect(opts.clone().database("ledger_ahead")).await;
    install_tombstone_ledger_schema(&ledger)
        .await
        .expect("ledger schema");
    PgTombstoneLedger::new(ledger)
}

/// 書き込みとロックが失敗する業務の DB への接続。
async fn read_only(opts: &PgConnectOptions) -> PgPool {
    let opts = opts
        .clone()
        .options([("default_transaction_read_only", "on")]);
    let pool = connect(opts).await;
    let setting: String = sqlx::query_scalar("SHOW default_transaction_read_only")
        .fetch_one(&pool)
        .await
        .expect("setting");
    assert_eq!(setting, "on");
    pool
}

/// 本人 `p` を actor にして台帳へ追記する。番号は台帳が振る。
async fn append(ledger: &PgTombstoneLedger, p: u8, change: LedgerChange) {
    let actor = LedgerActor::Principal(pid(p));
    let entry =
        NewLedgerEntry::new(change, actor, T0, LedgerWriterId::new([7; 16])).expect("entry");
    ledger.append_ledger_entry(&entry).await.expect("append");
}

/// 台帳の、適用済みの番号より後の記録。
async fn unapplied(ledger: &PgTombstoneLedger, pool: &PgPool) -> Vec<LedgerRecord> {
    let after = applied(pool).await.and_then(LedgerSeq::new);
    let limit = NonZeroU32::new(100).expect("limit");
    ledger
        .read_ledger_records_after(after, limit)
        .await
        .expect("read")
        .into_records()
}

/// 台帳の最後の番号と、業務の DB の適用済みの番号。
async fn numbers(ledger: &PgTombstoneLedger, pool: &PgPool) -> (Option<i64>, Option<i64>) {
    let last = ledger.ledger_head().await.map(|h| h.last()).expect("last");
    (last.map(LedgerSeq::get), applied(pool).await)
}

/// 台帳から読んだ記録を、そのまま再適用する。
async fn resolve(ledger: &PgTombstoneLedger, pool: &PgPool) {
    let after = applied(pool).await.and_then(LedgerSeq::new);
    let limit = NonZeroU32::new(100).expect("limit");
    let batch = LedgerReapplyBatch::from_ledger(ledger, after, limit)
        .await
        .expect("read");
    register(pool, batch.ledger()).await;
    let report = PgLedgerApplicationStore::new(pool.clone())
        .reapply_ledger_records(&batch)
        .await
        .expect("reapply");
    assert!(report.halted_at_skipped().is_none());
}

/// 失効の印がある passkey が、ちょうど `want` か。
async fn expect_revoked(pool: &PgPool, want: &[CredentialId]) {
    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM credential_revocations")
        .fetch_one(pool)
        .await
        .expect("count");
    assert_eq!(usize::try_from(total).ok(), Some(want.len()));
    for id in want {
        let marked: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM credential_revocations WHERE credential_id = $1",
        )
        .bind(id.as_bytes())
        .fetch_one(pool)
        .await
        .expect("count");
        assert_eq!(marked, 1);
    }
}

/// AUDB-68 (c)・ORST-10: 追記の後で削除が止まると台帳が先行し、台帳の記録の再適用で解消する。
/// 再適用の前の復元かどうかの判定の固定（ORST-13）は、この試験では省く。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn removal_stopped_after_append_leaves_the_ledger_ahead_until_reapplied() {
    let (running, pool, opts) = setup_with_options().await;
    let ledger = ledger_database(&pool, &opts).await;
    register(&pool, ledger.ledger_head().await.expect("head").ledger()).await;
    seed(&pool, 1).await;
    seed(&pool, 2).await;
    let store = PgRevocationStore::new(pool.clone());

    // 陽性対照: 失敗させない削除では、直後に 2 つの番号が等しい。
    append(&ledger, 2, LedgerChange::credential_removal(cid(2, 10))).await;
    let record = unapplied(&ledger, &pool).await.remove(0);
    store
        .revoke_credential_with_notice(removal(2, cid(2, 10), record))
        .await
        .expect("removal");
    let (last, done) = numbers(&ledger, &pool).await;
    assert_eq!(last, done);

    append(&ledger, 1, LedgerChange::credential_removal(cid(1, 10))).await;
    let record = unapplied(&ledger, &pool).await.remove(0);
    let before = snapshot(&pool).await;

    // DB の更新の直前の失敗（書き込めない接続）。
    let blocked = PgRevocationStore::new(read_only(&opts).await)
        .revoke_credential_with_notice(removal(1, cid(1, 10), record.clone()))
        .await;
    assert_eq!(blocked, Err(StoreError::Unknown));
    assert_eq!(snapshot(&pool).await, before);
    let (last, done) = numbers(&ledger, &pool).await;
    assert!(last > done);

    // commit の直前の失敗。
    let interrupted = store
        .revoke_credential_with_notice_interrupted(
            removal(1, cid(1, 10), record),
            RevocationFault::BeforeCommit,
        )
        .await;
    assert_eq!(interrupted, Err(StoreError::Unknown));
    assert_eq!(snapshot(&pool).await, before);
    let (last, done) = numbers(&ledger, &pool).await;
    assert!(last > done);

    resolve(&ledger, &pool).await;
    let (last, done) = numbers(&ledger, &pool).await;
    assert_eq!(last, done);
    expect_revoked(&pool, &[cid(2, 10), cid(1, 10)]).await;
    drop(running);
}

/// 同じことを復旧の完了（旧い passkey 2 件 = 記録 2 件）で見る。新しい passkey の登録は再適用が反映しない
/// ので期待に置かない。TODO(#1582)
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn recovery_stopped_after_append_leaves_the_ledger_ahead_until_reapplied() {
    let (running, pool, opts) = setup_with_options().await;
    let ledger = ledger_database(&pool, &opts).await;
    register(&pool, ledger.ledger_head().await.expect("head").ledger()).await;
    seed(&pool, 1).await;
    seed(&pool, 2).await;
    let sid = start(&pool, 1).await;
    for c in [10, 11] {
        let change = LedgerChange::recovery_credential_removal(cid(1, c));
        append(&ledger, 1, change).await;
    }
    let records = unapplied(&ledger, &pool).await;
    assert_eq!(records.len(), 2);
    let before = snapshot(&pool).await;

    let blocked = PgRecoveryFlowStore::new(read_only(&opts).await)
        .complete_recovery(completion(&sid, 1, records.clone()))
        .await;
    assert_eq!(blocked, Err(StoreError::Unknown));
    assert_eq!(snapshot(&pool).await, before);
    let (last, done) = numbers(&ledger, &pool).await;
    assert!(last > done);

    let interrupted = PgRecoveryFlowStore::new(pool.clone())
        .complete_recovery_interrupted(completion(&sid, 1, records), RecoveryFault::BeforeCommit)
        .await;
    assert_eq!(interrupted, Err(StoreError::Unknown));
    assert_eq!(snapshot(&pool).await, before);
    let (last, done) = numbers(&ledger, &pool).await;
    assert!(last > done);

    resolve(&ledger, &pool).await;
    let (last, done) = numbers(&ledger, &pool).await;
    assert_eq!(last, done);
    expect_revoked(&pool, &[cid(1, 10), cid(1, 11)]).await;
    drop(running);
}

/// AUDB-68: 台帳の ID を読めないときは、記録を添えない削除と完了を、拒否の種類にせず保存の失敗にして何も変えない。
/// 状態の行を消して読めなくする。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn record_less_operations_fail_when_the_ledger_id_is_unreadable() {
    let (running, pool) = setup().await;
    seed(&pool, 1).await;
    let sid = start(&pool, 1).await;
    sqlx::query("DELETE FROM ledger_application_state")
        .execute(&pool)
        .await
        .expect("delete");
    let before = snapshot_without_state(&pool).await;

    let change = change_of(1, cid(1, 10), acting_sid(1), ActingSessionAfter::Revoke);
    let removed = PgRevocationStore::new(pool.clone())
        .revoke_credential_with_notice(Recorded::new(change, ChangeKind::Revocation))
        .await;
    let new_code = NewRecoveryCode::new(
        RecoveryCodeId::new(vec![201, 1]).expect("id"),
        SecretString::new(rand_secret()),
    )
    .expect("new code");
    let input = RecoveryCompletion::new(
        sid,
        NewCredential::new(pid(1), cid(1, 50)),
        vec![new_code],
        T0 + 10,
    )
    .expect("completion");
    let completed = PgRecoveryFlowStore::new(pool.clone())
        .complete_recovery(
            Recorded::new(input, ChangeKind::Revocation).with_kind(ChangeKind::Issuance),
        )
        .await;

    for result in [removed, completed] {
        assert!(
            matches!(result, Err(ref e) if !matches!(e, StoreError::Rejected(_))),
            "{result:?}"
        );
    }
    assert_eq!(snapshot_without_state(&pool).await, before);
    drop(running);
}

/// [`snapshot`] から状態の行の読み取りを除いた件数。
async fn snapshot_without_state(pool: &PgPool) -> Vec<i64> {
    let mut v = Vec::new();
    for sql in [
        "SELECT count(*) FROM ledger_applied_records",
        "SELECT count(*) FROM credentials",
        "SELECT count(*) FROM credential_revocations",
        "SELECT count(*) FROM auth_sessions WHERE revoked_at_ms IS NOT NULL",
        "SELECT count(*) FROM revocation_change_records",
        "SELECT count(*) FROM outbox_notices",
        "SELECT count(*) FROM recovery_codes WHERE revoked",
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

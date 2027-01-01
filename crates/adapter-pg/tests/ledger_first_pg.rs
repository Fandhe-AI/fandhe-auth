//! 台帳へ書けなければ DB を更新しないことの、PostgreSQL と台帳の参照実装での試験（`AUDB-68` の (b)・`ORST-9`・`AUDB-28`）。
//!
//! core の本番の source（`ledger_append.rs`）をこの試験の crate に取り込んで、削除・復旧の完了・停止・再開の
//! 入口を通す。
//! 入口を公開しないための形で、core のコンパイル済みの関数そのものではない。
//! Docker が要るので `#[ignore]`。合格は `AUDB-68`・`ORST-9` の充足や確定を示さない（`ACPT-7`・`CG-2`）。
//! 失敗の表示には表の名前と件数だけを出し、ID・秘密値・要約値を出さない（`SECR-23`）。

mod common;

use fandhe_auth_core::db_contract;

#[path = "../../core/src/ledger_append.rs"]
#[expect(dead_code, reason = "自動の印の入口はこの試験で使わない")]
mod ledger_append;

use common::rand_secret;
use fandhe_auth_adapter_pg::{
    PgCredentialStore, PgLedgerApplicationStore, PgPrincipalStateStore, PgRecoveryCodeStore,
    PgRecoveryFlowStore, PgRevocationStore, PgSessionStore, PgTombstoneLedger,
    install_invitation_schema, install_ledger_application_schema, install_recovery_flow_schema,
    install_signing_key_schema, install_tombstone_ledger_schema,
};
use fandhe_auth_core::db_contract::{
    ActingSessionCondition, AuthenticatedSession, ChangeKind, CredentialId, CredentialStore,
    LedgerActor, LedgerApplicationStore, LedgerChange, LedgerEntryKind, LedgerHead,
    LedgerIdRegistration, LedgerPage, LedgerReceipt, LedgerSeq, LedgerWriterId, NewCredential,
    NewLedgerEntry, NewRecoveryCode, PresentedRecoveryCode, PrincipalId, PrincipalState,
    PrincipalStateStore, Recorded, RecoveryCodeId, RecoveryFlowStore, RecoveryStart, SessionId,
    SessionScopeAssignment, SessionStore, StoreError, TombstoneLedger,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig, RunningHarness};
use fandhe_auth_secret::SecretString;
use ledger_append::{
    LedgerWrite, LedgerWriteError, complete_recovery_ledger_first, remove_credential_ledger_first,
    resume_principal_ledger_first, suspend_principal_ledger_first,
};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::future::Future;
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicU32, Ordering};

const T0: i64 = 1_000;
const EXPIRES: i64 = 100_000;

/// 業務の DB の 1 つの表の行全体の要約値を取る固定の文。
macro_rules! table {
    ($name:literal) => {
        (
            $name,
            concat!(
                "SELECT encode(sha256(convert_to(coalesce(string_agg(t::text, chr(10) ",
                "ORDER BY t::text), ''), 'UTF8')), 'hex') FROM public.",
                $name,
                " AS t"
            ),
        )
    };
}

/// 業務の DB の `public` の全表（名前の順）。
const TABLES: &[(&str, &str)] = &[
    table!("agent_registrations"),
    table!("auth_sessions"),
    table!("change_records"),
    table!("connection_ledger_states"),
    table!("credential_revocations"),
    table!("credentials"),
    table!("invitations"),
    table!("ledger_application_state"),
    table!("ledger_applied_records"),
    table!("ledger_gap_settlements"),
    table!("outbox_notices"),
    table!("principal_contacts"),
    table!("principal_enrollments"),
    table!("principal_ledger_states"),
    table!("principal_roles"),
    table!("principals"),
    table!("recovery_code_change_records"),
    table!("recovery_codes"),
    table!("refresh_change_records"),
    table!("refresh_lineage_notice_targets"),
    table!("refresh_lineage_owners"),
    table!("refresh_lineages"),
    table!("refresh_tokens"),
    table!("registration_attempts"),
    table!("reinvitations"),
    table!("revocation_change_records"),
    table!("revocation_notice_targets"),
    table!("session_change_records"),
    table!("session_principals"),
    table!("session_token_clients"),
    table!("signing_key_ledger_states"),
    table!("signing_keys"),
];

/// 全表の写し。表が増えて一覧から漏れたら失敗する。
async fn db_image(pool: &PgPool) -> Vec<(&'static str, String)> {
    let existing: Vec<String> = sqlx::query_scalar(
        "SELECT tablename::text FROM pg_tables WHERE schemaname = 'public' \
        ORDER BY tablename COLLATE \"C\"",
    )
    .fetch_all(pool)
    .await
    .expect("tables");
    let listed: Vec<&str> = TABLES.iter().map(|(name, _)| *name).collect();
    assert_eq!(existing, listed);
    let mut image = Vec::with_capacity(TABLES.len());
    for &(name, sql) in TABLES {
        let digest: String = sqlx::query_scalar(sql)
            .fetch_one(pool)
            .await
            .expect("digest");
        image.push((name, digest));
    }
    image
}

/// 業務の DB と、同じインスタンスの別のデータベースの台帳。
struct Env {
    _running: RunningHarness,
    pool: PgPool,
    ledger_options: PgConnectOptions,
    ledger: PgTombstoneLedger,
    /// 台帳の ID を登録した業務の DB の適用の口。
    application: PgLedgerApplicationStore,
}

async fn connect(options: PgConnectOptions) -> PgPool {
    PgPoolOptions::new()
        .max_connections(5)
        .connect_with(options)
        .await
        .expect("connect")
}

async fn setup() -> Env {
    let db = Database::new(DatabaseConfig::new());
    let handle = db.endpoint_handle();
    let running = Harness::start(HarnessConfig::new().with(Box::new(db))).expect("harness starts");
    let ep = handle.get().expect("endpoint");
    let options = PgConnectOptions::new()
        .host(&ep.host)
        .port(ep.port)
        .username(&ep.user)
        .database(&ep.dbname)
        .password(ep.password.expose())
        .ssl_mode(PgSslMode::Require);
    let pool = connect(options.clone()).await;
    install_recovery_flow_schema(&pool).await.expect("schema");
    install_invitation_schema(&pool).await.expect("invitations");
    install_signing_key_schema(&pool).await.expect("keys");
    install_ledger_application_schema(&pool)
        .await
        .expect("ledger application");
    sqlx::query("CREATE DATABASE ledger_first")
        .execute(&pool)
        .await
        .expect("database");
    let ledger_options = options.database("ledger_first");
    let ledger_pool = connect(ledger_options.clone()).await;
    install_tombstone_ledger_schema(&ledger_pool)
        .await
        .expect("ledger schema");
    let ledger = PgTombstoneLedger::new(ledger_pool);
    let application = PgLedgerApplicationStore::new(pool.clone());
    let id = ledger.ledger_head().await.expect("head").ledger();
    let registered = application.register_ledger_id(id).await.expect("register");
    assert_eq!(registered, LedgerIdRegistration::Registered);
    Env {
        _running: running,
        pool,
        ledger_options,
        ledger,
        application,
    }
}

/// 書き込めない接続の台帳。
async fn read_only_ledger(env: &Env) -> PgTombstoneLedger {
    let options = env
        .ledger_options
        .clone()
        .options([("default_transaction_read_only", "on")]);
    let pool = connect(options).await;
    let setting: String = sqlx::query_scalar("SHOW default_transaction_read_only")
        .fetch_one(&pool)
        .await
        .expect("setting");
    assert_eq!(setting, "on");
    PgTombstoneLedger::new(pool)
}

/// `lose_at` 件目の追記を、実際の台帳へ書いた後で応答を失ったことにする台帳。
struct LostReply<'a> {
    inner: &'a PgTombstoneLedger,
    lose_at: u32,
    calls: AtomicU32,
}

impl<'a> LostReply<'a> {
    fn at(inner: &'a PgTombstoneLedger, lose_at: u32) -> Self {
        Self {
            inner,
            lose_at,
            calls: AtomicU32::new(0),
        }
    }
}

impl TombstoneLedger for LostReply<'_> {
    fn append_ledger_entry(
        &self,
        entry: &NewLedgerEntry,
    ) -> impl Future<Output = Result<LedgerReceipt, StoreError>> + Send {
        let call = self.calls.fetch_add(1, Ordering::Relaxed) + 1;
        let lost = call == self.lose_at;
        let appended = self.inner.append_ledger_entry(entry);
        async move {
            let seq = appended.await?;
            if lost {
                Err(StoreError::Unknown)
            } else {
                Ok(seq)
            }
        }
    }

    fn ledger_head(&self) -> impl Future<Output = Result<LedgerHead, StoreError>> + Send {
        self.inner.ledger_head()
    }

    fn read_ledger_records_after(
        &self,
        after: Option<LedgerSeq>,
        limit: NonZeroU32,
    ) -> impl Future<Output = Result<LedgerPage, StoreError>> + Send {
        self.inner.read_ledger_records_after(after, limit)
    }
}

fn write<'a, L>(
    ledger: &'a L,
    env: &'a Env,
    at_ms: i64,
) -> LedgerWrite<'a, L, PgLedgerApplicationStore> {
    LedgerWrite {
        ledger,
        application: &env.application,
        at_ms,
        writer: LedgerWriterId::new([7; 16]),
    }
}

fn principal() -> PrincipalId {
    PrincipalId::new(vec![1; 16]).expect("principal")
}

fn cid(c: u8) -> CredentialId {
    CredentialId::new(vec![c, 1, c, 1]).expect("cid")
}

async fn seed_passkeys(pool: &PgPool) {
    let store = PgCredentialStore::new(pool.clone());
    for c in [10, 11] {
        store
            .register_credential(&NewCredential::new(principal(), cid(c)))
            .await
            .expect("credential");
    }
}

/// 通知の宛先を持つ有効なセッションを 1 件置く。
async fn seed_session(pool: &PgPool) -> SessionId {
    let sid = SessionId::new(rand_secret()).expect("sid");
    PgSessionStore::new(pool.clone())
        .seed_session(&sid, 1, 1, EXPIRES)
        .await
        .expect("session");
    let revocations = PgRevocationStore::new(pool.clone());
    revocations
        .seed_session_principal(&sid, &principal())
        .await
        .expect("owner");
    revocations
        .seed_session_client(&sid, b"client")
        .await
        .expect("client");
    sid
}

async fn session_is_live(pool: &PgPool, sid: &SessionId) -> bool {
    PgSessionStore::new(pool.clone())
        .session_authentication(sid, T0 + 20)
        .await
        .expect("read")
        .is_some()
}

async fn count(pool: &PgPool, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql)
        .fetch_one(pool)
        .await
        .expect("count")
}

/// [失効の印, passkey, 復旧コード, 失効の記録, 通知]
async fn effects(pool: &PgPool) -> [i64; 5] {
    [
        count(pool, "SELECT count(*) FROM credential_revocations").await,
        count(pool, "SELECT count(*) FROM credentials").await,
        count(pool, "SELECT count(*) FROM recovery_codes").await,
        count(pool, "SELECT count(*) FROM revocation_change_records").await,
        count(pool, "SELECT count(*) FROM outbox_notices").await,
    ]
}

async fn applied(pool: &PgPool) -> Option<LedgerSeq> {
    PgLedgerApplicationStore::new(pool.clone())
        .applied_ledger_seq()
        .await
        .expect("applied")
}

async fn last(ledger: &PgTombstoneLedger) -> Option<LedgerSeq> {
    ledger.ledger_head().await.map(|h| h.last()).expect("last")
}

/// `after` より後に残った記録が `count` 件で、種類・actor が合い、対象が `targets` の別々の passkey である。
async fn expect_kept(
    ledger: &PgTombstoneLedger,
    after: Option<LedgerSeq>,
    count: usize,
    kind: LedgerEntryKind,
    targets: &[LedgerChange],
) {
    let limit = NonZeroU32::new(100).expect("limit");
    let records = ledger
        .read_ledger_records_after(after, limit)
        .await
        .expect("read")
        .into_records();
    assert_eq!(records.len(), count);
    let actor = LedgerActor::Principal(principal());
    let mut unused: Vec<_> = targets.iter().map(LedgerChange::target).collect();
    for record in &records {
        assert!(record.kind() == kind, "kind");
        assert!(record.actor() == Some(&actor), "actor");
        let found = unused.iter().position(|t| *t == record.target());
        unused.swap_remove(found.expect("target"));
    }
}

/// 追記が失敗した 1 段の後で、業務の DB の全表と適用済みの番号が変わっていない。
async fn expect_untouched(env: &Env, before: &[(&'static str, String)]) {
    expect_same(env, before, None).await;
}

async fn expect_same(env: &Env, before: &[(&'static str, String)], seq: Option<LedgerSeq>) {
    for ((name, now), (_, old)) in db_image(&env.pool).await.iter().zip(before) {
        assert!(now == old, "table changed: {name}");
    }
    assert_eq!(applied(&env.pool).await, seq);
}

const LEDGER_FAILED: LedgerWriteError<ledger_append::EntranceRefusal> =
    LedgerWriteError::Ledger(StoreError::Unknown);

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn audb68_passkey_removal_leaves_the_db_untouched_when_the_append_fails() {
    let env = setup().await;
    let pool = &env.pool;
    seed_passkeys(pool).await;
    let sessions = PgSessionStore::new(pool.clone());
    let credentials = PgCredentialStore::new(pool.clone());
    let revocations = PgRevocationStore::new(pool.clone());
    let current = seed_session(pool).await;
    let other = seed_session(pool).await;
    let scope = SessionScopeAssignment::standard(current.clone(), T0);
    sessions
        .assign_session_scope(Recorded::new(scope, ChangeKind::Issuance))
        .await
        .expect("scope");
    let holder = AuthenticatedSession::new(current.clone(), principal());
    let targets = [LedgerChange::credential_removal(cid(10))];
    let before = db_image(pool).await;

    // 書けない台帳: 何も残らない。
    let read_only = read_only_ledger(&env).await;
    let result = remove_credential_ledger_first(
        write(&read_only, &env, T0 + 1),
        &sessions,
        &credentials,
        &revocations,
        ActingSessionCondition::new(holder.clone(), T0 + 1),
        cid(10),
    )
    .await;
    assert_eq!(result, Err(LEDGER_FAILED));
    assert_eq!(last(&env.ledger).await, None);
    expect_untouched(&env, &before).await;

    // 書けたが応答を失った台帳: 記録だけが残る。
    let lost = LostReply::at(&env.ledger, 1);
    let result = remove_credential_ledger_first(
        write(&lost, &env, T0 + 1),
        &sessions,
        &credentials,
        &revocations,
        ActingSessionCondition::new(holder.clone(), T0 + 1),
        cid(10),
    )
    .await;
    assert_eq!(result, Err(LEDGER_FAILED));
    let kind = LedgerEntryKind::CredentialRemoval;
    expect_kept(&env.ledger, None, 1, kind, &targets).await;
    expect_untouched(&env, &before).await;

    // 陽性対照: 同じ準備のまま正常な台帳なら DB が変わる。
    let kept = last(&env.ledger).await;
    let [marks, passkeys, codes, records, notices] = effects(pool).await;
    assert!(session_is_live(pool, &other).await);
    let result = remove_credential_ledger_first(
        write(&env.ledger, &env, T0 + 1),
        &sessions,
        &credentials,
        &revocations,
        ActingSessionCondition::new(holder.clone(), T0 + 1),
        cid(10),
    )
    .await;
    assert_eq!(result, Ok(()));
    assert!(db_image(pool).await != before, "image");
    expect_kept(&env.ledger, kept, 1, kind, &targets).await;
    let after = effects(pool).await;
    assert_eq!(after[0], marks + 1);
    assert_eq!([after[1], after[2]], [passkeys, codes]);
    assert!(after[3] > records);
    assert!(after[4] > notices);
    assert!(session_is_live(pool, &current).await);
    assert!(!session_is_live(pool, &other).await);
}

fn new_codes() -> Vec<NewRecoveryCode> {
    let id = RecoveryCodeId::new(vec![200, 1]).expect("id");
    vec![NewRecoveryCode::new(id, SecretString::new(rand_secret())).expect("code")]
}

/// 復旧コードを入れて開始し、復旧セッションを返す。
async fn start_recovery(pool: &PgPool) -> SessionId {
    let code = PresentedRecoveryCode::new(
        principal(),
        RecoveryCodeId::new(vec![1; 16]).expect("id"),
        SecretString::new(rand_secret()),
    )
    .expect("code");
    PgRecoveryCodeStore::new(pool.clone())
        .seed_recovery_code(&code)
        .await
        .expect("seed code");
    let sid = SessionId::new(rand_secret()).expect("sid");
    let start = RecoveryStart::new(code, sid.clone(), EXPIRES, T0).expect("start");
    PgRecoveryFlowStore::new(pool.clone())
        .start_recovery(Recorded::new(start, ChangeKind::Issuance))
        .await
        .expect("start ok");
    sid
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn audb68_recovery_completion_leaves_the_db_untouched_when_an_append_fails() {
    let env = setup().await;
    let pool = &env.pool;
    seed_passkeys(pool).await;
    let sessions = PgSessionStore::new(pool.clone());
    let credentials = PgCredentialStore::new(pool.clone());
    let flow = PgRecoveryFlowStore::new(pool.clone());
    let recovering = start_recovery(pool).await;
    let other = seed_session(pool).await;
    let holder = AuthenticatedSession::new(recovering, principal());
    let targets = [
        LedgerChange::recovery_credential_removal(cid(10)),
        LedgerChange::recovery_credential_removal(cid(11)),
    ];
    let credential = || NewCredential::new(principal(), cid(50));
    let before = db_image(pool).await;

    // 書けない台帳: 何も残らない。
    let read_only = read_only_ledger(&env).await;
    let result = complete_recovery_ledger_first(
        write(&read_only, &env, T0 + 10),
        &sessions,
        &credentials,
        &flow,
        &holder,
        credential(),
        new_codes(),
    )
    .await;
    assert_eq!(result, Err(LEDGER_FAILED));
    assert_eq!(last(&env.ledger).await, None);
    expect_untouched(&env, &before).await;

    // 1 件目・2 件目の応答を失う: 書けた分の記録だけが残る。
    let kind = LedgerEntryKind::RecoveryCredentialRemoval;
    for lose_at in [1u32, 2] {
        let kept = last(&env.ledger).await;
        let lost = LostReply::at(&env.ledger, lose_at);
        let result = complete_recovery_ledger_first(
            write(&lost, &env, T0 + 10),
            &sessions,
            &credentials,
            &flow,
            &holder,
            credential(),
            new_codes(),
        )
        .await;
        assert_eq!(result, Err(LEDGER_FAILED));
        let count = usize::try_from(lose_at).expect("count");
        expect_kept(&env.ledger, kept, count, kind, &targets).await;
        expect_untouched(&env, &before).await;
    }

    // 陽性対照: 同じ準備のまま正常な台帳なら DB が変わる。
    let kept = last(&env.ledger).await;
    let [marks, passkeys, codes, records, notices] = effects(pool).await;
    assert!(session_is_live(pool, &other).await);
    let result = complete_recovery_ledger_first(
        write(&env.ledger, &env, T0 + 10),
        &sessions,
        &credentials,
        &flow,
        &holder,
        credential(),
        new_codes(),
    )
    .await;
    assert_eq!(result, Ok(()));
    assert!(db_image(pool).await != before, "image");
    expect_kept(&env.ledger, kept, 2, kind, &targets).await;
    let after = effects(pool).await;
    assert_eq!(after[0], marks + 2);
    assert_eq!([after[1], after[2]], [passkeys + 1, codes + 1]);
    assert!(after[3] > records);
    assert!(after[4] > notices);
    assert!(!session_is_live(pool, &other).await);
}

async fn state_of(pool: &PgPool, principal: &PrincipalId) -> PrincipalState {
    let read = PgPrincipalStateStore::new(pool.clone())
        .principal_state(principal)
        .await;
    read.expect("read").expect("principal").state()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn audb68_suspension_and_resumption_leave_the_db_untouched_when_the_append_fails() {
    let env = setup().await;
    let pool = &env.pool;
    let target = PrincipalId::new(vec![2; 16]).expect("principal");
    for id in [principal(), target.clone()] {
        sqlx::query("INSERT INTO principals (principal_id) VALUES ($1)")
            .bind(id.as_bytes())
            .execute(pool)
            .await
            .expect("principal row");
    }
    let sessions = PgSessionStore::new(pool.clone());
    let states = PgPrincipalStateStore::new(pool.clone());
    let current = seed_session(pool).await;
    let scope = SessionScopeAssignment::standard(current.clone(), T0);
    sessions
        .assign_session_scope(Recorded::new(scope, ChangeKind::Issuance))
        .await
        .expect("scope");
    let acting = || {
        let holder = AuthenticatedSession::new(current.clone(), principal());
        db_contract::ActingSessionCondition::new(holder, T0 + 1)
    };
    let read_only = read_only_ledger(&env).await;

    for resume in [false, true] {
        let (kind, change, to) = match resume {
            false => (
                LedgerEntryKind::PrincipalSuspension,
                LedgerChange::principal_suspension(target.clone()),
                PrincipalState::Suspended,
            ),
            true => (
                LedgerEntryKind::PrincipalReactivation,
                LedgerChange::principal_reactivation(target.clone()),
                PrincipalState::Active,
            ),
        };
        let from = state_of(pool, &target).await;
        let before = db_image(pool).await;
        let seq = applied(pool).await;
        let kept = last(&env.ledger).await;

        // 書けない台帳: 何も残らない。
        let write_to = write(&read_only, &env, T0 + 1);
        let result = match resume {
            false => {
                suspend_principal_ledger_first(
                    write_to,
                    &sessions,
                    &states,
                    acting(),
                    target.clone(),
                )
                .await
            }
            true => {
                resume_principal_ledger_first(
                    write_to,
                    &sessions,
                    &states,
                    acting(),
                    target.clone(),
                )
                .await
            }
        };
        assert_eq!(result, Err(LEDGER_FAILED));
        assert_eq!(last(&env.ledger).await, kept);
        expect_same(&env, &before, seq).await;

        // 書けたが応答を失った台帳: 記録だけが残る。
        let lost = LostReply::at(&env.ledger, 1);
        let write_to = write(&lost, &env, T0 + 1);
        let result = match resume {
            false => {
                suspend_principal_ledger_first(
                    write_to,
                    &sessions,
                    &states,
                    acting(),
                    target.clone(),
                )
                .await
            }
            true => {
                resume_principal_ledger_first(
                    write_to,
                    &sessions,
                    &states,
                    acting(),
                    target.clone(),
                )
                .await
            }
        };
        assert_eq!(result, Err(LEDGER_FAILED));
        let targets = std::slice::from_ref(&change);
        expect_kept(&env.ledger, kept, 1, kind, targets).await;
        expect_same(&env, &before, seq).await;

        // 陽性対照: 同じ準備のまま正常な台帳なら状態が変わる。
        let write_to = write(&env.ledger, &env, T0 + 1);
        let result = match resume {
            false => {
                suspend_principal_ledger_first(
                    write_to,
                    &sessions,
                    &states,
                    acting(),
                    target.clone(),
                )
                .await
            }
            true => {
                resume_principal_ledger_first(
                    write_to,
                    &sessions,
                    &states,
                    acting(),
                    target.clone(),
                )
                .await
            }
        };
        assert_eq!(result, Ok(()));
        assert!(state_of(pool, &target).await == to);
        assert!(state_of(pool, &target).await != from);
    }
}

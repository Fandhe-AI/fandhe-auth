//! 登録から削除までの一連（AUDB-45。TASK-606 4/6）を PostgreSQL 参照実装に流す。Docker が要るので `#[ignore]`。
//! 削除した credential が引けないこと（TASK-234 5/6）もここで流す。
//! 参照実装での合格で、組込み先の合格にも `AUDB-45` の確定にも数えない（ACPT-7）。
//! 契約ケースは戻り値と窓ごとの件数を見る。窓ごとに書いてよい保存先の区切り（読み取りは 0 件）はここだけが持つ。
//! 書き込みの記録は試験の準備（トリガ）で、migration ではない。失敗の文に ID・ハンドル・名前を出さない（SECR-23〜27）。

use fandhe_auth_adapter_pg::{
    PgCredentialStore, PgRevocationStore, PgSessionStore, PgWebauthnStateStore,
    install_revocation_schema, install_schema, install_webauthn_state_schema,
};
use fandhe_auth_core::db_contract::{
    ActingSessionAfter, ActingSessionCondition, AgentRegistrationRevocation, AuthenticatedSession,
    ChangeKind, CredentialId, CredentialName, CredentialRevocation, CredentialStore,
    LeasedOutboxNotice, NewCredential, OutboxEntryId, OutboxSenderId, PrincipalHandle, PrincipalId,
    PrincipalRevocation, Recorded, RevocationStore, SessionId, SessionRevocation, StoreError,
    StoredCredential, WebauthnState, WebauthnStateId, WebauthnStateStore,
};
use fandhe_auth_db_tests::contract::session::ActingSessionSeed;
use fandhe_auth_db_tests::contract::{
    self,
    credential::lifecycle::{CredentialLifecycleSeed, CredentialLifecycleWriteWatch, WatchWindow},
};
use fandhe_auth_db_tests::runner::run_cases;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::future::Future;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

/// 窓ごとの、契約の操作が書いてよい保存先（呼んだ操作の持ち物）。読み取りの窓は空で、書き込みは 1 件でも不合格。
fn owned(window: WatchWindow) -> &'static [&'static str] {
    match window {
        WatchWindow::ReadOnly => &[],
        WatchWindow::CredentialWrite => &["credentials", "principal_enrollments"],
        WatchWindow::StateWrite => &["webauthn_states"],
        WatchWindow::Revocation => &[
            "credential_revocations",
            "revocation_change_records",
            "outbox_notices",
            "revocation_notice_targets",
            "auth_sessions",
        ],
    }
}

const LOG_TABLE: &str =
    "CREATE TABLE IF NOT EXISTS lifecycle_write_log (tbl text NOT NULL, op text NOT NULL)";
const LOG_FUNCTION: &str = "CREATE OR REPLACE FUNCTION lifecycle_log_write() RETURNS trigger \
    LANGUAGE plpgsql AS $f$ BEGIN \
    INSERT INTO lifecycle_write_log (tbl, op) VALUES (TG_TABLE_NAME, TG_OP); RETURN NULL; END $f$";
/// 記録の表以外の全ての表に、行の変更と TRUNCATE のトリガを付ける。識別子は `format('%I')` で引用する。
const ATTACH_TRIGGERS: &str = "DO $d$ DECLARE t text; BEGIN \
    FOR t IN SELECT table_name FROM information_schema.tables \
        WHERE table_schema = current_schema() AND table_type = 'BASE TABLE' \
        AND table_name <> 'lifecycle_write_log' LOOP \
        EXECUTE format('CREATE TRIGGER lifecycle_rows AFTER INSERT OR UPDATE OR DELETE ON %I \
            FOR EACH ROW EXECUTE FUNCTION lifecycle_log_write()', t); \
        EXECUTE format('CREATE TRIGGER lifecycle_truncate AFTER TRUNCATE ON %I \
            FOR EACH STATEMENT EXECUTE FUNCTION lifecycle_log_write()', t); \
    END LOOP; END $d$";
const CLEAR_LOG: &str = "TRUNCATE lifecycle_write_log";
const COUNT_OUTSIDE: &str = "SELECT count(*) FROM lifecycle_write_log WHERE tbl <> ALL($1::text[])";
const COUNT_ALL: &str = "SELECT count(*) FROM lifecycle_write_log";

/// 孤児規則のための包み。契約の操作は参照実装へ委譲し、準備と監視だけを足す。
struct Store {
    creds: PgCredentialStore,
    states: PgWebauthnStateStore,
    revocations: PgRevocationStore,
    pool: PgPool,
    window: Mutex<WatchWindow>,
    /// 全窓で見えた書き込みの累計。0 なら監視が空振りで、合格に数えない。
    seen: Arc<AtomicU64>,
}

impl Store {
    fn new(pool: &PgPool, seen: &Arc<AtomicU64>) -> Self {
        Self {
            creds: PgCredentialStore::new(pool.clone()),
            states: PgWebauthnStateStore::new(pool.clone()),
            revocations: PgRevocationStore::new(pool.clone()),
            pool: pool.clone(),
            window: Mutex::new(WatchWindow::ReadOnly),
            seen: Arc::clone(seen),
        }
    }
}

impl CredentialStore for Store {
    fn register_additional_credential(
        &self,
        a: &fandhe_auth_core::db_contract::CredentialAddition,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.creds.register_additional_credential(a)
    }

    fn register_credential(
        &self,
        c: &NewCredential,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.creds.register_credential(c)
    }
    fn list_credentials(
        &self,
        p: &PrincipalId,
    ) -> impl Future<Output = Result<Vec<StoredCredential>, StoreError>> + Send {
        self.creds.list_credentials(p)
    }
    fn update_sign_count(
        &self,
        p: &PrincipalId,
        c: &CredentialId,
        n: u32,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.creds.update_sign_count(p, c, n)
    }
    fn find_principal_by_handle(
        &self,
        h: &PrincipalHandle,
    ) -> impl Future<Output = Result<Option<PrincipalId>, StoreError>> + Send {
        self.creds.find_principal_by_handle(h)
    }
    fn rename_credential(
        &self,
        p: &PrincipalId,
        c: &CredentialId,
        n: &CredentialName,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.creds.rename_credential(p, c, n)
    }
}

impl WebauthnStateStore for Store {
    fn issue_webauthn_state(
        &self,
        s: &WebauthnState,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.states.issue_webauthn_state(s)
    }
    fn consume_webauthn_state(
        &self,
        id: &WebauthnStateId,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<WebauthnState>, StoreError>> + Send {
        self.states.consume_webauthn_state(id, now_ms)
    }
}

impl RevocationStore for Store {
    fn revoke_principal_sessions_with_notice(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::PrincipalSessionsRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn lease_outbox_notice(
        &self,
        sender: &OutboxSenderId,
        now_ms: i64,
        lease_ms: NonZeroU32,
    ) -> impl Future<Output = Result<Option<LeasedOutboxNotice>, StoreError>> + Send {
        self.revocations
            .lease_outbox_notice(sender, now_ms, lease_ms)
    }
    fn complete_outbox_notice(
        &self,
        entry_id: &OutboxEntryId,
        now_ms: i64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        self.revocations.complete_outbox_notice(entry_id, now_ms)
    }
    fn revoke_session_with_notice(
        &self,
        r: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.revocations.revoke_session_with_notice(r)
    }
    fn revoke_principal_with_notice(
        &self,
        r: Recorded<PrincipalRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.revocations.revoke_principal_with_notice(r)
    }
    fn revoke_credential_with_notice(
        &self,
        r: Recorded<CredentialRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.revocations.revoke_credential_with_notice(r)
    }
    fn revoke_agent_registration_with_notice(
        &self,
        r: Recorded<AgentRegistrationRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.revocations.revoke_agent_registration_with_notice(r)
    }
}

impl ActingSessionSeed for Store {
    async fn seed_acting_session(
        &self,
        who: &PrincipalId,
        at_ms: i64,
    ) -> Result<SessionId, StoreError> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let sid = SessionId::new(format!(
            "{:016x}",
            std::hash::BuildHasher::hash_one(&std::hash::RandomState::new(), n)
        ))
        .ok_or(StoreError::Unknown)?;
        PgSessionStore::new(self.pool.clone())
            .seed_standard_session(&sid, at_ms, at_ms, at_ms + 3_600_000)
            .await?;
        self.revocations.seed_session_principal(&sid, who).await?;
        Ok(sid)
    }
}

impl CredentialLifecycleSeed for Store {
    fn seed_principal_handle(
        &self,
        handle: &PrincipalHandle,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.creds.seed_handle(handle, principal)
    }
}

impl Store {
    async fn clear_log(&self) -> Result<(), StoreError> {
        sqlx::query(CLEAR_LOG)
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(|_| StoreError::Unknown)
    }
    async fn count_outside(&self) -> Result<u64, StoreError> {
        let window = *self.window.lock().map_err(|_| StoreError::Unknown)?;
        let owned: Vec<String> = owned(window).iter().map(|s| (*s).to_owned()).collect();
        let all: i64 = sqlx::query_scalar(COUNT_ALL)
            .fetch_one(&self.pool)
            .await
            .map_err(|_| StoreError::Unknown)?;
        self.seen.fetch_add(
            u64::try_from(all).map_err(|_| StoreError::Unknown)?,
            Ordering::SeqCst,
        );
        let n: i64 = sqlx::query_scalar(COUNT_OUTSIDE)
            .bind(owned)
            .fetch_one(&self.pool)
            .await
            .map_err(|_| StoreError::Unknown)?;
        u64::try_from(n).map_err(|_| StoreError::Unknown)
    }
}

impl CredentialLifecycleWriteWatch for Store {
    fn begin_write_watch(
        &self,
        window: WatchWindow,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let set = self
            .window
            .lock()
            .map(|mut w| *w = window)
            .map_err(|_| StoreError::Unknown);
        async move {
            set?;
            self.clear_log().await
        }
    }
    fn writes_outside_contract(&self) -> impl Future<Output = Result<u64, StoreError>> + Send {
        self.count_outside()
    }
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
        .max_connections(8)
        .connect_with(opts)
        .await
        .expect("connect");
    install_schema(&pool).await.expect("schema");
    install_revocation_schema(&pool).await.expect("schema");
    install_webauthn_state_schema(&pool).await.expect("schema");
    for ddl in [LOG_TABLE, LOG_FUNCTION, ATTACH_TRIGGERS] {
        sqlx::query(ddl).execute(&pool).await.expect("write log");
    }
    (running, pool)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn lifecycle_runs_on_contract_operations_only() {
    let (running, pool) = start().await;

    let seen = Arc::new(AtomicU64::new(0));
    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool, &seen),
        &contract::credential::lifecycle::lifecycle_cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (1, 0));
    // 窓ごとの数え直しは契約ケースの中にある。監視が効いている（何も記録されていないなら試験が空振り）。
    assert!(seen.load(Ordering::SeqCst) > 0);

    pool.close().await;
    running.stop().expect("stops");
}

/// カウンタの更新と state の消費の競合（AUDB-45。TASK-606 5/6）を、複数の接続で参照実装に流す。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn counter_race_runs_on_pg() {
    let (running, pool) = start().await;

    let seen = Arc::new(AtomicU64::new(0));
    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool, &seen),
        &contract::credential::counter_race::counter_race_cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (1, 0));

    pool.close().await;
    running.stop().expect("stops");
}

/// 削除した credential が一覧で引けないこと（PKEY-26。TASK-234 5/6）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn deleted_credential_is_not_listed_on_pg() {
    let (running, pool) = start().await;

    let seen = Arc::new(AtomicU64::new(0));
    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool, &seen),
        &contract::credential::deleted_login::deleted_login_cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (1, 0));

    pool.close().await;
    running.stop().expect("stops");
}

/// 失効後のカウンタの更新の拒否は契約の約束ではなく、参照実装の今の挙動。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn sign_count_update_is_rejected_after_revocation_on_pg() {
    let (running, pool) = start().await;

    let creds = PgCredentialStore::new(pool.clone());
    let p = PrincipalId::new(vec![0x73; 16]).expect("principal id");
    let gone = CredentialId::new(vec![0x74; 16]).expect("credential id");
    let kept = CredentialId::new(vec![0x75; 16]).expect("credential id");
    for id in [&gone, &kept] {
        creds
            .register_credential(&NewCredential::new(p.clone(), id.clone()))
            .await
            .expect("register");
    }
    let at = 1_700_000_000_000;
    let sid = SessionId::new(format!(
        "{:016x}",
        std::hash::BuildHasher::hash_one(&std::hash::RandomState::new(), "sign-count")
    ))
    .expect("sid");
    PgSessionStore::new(pool.clone())
        .seed_standard_session(&sid, at, at, at + 3_600_000)
        .await
        .expect("session");
    PgRevocationStore::new(pool.clone())
        .seed_session_principal(&sid, &p)
        .await
        .expect("owner");
    let acting = ActingSessionCondition::new(AuthenticatedSession::new(sid, p.clone()), at);
    PgRevocationStore::new(pool.clone())
        .revoke_credential_with_notice(Recorded::new(
            CredentialRevocation::new(acting, gone.clone(), ActingSessionAfter::Keep),
            ChangeKind::Revocation,
        ))
        .await
        .expect("revoke");
    assert!(matches!(
        creds.update_sign_count(&p, &gone, 5).await,
        Err(StoreError::Rejected(_))
    ));
    creds
        .update_sign_count(&p, &kept, 5)
        .await
        .expect("kept advances");

    pool.close().await;
    running.stop().expect("stops");
}

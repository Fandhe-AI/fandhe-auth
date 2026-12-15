//! 登録から削除までの一連（AUDB-45。TASK-606 4/6）を PostgreSQL 参照実装に流す。Docker が要るので `#[ignore]`。
//! 参照実装での合格で、組込み先の合格にも `AUDB-45` の確定にも数えない（ACPT-7）。
//! 契約ケースは戻り値だけを見る。契約の外の表への書き込みの数え直しはここだけが持つ。
//! 書き込みの記録は試験の準備（トリガ）で、migration ではない。失敗の文に ID・ハンドル・名前を出さない（SECR-23〜27）。

use fandhe_auth_adapter_pg::{
    PgCredentialStore, PgRevocationStore, PgWebauthnStateStore, install_revocation_schema,
    install_schema, install_webauthn_state_schema,
};
use fandhe_auth_core::db_contract::{
    AgentRegistrationRevocation, CredentialId, CredentialName, CredentialRevocation,
    CredentialStore, LeasedOutboxNotice, NewCredential, OutboxEntryId, OutboxSenderId,
    PrincipalHandle, PrincipalId, PrincipalRevocation, Recorded, RevocationStore,
    SessionRevocation, StoreError, StoredCredential, WebauthnState, WebauthnStateId,
    WebauthnStateStore,
};
use fandhe_auth_db_tests::contract::{
    self,
    credential::lifecycle::{CredentialLifecycleSeed, CredentialLifecycleWriteWatch},
};
use fandhe_auth_db_tests::runner::run_cases;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::future::Future;
use std::num::NonZeroU32;

/// 契約の操作が書いてよい保存先（呼んだ操作の持ち物）。
const OWNED: [&str; 7] = [
    "credentials",
    "webauthn_states",
    "credential_revocations",
    "revocation_change_records",
    "outbox_notices",
    "revocation_notice_targets",
    "auth_sessions",
];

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
const COUNT_TABLE: &str = "SELECT count(*) FROM lifecycle_write_log WHERE tbl = $1";
const DISTINCT_TABLES: &str = "SELECT DISTINCT tbl FROM lifecycle_write_log";

/// 孤児規則のための包み。契約の操作は参照実装へ委譲し、準備と監視だけを足す。
struct Store {
    creds: PgCredentialStore,
    states: PgWebauthnStateStore,
    revocations: PgRevocationStore,
    pool: PgPool,
}

impl Store {
    fn new(pool: &PgPool) -> Self {
        Self {
            creds: PgCredentialStore::new(pool.clone()),
            states: PgWebauthnStateStore::new(pool.clone()),
            revocations: PgRevocationStore::new(pool.clone()),
            pool: pool.clone(),
        }
    }
}

impl CredentialStore for Store {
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
        let owned: Vec<String> = OWNED.iter().map(|s| (*s).to_owned()).collect();
        let n: i64 = sqlx::query_scalar(COUNT_OUTSIDE)
            .bind(owned)
            .fetch_one(&self.pool)
            .await
            .map_err(|_| StoreError::Unknown)?;
        u64::try_from(n).map_err(|_| StoreError::Unknown)
    }
}

impl CredentialLifecycleWriteWatch for Store {
    fn begin_write_watch(&self) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.clear_log()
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
        .max_connections(4)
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

    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &contract::credential::lifecycle::lifecycle_cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (1, 0));

    // 監視窓（準備の後）の数え直し: ハンドルの表への書き込みが 0 件で、書き込まれた表が許可の中に収まる。
    let handles: i64 = sqlx::query_scalar(COUNT_TABLE)
        .bind("principal_handles")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(handles, 0);
    let written: Vec<String> = sqlx::query_scalar(DISTINCT_TABLES)
        .fetch_all(&pool)
        .await
        .expect("tables");
    // 監視が効いている（何も記録されていないなら試験が空振り）。
    assert!(!written.is_empty());
    assert!(written.iter().all(|t| OWNED.contains(&t.as_str())));

    pool.close().await;
    running.stop().expect("stops");
}

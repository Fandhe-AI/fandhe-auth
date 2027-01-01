//! 本人の登録状態の契約テストの表（`IDLK-21`・`IDLK-25`。TASK-758 5/6）を PostgreSQL 参照実装に流す。Docker が要るので `#[ignore]`。
//! 参照実装での合格で、組込み先の合格にも `IDLK-21`・`IDLK-25` の確定にも数えない（ACPT-7）。

use fandhe_auth_adapter_pg::{
    PgCredentialStore, PgEnrollmentStore, PgRevocationStore, PgSessionStore,
    install_revocation_schema, install_schema,
};
use fandhe_auth_core::db_contract::{
    AgentRegistrationRevocation, CredentialEnrollment, CredentialId, CredentialName,
    CredentialRevocation, CredentialStore, EnrollmentStore, LeasedOutboxNotice, NewCredential,
    OutboxEntryId, OutboxSenderId, PrincipalHandle, PrincipalId, PrincipalRevocation,
    PrincipalSessionsRevocation, Recorded, RevocationStore, SessionId, SessionRevocation,
    StoreError, StoredCredential,
};
use fandhe_auth_db_tests::contract::enrollment::{EnrollmentSeed, cases};
use fandhe_auth_db_tests::contract::session::ActingSessionSeed;
use fandhe_auth_db_tests::runner::run_cases;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::future::Future;
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicU64, Ordering};

/// 契約の操作は参照実装へ委譲し、準備だけを足す包み。
struct Store {
    pool: PgPool,
    creds: PgCredentialStore,
    revocations: PgRevocationStore,
    enrollments: PgEnrollmentStore,
}

impl Store {
    fn new(pool: &PgPool) -> Self {
        Self {
            pool: pool.clone(),
            creds: PgCredentialStore::new(pool.clone()),
            revocations: PgRevocationStore::new(pool.clone()),
            enrollments: PgEnrollmentStore::new(pool.clone()),
        }
    }
}

impl EnrollmentStore for Store {
    fn credential_enrollment(
        &self,
        p: &PrincipalId,
    ) -> impl Future<Output = Result<Option<CredentialEnrollment>, StoreError>> + Send {
        self.enrollments.credential_enrollment(p)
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

impl EnrollmentSeed for Store {
    fn seed_not_enrolled(
        &self,
        p: &PrincipalId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.enrollments.seed_not_enrolled(p)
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

impl RevocationStore for Store {
    fn revoke_principal_sessions_with_notice(
        &self,
        r: Recorded<PrincipalSessionsRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.revocations.revoke_principal_sessions_with_notice(r)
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

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn enrollment_table_runs_on_pg() {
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

    let table = cases();
    assert_eq!(table.len(), 4);
    let report = run_cases("adapter-pg", || Store::new(&pool), &table).await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!(
        (report.executed(), report.failed()),
        (4, 0),
        "{:?}",
        report.outcomes()
    );

    pool.close().await;
    running.stop().expect("stops");
}

//! 失効と通知の原子性の契約ケースを PostgreSQL 参照実装に流す（TASK-602 3/6。ADB-13・AUDB-62）。Docker が要るので `#[ignore]`。
//! 参照実装での合格で、組込み先の合格にも `AUDB-62` の確定にも数えない（ACPT-7）。変異 M13-1 は db-tests の `tests/mutation/revocation_notice_m13_1.rs`（PG の全数は TASK-627）。
//! 契約ケースは戻り値と読み返しだけを見る。表の全体の数え直しはここだけが持つ。
//! 試験の数値は要件の値ではない（AUDB-23）。失敗の文に ID・セッション値・`jti` を出さない（SECR-23〜27）。

mod common;
use common::{rand_secret, sha256};

use fandhe_auth_adapter_pg::{
    PgCredentialStore, PgRevocationStore, PgSessionStore, RevocationFault,
    install_revocation_schema,
};
use fandhe_auth_core::db_contract::{
    ActingSessionAfter, ActingSessionCondition, AgentRegistrationId, AgentRegistrationRevocation,
    AuthenticatedSession, ChangeKind, CredentialId, CredentialRevocation, CredentialStore,
    LeasedOutboxNotice, NewCredential, OutboxEntryId, OutboxSenderId, PrincipalId,
    PrincipalRevocation, Recorded, RevocationStore, SessionId, SessionRevocation, StoreError,
};
use fandhe_auth_db_tests::contract::{
    self,
    revocation::notice::{
        NoticeFixture, RevocationEffects, RevocationInterruptedRevoke, RevocationNoticeReadBack,
        RevocationNoticeSeed, RevokeInjection,
    },
};
use fandhe_auth_db_tests::runner::run_cases;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::future::Future;
use std::num::NonZeroU32;

/// 孤児規則のための包み。注入は参照実装の固有の口へ、ほかは契約の操作・固有の準備へ委譲する。
struct Store {
    inner: PgRevocationStore,
    sessions: PgSessionStore,
    creds: PgCredentialStore,
    pool: PgPool,
}

impl Store {
    fn new(pool: &PgPool) -> Self {
        Self {
            inner: PgRevocationStore::new(pool.clone()),
            sessions: PgSessionStore::new(pool.clone()),
            creds: PgCredentialStore::new(pool.clone()),
            pool: pool.clone(),
        }
    }

    async fn seed(
        &self,
        principal: &PrincipalId,
        sessions: &[SessionId; 2],
        credential: &CredentialId,
        agent: &AgentRegistrationId,
        clients: &[Vec<u8>; 3],
        at_ms: i64,
    ) -> Result<(), StoreError> {
        self.inner.seed_principal(principal).await?;
        for (id, client) in sessions.iter().zip(&clients[..2]) {
            self.sessions
                .seed_standard_session(id, at_ms, at_ms, at_ms + 80_000_000)
                .await?;
            self.inner.seed_session_principal(id, principal).await?;
            self.inner.seed_session_client(id, client).await?;
        }
        self.creds
            .register_credential(&NewCredential::new(principal.clone(), credential.clone()))
            .await?;
        self.inner
            .seed_agent_registration(agent, principal, &clients[2])
            .await
    }
}

fn fault(at: RevokeInjection) -> RevocationFault {
    match at {
        RevokeInjection::AfterRevoke => RevocationFault::AfterRevoke,
        RevokeInjection::AfterNotice => RevocationFault::AfterNotice,
        RevokeInjection::BeforeCommit => RevocationFault::BeforeCommit,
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
        self.inner.lease_outbox_notice(sender, now_ms, lease_ms)
    }
    fn complete_outbox_notice(
        &self,
        entry_id: &OutboxEntryId,
        now_ms: i64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        self.inner.complete_outbox_notice(entry_id, now_ms)
    }
    fn revoke_session_with_notice(
        &self,
        r: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.revoke_session_with_notice(r)
    }
    fn revoke_principal_with_notice(
        &self,
        r: Recorded<PrincipalRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.revoke_principal_with_notice(r)
    }
    fn revoke_credential_with_notice(
        &self,
        r: Recorded<CredentialRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.revoke_credential_with_notice(r)
    }
    fn revoke_agent_registration_with_notice(
        &self,
        r: Recorded<AgentRegistrationRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.revoke_agent_registration_with_notice(r)
    }
}

impl RevocationNoticeSeed for Store {
    fn seed_notice_fixture(
        &self,
        fx: &NoticeFixture,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.seed(
            fx.principal(),
            fx.sessions(),
            fx.credential(),
            fx.agent(),
            fx.client_ids(),
            fx.at_ms(),
        )
    }
}

impl RevocationInterruptedRevoke for Store {
    fn revoke_session_with_notice_interrupted(
        &self,
        r: Recorded<SessionRevocation>,
        at: RevokeInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner
            .revoke_session_with_notice_interrupted(r, fault(at))
    }
    fn revoke_principal_with_notice_interrupted(
        &self,
        r: Recorded<PrincipalRevocation>,
        at: RevokeInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner
            .revoke_principal_with_notice_interrupted(r, fault(at))
    }
    fn revoke_credential_with_notice_interrupted(
        &self,
        r: Recorded<CredentialRevocation>,
        at: RevokeInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner
            .revoke_credential_with_notice_interrupted(r, fault(at))
    }
    fn revoke_agent_registration_with_notice_interrupted(
        &self,
        r: Recorded<AgentRegistrationRevocation>,
        at: RevokeInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner
            .revoke_agent_registration_with_notice_interrupted(r, fault(at))
    }
}

const SESSIONS_REVOKED: &str = "SELECT count(*) FROM auth_sessions \
    WHERE session_id_sha256 = ANY($1) AND revoked_at_ms IS NOT NULL";
const CREDENTIALS_REVOKED: &str =
    "SELECT count(*) FROM credential_revocations WHERE credential_id = $1";
const AGENTS_REVOKED: &str = "SELECT count(*) FROM agent_registrations \
    WHERE registration_id = $1 AND revoked_at_ms IS NOT NULL";
const NOTICES: &str = "SELECT count(*) FROM revocation_notice_targets t \
    WHERE t.agent_registration_id = $2 OR t.session_row_id IN \
    (SELECT row_id FROM auth_sessions WHERE session_id_sha256 = ANY($1))";
const RECORDS: &str = "SELECT count(*) FROM revocation_change_records WHERE at_ms = $1";

impl RevocationNoticeReadBack for Store {
    fn count_revocation_effects(
        &self,
        fx: &NoticeFixture,
    ) -> impl Future<Output = Result<RevocationEffects, StoreError>> + Send {
        // 平文のセッション値は DB へ送らず、SHA-256 だけを渡す（SECR-16）。
        let hashes: Vec<Vec<u8>> = fx.sessions().iter().map(|s| sha256(s.expose())).collect();
        let cred = fx.credential().as_bytes().to_vec();
        let agent = fx.agent().as_bytes().to_vec();
        let at = fx.at_ms();
        async move {
            let n = |q| one(q, &self.pool);
            Ok(RevocationEffects {
                sessions_revoked: n(sqlx::query_scalar(SESSIONS_REVOKED).bind(&hashes)).await?,
                credentials_revoked: n(sqlx::query_scalar(CREDENTIALS_REVOKED).bind(&cred)).await?,
                agents_revoked: n(sqlx::query_scalar(AGENTS_REVOKED).bind(&agent)).await?,
                notices: n(sqlx::query_scalar(NOTICES).bind(&hashes).bind(&agent)).await?,
                records: n(sqlx::query_scalar(RECORDS).bind(at)).await?,
            })
        }
    }
}

async fn one(
    q: sqlx::query::QueryScalar<'_, sqlx::Postgres, i64, sqlx::postgres::PgArguments>,
    pool: &PgPool,
) -> Result<usize, StoreError> {
    let c = q.fetch_one(pool).await.map_err(|_| StoreError::Unknown)?;
    usize::try_from(c).map_err(|_| StoreError::Unknown)
}

fn rec<C>(c: C) -> Recorded<C> {
    Recorded::new(c, ChangeKind::Revocation)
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
    install_revocation_schema(&pool).await.expect("schema");
    (running, pool)
}

async fn count(pool: &PgPool, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql)
        .fetch_one(pool)
        .await
        .expect("count")
}

const ALL_TABLES: [&str; 6] = [
    "SELECT count(*) FROM auth_sessions WHERE revoked_at_ms IS NOT NULL",
    "SELECT count(*) FROM agent_registrations WHERE revoked_at_ms IS NOT NULL",
    "SELECT count(*) FROM credential_revocations",
    "SELECT count(*) FROM revocation_change_records",
    "SELECT count(*) FROM outbox_notices",
    "SELECT count(*) FROM revocation_notice_targets",
];

async fn snapshot(pool: &PgPool) -> Vec<i64> {
    let mut v = Vec::new();
    for sql in ALL_TABLES {
        v.push(count(pool, sql).await);
    }
    v
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn notice_cases_pass_on_postgres() {
    let (running, pool) = start().await;

    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &contract::revocation::notice::notice_cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (2, 0));

    // 通知の総数: 種別ごとの期待（1・3・1・1）× 注入 3 点 × 100 + 正常系 100。記録は 4 種 × (300 + 100)。
    let notices = count(&pool, "SELECT count(*) FROM outbox_notices").await;
    assert_eq!(notices, 6 * 300 + 6 * 100);
    // 宛先の無い通知（通知だけ）が 0 件。
    assert_eq!(
        count(&pool, "SELECT count(*) FROM revocation_notice_targets").await,
        notices
    );
    // 本人の 2 回目の失効は記録を 1 件足す（参照実装の振る舞い）ので、4 × 400 + 100。
    assert_eq!(
        count(&pool, "SELECT count(*) FROM revocation_change_records").await,
        4 * 400 + 100
    );

    pool.close().await;
    running.stop().expect("stops");
}

/// 種別 4 × 注入点 3 を各 100 回、注入つきの失効の前後で表の全体の件数が変わらず、`Unknown` が返ること（AUDB-62）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn injection_leaves_no_partial_rows_on_postgres() {
    let (running, pool) = start().await;
    let store = Store::new(&pool);

    let mut seq = 0u32;
    for kind in 0..4u8 {
        for at in [
            RevokeInjection::AfterRevoke,
            RevokeInjection::AfterNotice,
            RevokeInjection::BeforeCommit,
        ] {
            for _ in 0..100 {
                seq += 1;
                let id = |role: u8| {
                    let mut v = vec![0xC5, role];
                    v.extend_from_slice(&seq.to_be_bytes());
                    v
                };
                let principal = PrincipalId::new(id(1)).expect("principal");
                let sessions = [0u8, 1].map(|_| SessionId::new(rand_secret()).expect("sid"));
                let cred = CredentialId::new(id(2)).expect("cred");
                let agent = AgentRegistrationId::new(id(3)).expect("agent");
                let clients = [id(4), id(5), id(6)];
                store
                    .seed(&principal, &sessions, &cred, &agent, &clients, 5)
                    .await
                    .expect("seed");

                let before = snapshot(&pool).await;
                let r = match kind {
                    0 => {
                        let c = SessionRevocation::new(sessions[0].clone(), 5);
                        store
                            .revoke_session_with_notice_interrupted(rec(c), at)
                            .await
                    }
                    1 => {
                        let c = PrincipalRevocation::new(principal.clone(), 5);
                        store
                            .revoke_principal_with_notice_interrupted(rec(c), at)
                            .await
                    }
                    2 => {
                        let current =
                            AuthenticatedSession::new(sessions[0].clone(), principal.clone());
                        let c = CredentialRevocation::new(
                            ActingSessionCondition::new(current, 5),
                            cred.clone(),
                            ActingSessionAfter::Keep,
                        );
                        store
                            .revoke_credential_with_notice_interrupted(rec(c), at)
                            .await
                    }
                    _ => {
                        let c = AgentRegistrationRevocation::new(agent.clone(), 5);
                        store
                            .revoke_agent_registration_with_notice_interrupted(rec(c), at)
                            .await
                    }
                };
                assert_eq!(r, Err(StoreError::Unknown), "kind {kind} {at:?} seq {seq}");
                assert_eq!(
                    snapshot(&pool).await,
                    before,
                    "kind {kind} {at:?} seq {seq}: rows changed"
                );
            }
        }
    }

    pool.close().await;
    running.stop().expect("stops");
}

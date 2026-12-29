//! 本人単位の失効の範囲（系列・登録・他の本人。AUDB-47）と通知・記録・途中失敗の注入の契約ケースを PostgreSQL 参照実装に流す（TASK-608 3/8〜6/8）。Docker が要るので `#[ignore]`。
//! 8/8: 5 つの表を一式で流す（`principal_revocation_suite_passes_on_postgres`）。
//! 参照実装での合格で、組込み先の合格にも `AUDB-47` の確定にも数えない（ACPT-7）。系列と本人の結び付けは仮置きの (i) の形で、決める人は利用者。
//! 試験の数値は要件の値ではない（AUDB-23）。失敗の文に ID・セッション値・`jti` を出さない（SECR-23〜27）。

mod common;
use common::sha256;

use fandhe_auth_adapter_pg::{
    PgCredentialStore, PgRevocationStore, PgSessionStore, PgTokenStore, RevocationFault,
    install_revocation_schema,
};
use fandhe_auth_core::db_contract::{
    AgentRegistrationRevocation, ChangeKind, CredentialRevocation, CredentialStore,
    LeasedOutboxNotice, NewCredential, OutboxEntryId, OutboxSenderId, PresentedRefresh,
    PrincipalRevocation, PrincipalSessionsRevocation, Recorded, RefreshRotation,
    RefreshRotationOutcome, RevocationStore, SessionId, SessionRevocation, SessionScopeAssignment,
    SessionStore, StoreError, TokenStore,
};
use fandhe_auth_db_tests::contract::revocation::credential_delete::{
    CredentialDeleteReadBack, CredentialDeleteSessionTimes, CredentialDeleteSessionTimesReadBack,
    credential_delete_cases,
};
use fandhe_auth_db_tests::contract::revocation::principal_injection::{
    CREDENTIAL_POINTS, PRINCIPAL_POINTS, PrincipalInterruptedRevoke, PrincipalRevokeInjection,
    SESSIONS_POINTS, principal_injection_cases,
};
use fandhe_auth_db_tests::contract::revocation::principal_notice::{
    PrincipalNoticeCounts, PrincipalNoticeMarks, PrincipalNoticeReadBack, PrincipalNoticeSeed,
    principal_notice_cases,
};
use fandhe_auth_db_tests::contract::revocation::principal_notice_only::principal_notice_only_cases;
use fandhe_auth_db_tests::contract::revocation::principal_scope::{
    PrincipalScopeFixture, PrincipalScopeMarks, PrincipalScopeReadBack, PrincipalScopeSeed,
    PrincipalScopeState, principal_scope_cases, principal_scope_fixture,
};
use fandhe_auth_db_tests::runner::run_cases;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::future::Future;
use std::num::NonZeroU32;

/// 試験の系列の発行先。
fn client() -> fandhe_auth_core::db_contract::AuthCodeClientId {
    fandhe_auth_core::db_contract::AuthCodeClientId::new(b"pg-test-client".to_vec())
        .expect("client id")
}

/// 孤児規則のための包み。契約の操作は参照実装へ、準備と読み返しは固有の口・表へ委譲する。
struct Store {
    inner: PgRevocationStore,
    sessions: PgSessionStore,
    credentials: PgCredentialStore,
    pool: PgPool,
}

impl Store {
    fn new(pool: &PgPool) -> Self {
        Self {
            inner: PgRevocationStore::new(pool.clone()),
            sessions: PgSessionStore::new(pool.clone()),
            credentials: PgCredentialStore::new(pool.clone()),
            pool: pool.clone(),
        }
    }
}

impl RevocationStore for Store {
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
    fn revoke_principal_sessions_with_notice(
        &self,
        r: Recorded<PrincipalSessionsRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.revoke_principal_sessions_with_notice(r)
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

fn fault(at: PrincipalRevokeInjection) -> RevocationFault {
    match at {
        PrincipalRevokeInjection::AfterCredentialMark => RevocationFault::AfterCredentialMark,
        PrincipalRevokeInjection::AfterSessions => RevocationFault::AfterSessions,
        PrincipalRevokeInjection::AfterAgents => RevocationFault::AfterAgents,
        PrincipalRevokeInjection::AfterLineages => RevocationFault::AfterLineages,
        PrincipalRevokeInjection::AfterLineageRecords => RevocationFault::AfterRevoke,
        PrincipalRevokeInjection::AfterRecord => RevocationFault::AfterRecord,
        PrincipalRevokeInjection::AfterNotice => RevocationFault::AfterNotice,
        PrincipalRevokeInjection::BeforeCommit => RevocationFault::BeforeCommit,
    }
}

impl PrincipalInterruptedRevoke for Store {
    fn revoke_principal_interrupted(
        &self,
        r: Recorded<PrincipalRevocation>,
        at: PrincipalRevokeInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner
            .revoke_principal_with_notice_interrupted(r, fault(at))
    }
    fn revoke_principal_sessions_interrupted(
        &self,
        r: Recorded<PrincipalSessionsRevocation>,
        at: PrincipalRevokeInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner
            .revoke_principal_sessions_with_notice_interrupted(r, fault(at))
    }
    fn revoke_credential_interrupted(
        &self,
        r: Recorded<CredentialRevocation>,
        at: PrincipalRevokeInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner
            .revoke_credential_with_notice_interrupted(r, fault(at))
    }
}

#[allow(clippy::manual_async_fn)]
impl PrincipalScopeSeed for Store {
    fn seed_principal_scope(
        &self,
        fx: &PrincipalScopeFixture,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        async move {
            for who in 0..2 {
                self.inner.seed_principal(fx.principal(who)).await?;
                self.credentials
                    .register_credential(&NewCredential::new(
                        fx.principal(who).clone(),
                        fx.credential(who).clone(),
                    ))
                    .await?;
                for (slot, id) in fx.sessions(who).iter().enumerate() {
                    let created = fx.at_ms() - SESSION_BEFORE_MS;
                    self.sessions
                        .seed_session(id, created, created, fx.at_ms() + SESSION_AFTER_MS)
                        .await?;
                    // 回転は通常のスコープを条件にする（LIFE-29）。
                    let scope = SessionScopeAssignment::standard(id.clone(), created);
                    self.sessions
                        .assign_session_scope(Recorded::new(scope, ChangeKind::Issuance))
                        .await?;
                    self.inner
                        .seed_session_principal(id, fx.principal(who))
                        .await?;
                    let first = fx.new_refresh(who, slot).ok_or(StoreError::Unknown)?;
                    self.inner
                        .seed_session_lineage(id, &first, &client())
                        .await?;
                }
                self.inner
                    .seed_agent_registration(fx.agent(who), fx.principal(who), fx.client_id(who))
                    .await?;
                let first = fx.new_refresh(who, 2).ok_or(StoreError::Unknown)?;
                self.inner
                    .seed_agent_lineage(fx.agent(who), &first, &client())
                    .await?;
            }
            Ok(())
        }
    }

    fn revoke_session_mark_only(
        &self,
        fx: &PrincipalScopeFixture,
        who: usize,
        slot: usize,
        at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        async move {
            // 平文のセッション値は DB へ送らず、SHA-256 だけを渡す（SECR-16）。
            let h = sha256(fx.sessions(who)[slot].expose());
            let done = sqlx::query(MARK_SESSION_ONLY)
                .bind(&h)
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

/// 準備のセッションの作成と期限（`fx.at_ms()` の前後）。回転は持ち主のセッションが有効なときだけ通る（AUDB-48）。
/// 期間は表の上限（24 時間。SESS-18）の内にする。
const SESSION_BEFORE_MS: i64 = 60 * 60 * 1_000;
const SESSION_AFTER_MS: i64 = 12 * 60 * 60 * 1_000;
const MARK_SESSION_ONLY: &str = "UPDATE auth_sessions SET revoked_at_ms = $2 WHERE session_id_sha256 = $1 AND revoked_at_ms IS NULL";
const SESSION_REVOKED: &str =
    "SELECT revoked_at_ms IS NOT NULL FROM auth_sessions WHERE session_id_sha256 = $1";
const AGENT_REVOKED: &str =
    "SELECT revoked_at_ms IS NOT NULL FROM agent_registrations WHERE registration_id = $1";
/// 系列そのものの失効の印（持ち主の状態から導かない）。
const SESSION_LINEAGE_REVOKED: &str = "SELECT l.revoked_at_ms IS NOT NULL FROM refresh_lineages l \
    JOIN refresh_lineage_owners o ON o.lineage_id = l.lineage_id \
    JOIN auth_sessions s ON s.row_id = o.session_row_id WHERE s.session_id_sha256 = $1";
const AGENT_LINEAGE_REVOKED: &str = "SELECT l.revoked_at_ms IS NOT NULL FROM refresh_lineages l \
    JOIN refresh_lineage_owners o ON o.lineage_id = l.lineage_id WHERE o.agent_registration_id = $1";

async fn flag(pool: &PgPool, sql: &'static str, key: &[u8]) -> Result<bool, StoreError> {
    sqlx::query_scalar(sql)
        .bind(key)
        .fetch_one(pool)
        .await
        .map_err(|_| StoreError::Unknown)
}

#[allow(clippy::manual_async_fn)]
impl PrincipalScopeReadBack for Store {
    fn read_principal_scope(
        &self,
        fx: &PrincipalScopeFixture,
    ) -> impl Future<Output = Result<PrincipalScopeState, StoreError>> + Send {
        async move {
            let mut out = PrincipalScopeState::default();
            for (who, slot_out) in out.who.iter_mut().enumerate() {
                let mut m = PrincipalScopeMarks::default();
                for (i, id) in fx.sessions(who).iter().enumerate() {
                    // 平文のセッション値は DB へ送らず、SHA-256 だけを渡す（SECR-16）。
                    let h = sha256(id.expose());
                    m.sessions[i] = flag(&self.pool, SESSION_REVOKED, &h).await?;
                    m.session_lineages[i] = flag(&self.pool, SESSION_LINEAGE_REVOKED, &h).await?;
                }
                let a = fx.agent(who).as_bytes();
                m.agent = flag(&self.pool, AGENT_REVOKED, a).await?;
                m.agent_lineage = flag(&self.pool, AGENT_LINEAGE_REVOKED, a).await?;
                *slot_out = m;
            }
            Ok(out)
        }
    }
}

/// 通知の数は outbox に実在する通知で数える（宛先の表は outbox への外部キーを持つ）。平文のセッション値は DB へ送らない（SECR-16）。
const SESSION_NOTICES: &str = "SELECT count(*) FROM revocation_notice_targets t \
    JOIN outbox_notices o ON o.entry_id = t.entry_id \
    JOIN auth_sessions s ON s.row_id = t.session_row_id WHERE s.session_id_sha256 = $1";
const AGENT_NOTICES: &str = "SELECT count(*) FROM revocation_notice_targets t \
    JOIN outbox_notices o ON o.entry_id = t.entry_id WHERE t.agent_registration_id = $1";
const SESSION_LINEAGE_NOTICES: &str = "SELECT count(*) FROM refresh_lineage_notice_targets t \
    JOIN outbox_notices o ON o.entry_id = t.entry_id \
    JOIN refresh_lineage_owners w ON w.lineage_id = t.lineage_id \
    JOIN auth_sessions s ON s.row_id = w.session_row_id WHERE s.session_id_sha256 = $1";
const AGENT_LINEAGE_NOTICES: &str = "SELECT count(*) FROM refresh_lineage_notice_targets t \
    JOIN outbox_notices o ON o.entry_id = t.entry_id \
    JOIN refresh_lineage_owners w ON w.lineage_id = t.lineage_id WHERE w.agent_registration_id = $1";
const RECORDS_AT: &str = "SELECT count(*) FROM revocation_change_records WHERE at_ms = $1";

async fn notices(pool: &PgPool, sql: &'static str, key: &[u8]) -> Result<usize, StoreError> {
    let n: i64 = sqlx::query_scalar(sql)
        .bind(key)
        .fetch_one(pool)
        .await
        .map_err(|_| StoreError::Unknown)?;
    usize::try_from(n).map_err(|_| StoreError::Unknown)
}

#[allow(clippy::manual_async_fn)]
impl PrincipalNoticeSeed for Store {
    fn seed_session_clients(
        &self,
        fx: &PrincipalScopeFixture,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        async move {
            for who in 0..2 {
                for (slot, id) in fx.sessions(who).iter().enumerate() {
                    self.inner
                        .seed_session_client(id, fx.session_client_id(who, slot))
                        .await?;
                }
            }
            Ok(())
        }
    }
}

#[allow(clippy::manual_async_fn)]
impl PrincipalNoticeReadBack for Store {
    fn count_principal_notices(
        &self,
        fx: &PrincipalScopeFixture,
        op_at_ms: i64,
    ) -> impl Future<Output = Result<PrincipalNoticeCounts, StoreError>> + Send {
        async move {
            let mut out = PrincipalNoticeCounts::default();
            for (who, slot_out) in out.who.iter_mut().enumerate() {
                let mut m = PrincipalNoticeMarks::default();
                for (i, id) in fx.sessions(who).iter().enumerate() {
                    let h = sha256(id.expose());
                    m.sessions[i] = notices(&self.pool, SESSION_NOTICES, &h).await?;
                    m.session_lineages[i] =
                        notices(&self.pool, SESSION_LINEAGE_NOTICES, &h).await?;
                }
                let a = fx.agent(who).as_bytes();
                m.agent = notices(&self.pool, AGENT_NOTICES, a).await?;
                m.agent_lineage = notices(&self.pool, AGENT_LINEAGE_NOTICES, a).await?;
                *slot_out = m;
            }
            let n: i64 = sqlx::query_scalar(RECORDS_AT)
                .bind(op_at_ms)
                .fetch_one(&self.pool)
                .await
                .map_err(|_| StoreError::Unknown)?;
            out.records = usize::try_from(n).map_err(|_| StoreError::Unknown)?;
            Ok(out)
        }
    }
}

const CREDENTIAL_REVOKED: &str =
    "SELECT EXISTS (SELECT 1 FROM credential_revocations WHERE credential_id = $1)";

#[allow(clippy::manual_async_fn)]
impl CredentialDeleteReadBack for Store {
    fn read_credential_marks(
        &self,
        fx: &PrincipalScopeFixture,
    ) -> impl Future<Output = Result<[bool; 2], StoreError>> + Send {
        async move {
            Ok([
                flag(&self.pool, CREDENTIAL_REVOKED, fx.credential(0).as_bytes()).await?,
                flag(&self.pool, CREDENTIAL_REVOKED, fx.credential(1).as_bytes()).await?,
            ])
        }
    }
}

const SESSION_TIMES: &str =
    "SELECT created_at_ms, expires_at_ms FROM auth_sessions WHERE session_id_sha256 = $1";

#[allow(clippy::manual_async_fn)]
impl CredentialDeleteSessionTimesReadBack for Store {
    fn read_session_times(
        &self,
        session: &SessionId,
    ) -> impl Future<Output = Result<CredentialDeleteSessionTimes, StoreError>> + Send {
        async move {
            // 平文のセッション値は DB へ送らない（SECR-16）。行が無ければ `fetch_one` が失敗する。
            let (created_at_ms, expires_at_ms): (i64, i64) = sqlx::query_as(SESSION_TIMES)
                .bind(sha256(session.expose()))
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

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn principal_scope_cases_pass_on_postgres() {
    let (running, pool) = start().await;
    let report = run_cases("adapter-pg", || Store::new(&pool), &principal_scope_cases()).await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (7, 0));
    pool.close().await;
    running.stop().expect("stops");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn principal_notice_cases_pass_on_postgres() {
    let (running, pool) = start().await;
    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &principal_notice_cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (4, 0));
    pool.close().await;
    running.stop().expect("stops");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn credential_delete_cases_pass_on_postgres() {
    let (running, pool) = start().await;
    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &credential_delete_cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (5, 0));
    pool.close().await;
    running.stop().expect("stops");
}

/// 本人単位の失効 1 回で書かれた行の `xmin` が 1 種類（同じトランザクション）。参照実装の確かめで、契約ではない
/// （組込み先の合格に数えない）。セーブポイントを使わない実装が前提で、同じ行を同じトランザクションで 2 回更新しても `xmin` は 1 つ。
const WRITTEN_XMIN: &str = "SELECT count(*), count(DISTINCT x) FROM (\
    SELECT xmin::text AS x FROM auth_sessions WHERE revoked_at_ms IS NOT NULL \
    UNION ALL SELECT xmin::text FROM agent_registrations WHERE revoked_at_ms IS NOT NULL \
    UNION ALL SELECT xmin::text FROM refresh_lineages WHERE revoked_at_ms IS NOT NULL \
    UNION ALL SELECT xmin::text FROM revocation_change_records \
    UNION ALL SELECT xmin::text FROM refresh_change_records WHERE kind = 'revocation' \
    UNION ALL SELECT xmin::text FROM outbox_notices \
    UNION ALL SELECT xmin::text FROM revocation_notice_targets \
    UNION ALL SELECT xmin::text FROM refresh_lineage_notice_targets) u";

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn principal_revocation_writes_in_one_transaction_on_postgres() {
    let (running, pool) = start().await;
    let store = Store::new(&pool);
    let fx = principal_scope_fixture(99).expect("fixture");
    store.seed_principal_scope(&fx).await.expect("seed");
    store.seed_session_clients(&fx).await.expect("clients");
    let r = PrincipalRevocation::new(fx.principal(0).clone(), fx.at_ms() + 1);
    store
        .revoke_principal_with_notice(Recorded::new(r, ChangeKind::Revocation))
        .await
        .expect("revoke");
    let (rows, kinds): (i64, i64) = sqlx::query_as(WRITTEN_XMIN)
        .fetch_one(&pool)
        .await
        .expect("xmin");
    // セッション 2・登録 1・系列 3・記録 1・系列の jti の記録 3・通知 6 と宛先 3・3 の計 22 行（空の確かめにしない）。
    assert_eq!((rows, kinds), (22, 1));
    pool.close().await;
    running.stop().expect("stops");
}

/// 参照実装に固有の確かめ: 失効した系列の refresh は回転できず（一様の拒否）、他の本人の系列は回転できる。
/// 失効した `jti` の全件の記録と、系列ごと 1 件の通知が書かれ、2 回目で増えない。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn lineages_are_unusable_recorded_and_notified_on_postgres() {
    let (running, pool) = start().await;
    let store = Store::new(&pool);
    let tokens = PgTokenStore::new(pool.clone());
    let fx_seq = 77;
    let fx = principal_scope_fixture(fx_seq).expect("fixture");
    store.seed_principal_scope(&fx).await.expect("seed");

    let r = PrincipalRevocation::new(fx.principal(0).clone(), fx.at_ms());
    store
        .revoke_principal_with_notice(Recorded::new(r, ChangeKind::Revocation))
        .await
        .expect("revoke");

    let rotate = |who: usize, slot: usize| {
        let next = {
            let s = SecretString::new(format!("{}x", fx.refresh_secret(who, slot).expose()));
            fandhe_auth_core::db_contract::NewRefresh::new(
                fandhe_auth_core::db_contract::RefreshJti::new(vec![9; 16]).expect("jti"),
                s,
                4_100_000_000_000,
            )
            .expect("next")
        };
        let rot = RefreshRotation::new(
            PresentedRefresh::new(fx.refresh_secret(who, slot)).expect("presented"),
            client(),
            next,
            fx.at_ms() + 10,
        )
        .expect("rotation");
        Recorded::new(rot, ChangeKind::Issuance)
    };
    for slot in 0..3 {
        assert_eq!(
            tokens.rotate_refresh(rotate(0, slot)).await,
            Err(StoreError::Rejected(
                fandhe_auth_core::db_contract::Rejection::Expired
            )),
            "revoked lineage must not rotate"
        );
    }
    assert_eq!(
        tokens.rotate_refresh(rotate(1, 0)).await,
        Ok(RefreshRotationOutcome::Rotated)
    );

    // 失効した系列 3 本の jti は各 1 件、記録は revocation で 3 件。通知は系列ごとに 1 件。
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM refresh_change_records WHERE kind = 'revocation'"
        )
        .await,
        3
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM refresh_lineage_notice_targets").await,
        3
    );
    let again = PrincipalRevocation::new(fx.principal(0).clone(), fx.at_ms() + 1);
    store
        .revoke_principal_with_notice(Recorded::new(again, ChangeKind::Revocation))
        .await
        .expect("again");
    assert_eq!(
        count(&pool, "SELECT count(*) FROM refresh_lineage_notice_targets").await,
        3
    );

    pool.close().await;
    running.stop().expect("stops");
}

/// 認証手段の失効は、失効させたセッションの系列を同じ操作で失効させ（`keep_session` と登録の系列は変えない）、
/// 登録 1 件の失効は、その登録の系列だけを失効させる。どちらも新しく失効した系列ごとに通知 1 件で、2 回目で増えない。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn credential_and_agent_revocation_revoke_lineages_on_postgres() {
    let (running, pool) = start().await;
    let store = Store::new(&pool);
    let fx = principal_scope_fixture(88).expect("fixture");
    store.seed_principal_scope(&fx).await.expect("seed");
    let cid = fandhe_auth_core::db_contract::CredentialId::new(vec![0xC8; 16]).expect("cid");
    sqlx::query("INSERT INTO credentials (credential_id, principal_id) VALUES ($1, $2)")
        .bind(cid.as_bytes().to_vec())
        .bind(fx.principal(0).as_bytes().to_vec())
        .execute(&pool)
        .await
        .expect("credential");

    let c = CredentialRevocation::new(
        fx.principal(0).clone(),
        cid.clone(),
        Some(fx.sessions(0)[0].clone()),
        fx.at_ms(),
    );
    store
        .revoke_credential_with_notice(Recorded::new(c, ChangeKind::Revocation))
        .await
        .expect("credential revoke");
    let a = PrincipalScopeMarks {
        sessions: [false, true],
        agent: false,
        session_lineages: [false, true],
        agent_lineage: false,
    };
    let got = store.read_principal_scope(&fx).await.expect("read");
    assert_eq!(got.who[0], a, "credential: only non-keep session lineage");
    assert_eq!(got.who[1], PrincipalScopeMarks::default());
    assert_eq!(
        count(&pool, "SELECT count(*) FROM refresh_lineage_notice_targets").await,
        1
    );

    let g = AgentRegistrationRevocation::new(fx.agent(0).clone(), fx.at_ms() + 1);
    store
        .revoke_agent_registration_with_notice(Recorded::new(g, ChangeKind::Revocation))
        .await
        .expect("agent revoke");
    let got = store.read_principal_scope(&fx).await.expect("read");
    assert!(got.who[0].agent && got.who[0].agent_lineage);
    assert_eq!(got.who[0].session_lineages, [false, true]);
    assert_eq!(got.who[1], PrincipalScopeMarks::default());
    assert_eq!(
        count(&pool, "SELECT count(*) FROM refresh_lineage_notice_targets").await,
        2
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM refresh_change_records WHERE kind = 'revocation'"
        )
        .await,
        2
    );

    pool.close().await;
    running.stop().expect("stops");
}

/// 認証手段の失効 1 回（`keep_session = None`）で書かれた行の `xmin` が 1 種類（同じトランザクション）。参照実装の確かめで、契約ではない
/// （組込み先の合格に数えない）。セーブポイントを使わない実装が前提。
const CREDENTIAL_WRITTEN_XMIN: &str = "SELECT count(*), count(DISTINCT x) FROM (\
    SELECT xmin::text AS x FROM credential_revocations \
    UNION ALL SELECT xmin::text FROM auth_sessions WHERE revoked_at_ms IS NOT NULL \
    UNION ALL SELECT xmin::text FROM refresh_lineages WHERE revoked_at_ms IS NOT NULL \
    UNION ALL SELECT xmin::text FROM revocation_change_records \
    UNION ALL SELECT xmin::text FROM refresh_change_records WHERE kind = 'revocation' \
    UNION ALL SELECT xmin::text FROM outbox_notices \
    UNION ALL SELECT xmin::text FROM revocation_notice_targets \
    UNION ALL SELECT xmin::text FROM refresh_lineage_notice_targets) u";

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn credential_delete_writes_in_one_transaction_on_postgres() {
    let (running, pool) = start().await;
    let store = Store::new(&pool);
    let fx = principal_scope_fixture(98).expect("fixture");
    store.seed_principal_scope(&fx).await.expect("seed");
    store.seed_session_clients(&fx).await.expect("clients");
    let r = CredentialRevocation::new(
        fx.principal(0).clone(),
        fx.credential(0).clone(),
        None,
        fx.at_ms() + 1,
    );
    store
        .revoke_credential_with_notice(Recorded::new(r, ChangeKind::Revocation))
        .await
        .expect("revoke");
    let (rows, kinds): (i64, i64) = sqlx::query_as(CREDENTIAL_WRITTEN_XMIN)
        .fetch_one(&pool)
        .await
        .expect("xmin");
    // 固定の入力（principal 0 のセッション・系列と通知）に対する計 16 行（空の確かめにしない）。実測で確かめた値。
    assert_eq!((rows, kinds), (16, 1));
    pool.close().await;
    running.stop().expect("stops");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn principal_injection_cases_pass_on_postgres() {
    let (running, pool) = start().await;
    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &principal_injection_cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (3, 0));
    pool.close().await;
    running.stop().expect("stops");
}

/// 書き込み先の全表の行数。`refresh_change_records` は系列の `jti` の記録の書き込み先
/// （`INSERT_LINEAGE_REVOCATION_RECORDS`）で、この和に含まれる。
const ALL_ROWS: &str = "SELECT (SELECT count(*) FROM revocation_change_records) \
    + (SELECT count(*) FROM refresh_change_records) + (SELECT count(*) FROM outbox_notices) \
    + (SELECT count(*) FROM revocation_notice_targets) \
    + (SELECT count(*) FROM refresh_lineage_notice_targets)";

/// 参照実装の確かめで、契約ではない（組込み先の合格に数えない）。本人の口を各点で止めても、
/// 契約の読み返しで見えない系列の `jti` の記録を含め、書き込み先の行数が増えない。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn principal_injection_leaves_no_rows_on_postgres() {
    let (running, pool) = start().await;
    let store = Store::new(&pool);
    for (i, at) in PRINCIPAL_POINTS.iter().enumerate() {
        let fx = principal_scope_fixture(900 + 4 * i).expect("fixture");
        store.seed_principal_scope(&fx).await.expect("seed");
        store.seed_session_clients(&fx).await.expect("clients");
        let before = count(&pool, ALL_ROWS).await;
        let r = PrincipalRevocation::new(fx.principal(0).clone(), fx.at_ms() + 1);
        let res = store
            .revoke_principal_interrupted(Recorded::new(r, ChangeKind::Revocation), *at)
            .await;
        assert_eq!(res, Err(StoreError::Unknown), "injection not effective");
        assert_eq!(count(&pool, ALL_ROWS).await, before, "rows left behind");
    }
    pool.close().await;
    running.stop().expect("stops");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn principal_notice_only_cases_pass_on_postgres() {
    let (running, pool) = start().await;
    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &principal_notice_only_cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (4, 0));
    // 参照実装の確かめで、契約ではない（組込み先の合格に数えない）。通知だけの行が DB 全体で 0 件。
    assert!(count(&pool, NOTICE_TARGET_ROWS).await > 0, "empty check");
    assert_eq!(count(&pool, ORPHAN_NOTICES).await, 0, "orphan notices");
    pool.close().await;
    running.stop().expect("stops");
}

/// 宛先の行の総数（空の確かめにしない）。
const NOTICE_TARGET_ROWS: &str = "SELECT (SELECT count(*) FROM revocation_notice_targets) \
    + (SELECT count(*) FROM refresh_lineage_notice_targets)";

/// 宛先の無い通知、未失効の対象を指す宛先の合計。
const ORPHAN_NOTICES: &str = "SELECT (SELECT count(*) FROM outbox_notices o \
    WHERE NOT EXISTS (SELECT 1 FROM revocation_notice_targets t WHERE t.entry_id = o.entry_id) \
    AND NOT EXISTS (SELECT 1 FROM refresh_lineage_notice_targets l WHERE l.entry_id = o.entry_id)) \
    + (SELECT count(*) FROM revocation_notice_targets t \
    JOIN auth_sessions s ON s.row_id = t.session_row_id WHERE s.revoked_at_ms IS NULL) \
    + (SELECT count(*) FROM revocation_notice_targets t \
    JOIN agent_registrations a ON a.registration_id = t.agent_registration_id \
    WHERE a.revoked_at_ms IS NULL) \
    + (SELECT count(*) FROM refresh_lineage_notice_targets l \
    JOIN refresh_lineages r ON r.lineage_id = l.lineage_id WHERE r.revoked_at_ms IS NULL)";

/// 参照実装の確かめで、契約ではない（組込み先の合格に数えない）。全セッションの口と認証手段の口も、
/// 各点で止めて書き込み先の行数が増えない（本人の口は上の試験）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn sessions_and_credential_injection_leave_no_rows_on_postgres() {
    let (running, pool) = start().await;
    let store = Store::new(&pool);
    for (i, at) in SESSIONS_POINTS.iter().enumerate() {
        let fx = principal_scope_fixture(1100 + 4 * i).expect("fixture");
        store.seed_principal_scope(&fx).await.expect("seed");
        store.seed_session_clients(&fx).await.expect("clients");
        let before = count(&pool, ALL_ROWS).await;
        let r = PrincipalSessionsRevocation::new(
            fx.principal(0).clone(),
            Some(fx.sessions(0)[0].clone()),
            fx.at_ms() + 1,
        );
        let res = store
            .revoke_principal_sessions_interrupted(Recorded::new(r, ChangeKind::Revocation), *at)
            .await;
        assert_eq!(res, Err(StoreError::Unknown), "injection not effective");
        assert_eq!(count(&pool, ALL_ROWS).await, before, "rows left behind");
    }
    for (i, at) in CREDENTIAL_POINTS.iter().enumerate() {
        let fx = principal_scope_fixture(1200 + 4 * i).expect("fixture");
        store.seed_principal_scope(&fx).await.expect("seed");
        store.seed_session_clients(&fx).await.expect("clients");
        let before = count(&pool, ALL_ROWS).await;
        let r = CredentialRevocation::new(
            fx.principal(0).clone(),
            fx.credential(0).clone(),
            None,
            fx.at_ms() + 1,
        );
        let res = store
            .revoke_credential_interrupted(Recorded::new(r, ChangeKind::Revocation), *at)
            .await;
        assert_eq!(res, Err(StoreError::Unknown), "injection not effective");
        assert_eq!(count(&pool, ALL_ROWS).await, before, "rows left behind");
    }
    pool.close().await;
    running.stop().expect("stops");
}

// 8/8: 5 つの表を一式で流す。
const SUITE_IDS: [&str; 23] = [
    "AUDB-47/principal-lineages",
    "AUDB-47/principal-sessions-lineages",
    "AUDB-47/revoked-owner-lineage",
    "AUDB-47/revoked-keep-lineage",
    "AUDB-47/agent-lineage",
    "AUDB-47/session-lineage",
    "AUDB-47/credential-lineages",
    "AUDB-47/principal-notices",
    "AUDB-47/principal-sessions-notices",
    "AUDB-47/revoked-owner-notices",
    "AUDB-47/revoked-keep-notices",
    "AUDB-47/credential-delete-all-sessions",
    "AUDB-47/credential-delete-twice",
    "AUDB-47/credential-delete-rejected",
    "AUDB-47/credential-delete-keep-session",
    "AUDB-47/credential-delete-revoked-keep",
    "AUDB-47/principal-injection",
    "AUDB-47/principal-sessions-injection",
    "AUDB-47/credential-delete-injection",
    "AUDB-47/notice-only-principal",
    "AUDB-47/notice-only-principal-sessions",
    "AUDB-47/notice-only-credential-delete",
    "AUDB-47/notice-only-rejected",
];

/// 表ごとに新しい DB へ流し、全報告を ID で照らす。各 ID がちょうど 1 回流れ、不合格が 0 件であること。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn principal_revocation_suite_passes_on_postgres() {
    let mut reports = Vec::new();
    for table in 0..5u8 {
        let (running, pool) = start().await;
        let make = || Store::new(&pool);
        let report = match table {
            0 => run_cases("adapter-pg", make, &principal_scope_cases()).await,
            1 => run_cases("adapter-pg", make, &principal_notice_cases()).await,
            2 => run_cases("adapter-pg", make, &credential_delete_cases()).await,
            3 => run_cases("adapter-pg", make, &principal_injection_cases()).await,
            _ => run_cases("adapter-pg", make, &principal_notice_only_cases()).await,
        };
        reports.push(report);
        pool.close().await;
        running.stop().expect("stops");
    }
    for id in SUITE_IDS {
        let n = reports
            .iter()
            .flat_map(|r| r.outcomes().iter())
            .filter(|o| o.id() == id)
            .count();
        assert_eq!(n, 1, "case {id} not executed exactly once");
    }
    let executed: usize = reports.iter().map(|r| r.executed()).sum();
    assert_eq!(executed, SUITE_IDS.len(), "unexpected extra cases");
    assert_eq!(reports.iter().map(|r| r.failed()).sum::<usize>(), 0);
}

//! refresh の回転の契約ケースを PostgreSQL 参照実装に流す（TASK-594 2/6。AUDB-17）。Docker が要るので `#[ignore]`。
//! 参照実装での合格で、組込み先の実装の合格・`AUDB-17` の確定に数えない（ACPT-7）。契約ケースは戻り値と読み返しを見る。失敗の注入と連鎖は 3/6（#779）、再利用の検知は 5/6（#781）。

mod common;

use fandhe_auth_adapter_pg::{
    PgRevocationStore, PgSessionStore, PgTokenStore, RefreshFault, ReuseFault, install_token_schema,
};
use fandhe_auth_core::db_contract::{
    AgentRegistrationId, ChangeKind, NewRefresh, PresentedSession, PrincipalId, Recorded,
    RefreshJti, RefreshRotation, RefreshRotationOutcome, SessionId, SessionOriginRevocation,
    SessionRecord, SessionRevocation, SessionScopeAssignment, SessionStore, SessionTouchInterval,
    SessionTouchOutcome, SessionValueHash, StoreError, TokenStore,
};
use fandhe_auth_db_tests::contract::{
    self,
    session::{SessionExpirySeed, SessionValueHashSource},
    token::agent_reuse::{
        AgentLineageSeed, AgentReuseEffects, AgentReuseReadBack,
        injection::{AgentReuseInjection, AgentReuseInterrupted},
    },
    token::session_validity::SessionOwnedRefreshSeed,
    token::{
        RefreshInterruptedRotate, RefreshReuseEffects, RefreshReuseReadBack, RefreshSeed,
        RotateInjection,
    },
};
use fandhe_auth_db_tests::runner::run_cases;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::future::Future;

/// 孤児規則のための包み。準備は参照実装の固有の登録へ、回転は契約の操作へ委譲する。
struct Store {
    inner: PgTokenStore,
    revocation: PgRevocationStore,
    sessions: PgSessionStore,
    pool: PgPool,
}

impl Store {
    fn new(pool: &PgPool) -> Self {
        Self {
            inner: PgTokenStore::new(pool.clone()),
            revocation: PgRevocationStore::new(pool.clone()),
            sessions: PgSessionStore::new(pool.clone()),
            pool: pool.clone(),
        }
    }
}

impl fandhe_auth_db_tests::contract::session::SessionRecoveryScopeSeed for Store {
    async fn seed_recovery_scope(&self, session: &SessionId) -> Result<(), StoreError> {
        common::recovery_scope::seed_recovery_scope(&self.pool, session).await
    }
}

impl SessionExpirySeed for Store {
    fn seed_session_with_expiry(
        &self,
        id: &SessionId,
        created_at_ms: i64,
        auth_time_ms: i64,
        expires_at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (id, c, a, e) = (id.clone(), created_at_ms, auth_time_ms, expires_at_ms);
        let sessions = &self.sessions;
        async move {
            sessions.seed_session(&id, c, a, e).await?;
            // 回転は通常のスコープを条件にする（LIFE-29）。
            let scope = SessionScopeAssignment::standard(id, c);
            sessions
                .assign_session_scope(Recorded::new(scope, ChangeKind::Issuance))
                .await
        }
    }
}

impl SessionOwnedRefreshSeed for Store {
    fn seed_session_refresh(
        &self,
        session: &SessionId,
        first: &NewRefresh,
        client: &fandhe_auth_core::db_contract::AuthCodeClientId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.revocation.seed_session_lineage(session, first, client)
    }
}

impl SessionValueHashSource for Store {
    fn session_value_hash(&self, presented: &PresentedSession) -> SessionValueHash {
        // SECR-16: expose はハッシュ化の直前だけ。参照実装の認証が引ける形（値の SHA-256）。
        let digest = ring::digest::digest(
            &ring::digest::SHA256,
            presented.secret().expose().as_bytes(),
        );
        let mut out = [0u8; 32];
        out.copy_from_slice(digest.as_ref());
        SessionValueHash::new(out)
    }
}

/// 参照実装へ委譲する。
impl SessionStore for Store {
    fn insert_session(
        &self,
        record: Recorded<SessionRecord>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.sessions.insert_session(record)
    }
    fn authenticate_session(
        &self,
        presented: &fandhe_auth_core::db_contract::PresentedSession,
        now_ms: i64,
    ) -> impl Future<
        Output = Result<Option<fandhe_auth_core::db_contract::AuthenticatedSession>, StoreError>,
    > + Send {
        self.sessions.authenticate_session(presented, now_ms)
    }
    fn list_principal_sessions(
        &self,
        principal: &PrincipalId,
        current: Option<&SessionId>,
        now_ms: i64,
    ) -> impl Future<
        Output = Result<Vec<fandhe_auth_core::db_contract::PrincipalSessionSummary>, StoreError>,
    > + Send {
        self.sessions
            .list_principal_sessions(principal, current, now_ms)
    }
    fn touch_session(
        &self,
        id: &SessionId,
        now_ms: i64,
        interval: SessionTouchInterval,
    ) -> impl Future<Output = Result<SessionTouchOutcome, StoreError>> + Send {
        self.sessions.touch_session(id, now_ms, interval)
    }
    fn revoke_session(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.sessions.revoke_session(revocation)
    }
    fn revoke_sessions_by_connection(
        &self,
        revocation: Recorded<SessionOriginRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.sessions.revoke_sessions_by_connection(revocation)
    }
    fn record_session_reauthentication(
        &self,
        reauthentication: Recorded<fandhe_auth_core::db_contract::SessionReauthentication>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.sessions
            .record_session_reauthentication(reauthentication)
    }
    fn session_authentication(
        &self,
        id: &SessionId,
        now_ms: i64,
    ) -> impl Future<
        Output = Result<Option<fandhe_auth_core::db_contract::SessionAuthentication>, StoreError>,
    > + Send {
        self.sessions.session_authentication(id, now_ms)
    }
    fn assign_session_scope(
        &self,
        assignment: Recorded<fandhe_auth_core::db_contract::SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.sessions.assign_session_scope(assignment)
    }
}

impl AgentLineageSeed for Store {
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
        client: &fandhe_auth_core::db_contract::AuthCodeClientId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.revocation
            .seed_agent_lineage(registration, first, client)
    }

    async fn revoke_lineage_only(&self, jti: &RefreshJti, at_ms: i64) -> Result<(), StoreError> {
        let n = sqlx::query(concat!(
            "UPDATE refresh_lineages SET revoked_at_ms = $2 WHERE lineage_id IN ",
            "(SELECT lineage_id FROM refresh_tokens WHERE jti = $1) AND revoked_at_ms IS NULL"
        ))
        .bind(jti.as_bytes().to_vec())
        .bind(at_ms)
        .execute(&self.pool)
        .await
        .map_err(|_| StoreError::Unknown)?
        .rows_affected();
        if n == 1 {
            Ok(())
        } else {
            Err(StoreError::Unknown)
        }
    }
}

/// 契約の操作と同じ関数を通り、文の写しを作らない。網羅の `match` で、足した注入点の取りこぼしを型で見つける。
impl AgentReuseInterrupted for Store {
    fn rotate_refresh_reuse_interrupted(
        &self,
        rotation: Recorded<RefreshRotation>,
        at: AgentReuseInjection,
    ) -> impl Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send {
        let fault = match at {
            AgentReuseInjection::AfterLineageRevoke => ReuseFault::AfterRevokeLineage,
            AgentReuseInjection::AfterJtiRecords => ReuseFault::AfterRevocationRecords,
            AgentReuseInjection::AfterLineageNotice => ReuseFault::AfterNotice,
            AgentReuseInjection::AfterRegistrationRevoke => ReuseFault::AfterRegistrationRevoke,
            AgentReuseInjection::AfterSiblingLineages => ReuseFault::AfterSiblingLineages,
            AgentReuseInjection::AfterSiblingRecords => ReuseFault::AfterSiblingRecords,
            AgentReuseInjection::AfterChangeRecord => ReuseFault::AfterChangeRecord,
            AgentReuseInjection::AfterRegistrationNotice => ReuseFault::AfterRegistrationNotice,
            AgentReuseInjection::BeforeCommit => ReuseFault::BeforeCommit,
        };
        self.inner.rotate_refresh_reuse_interrupted(rotation, fault)
    }
}

/// 読み返し（試験専用）。`$n` 束縛だけ。誤りは `Unknown` に畳む（AUDB-5）。
impl AgentReuseReadBack for Store {
    async fn agent_reuse_effects(
        &self,
        registration: &AgentRegistrationId,
        jtis: &[RefreshJti],
        now_ms: i64,
    ) -> Result<AgentReuseEffects, StoreError> {
        let ids: Vec<Vec<u8>> = jtis.iter().map(|j| j.as_bytes().to_vec()).collect();
        let reg = registration.as_bytes().to_vec();
        let n = |sql: &'static str, arg: Vec<u8>| {
            let pool = self.pool.clone();
            async move {
                let c: i64 = sqlx::query_scalar(sql)
                    .bind(arg)
                    .fetch_one(&pool)
                    .await
                    .map_err(|_| StoreError::Unknown)?;
                usize::try_from(c).map_err(|_| StoreError::Unknown)
            }
        };
        let revoked = n(
            "SELECT count(*) FROM agent_registrations WHERE registration_id = $1 AND revoked_at_ms IS NOT NULL",
            reg.clone(),
        )
        .await?;
        let reg_notices = n(
            "SELECT count(*) FROM revocation_notice_targets WHERE agent_registration_id = $1",
            reg,
        )
        .await?;
        let active: i64 = sqlx::query_scalar(concat!(
            "SELECT count(*) FROM refresh_tokens t ",
            "JOIN refresh_lineages l ON l.lineage_id = t.lineage_id ",
            "WHERE t.jti = ANY($1) AND t.consumed_at_ms IS NULL ",
            "AND l.revoked_at_ms IS NULL AND $2 < t.expires_at_ms"
        ))
        .bind(&ids)
        .bind(now_ms)
        .fetch_one(&self.pool)
        .await
        .map_err(|_| StoreError::Unknown)?;
        let lineage_notices: i64 = sqlx::query_scalar(concat!(
            "SELECT count(DISTINCT n.lineage_id) FROM refresh_lineage_notice_targets n ",
            "JOIN refresh_tokens t ON t.lineage_id = n.lineage_id WHERE t.jti = ANY($1)"
        ))
        .bind(&ids)
        .fetch_one(&self.pool)
        .await
        .map_err(|_| StoreError::Unknown)?;
        Ok(AgentReuseEffects {
            registration_revoked: revoked == 1,
            active: usize::try_from(active).map_err(|_| StoreError::Unknown)?,
            registration_notices: reg_notices,
            lineage_notices: usize::try_from(lineage_notices).map_err(|_| StoreError::Unknown)?,
        })
    }
}

impl TokenStore for Store {
    fn rotate_refresh(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> impl Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send {
        self.inner.rotate_refresh(rotation)
    }

    fn revoke_refresh_lineage(
        &self,
        revocation: Recorded<fandhe_auth_core::db_contract::RefreshLineageRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.revoke_refresh_lineage(revocation)
    }
}

impl RefreshInterruptedRotate for Store {
    fn rotate_refresh_interrupted(
        &self,
        rotation: Recorded<RefreshRotation>,
        at: RotateInjection,
    ) -> impl Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send {
        let fault = match at {
            RotateInjection::AfterConsume => RefreshFault::AfterConsume,
            RotateInjection::AfterIssue => RefreshFault::AfterIssue,
            RotateInjection::BeforeCommit => RefreshFault::BeforeCommit,
        };
        self.inner.rotate_refresh_interrupted(rotation, fault)
    }
}

/// 読み返し（試験専用）。`$n` 束縛だけで、時刻は引数で渡す（AUDB-16）。誤りは `Unknown` に畳む（AUDB-5）。
impl RefreshReuseReadBack for Store {
    async fn count_refresh_effects(
        &self,
        jtis: &[RefreshJti],
        now_ms: i64,
    ) -> Result<RefreshReuseEffects, StoreError> {
        let ids: Vec<Vec<u8>> = jtis.iter().map(|j| j.as_bytes().to_vec()).collect();
        let count = |sql: &'static str, with_now: bool| {
            let ids = ids.clone();
            let pool = self.pool.clone();
            async move {
                let mut q = sqlx::query_scalar::<_, i64>(sql).bind(ids);
                if with_now {
                    q = q.bind(now_ms);
                }
                let c = q.fetch_one(&pool).await.map_err(|_| StoreError::Unknown)?;
                usize::try_from(c).map_err(|_| StoreError::Unknown)
            }
        };
        Ok(RefreshReuseEffects {
            stored: count(
                "SELECT count(*) FROM refresh_tokens WHERE jti = ANY($1)",
                false,
            )
            .await?,
            active: count(
                concat!(
                    "SELECT count(*) FROM refresh_tokens t ",
                    "JOIN refresh_lineages l ON l.lineage_id = t.lineage_id ",
                    "WHERE t.jti = ANY($1) AND t.consumed_at_ms IS NULL ",
                    "AND l.revoked_at_ms IS NULL AND $2 < t.expires_at_ms"
                ),
                true,
            )
            .await?,
            revoked_records: count(
                concat!(
                    "SELECT count(DISTINCT jti) FROM refresh_change_records ",
                    "WHERE kind = 'revocation' AND jti = ANY($1)"
                ),
                false,
            )
            .await?,
        })
    }
}

impl RefreshSeed for Store {
    fn seed_refresh(
        &self,
        first: &NewRefresh,
        client: &fandhe_auth_core::db_contract::AuthCodeClientId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.seed_refresh(first, client)
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn rotation_contract_cases_pass() {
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
        .max_connections(2)
        .connect_with(opts)
        .await
        .expect("connect");
    install_token_schema(&pool).await.expect("schema");

    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &contract::token::rotation_cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (2, 0));

    // 失敗の注入（3 点×100 回）と 5 回の連鎖（TASK-594 3/6）。
    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &contract::token::injection_cases(),
    )
    .await;
    assert_eq!((report.executed(), report.failed()), (2, 0));

    // 再利用の検知（TASK-594 5/6。AUDB-18）。
    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &contract::token::reuse_cases(),
    )
    .await;
    assert_eq!((report.executed(), report.failed()), (1, 0));

    // 発行先のクライアントだけが回転・失効できる（TASK-286。OPRV-53）。
    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &contract::token::client_binding::client_binding_cases(),
    )
    .await;
    assert_eq!(
        (report.executed(), report.failed()),
        (4, 0),
        "{:?}",
        report.outcomes()
    );
    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &contract::token::client_binding::client_binding_agent_cases(),
    )
    .await;
    assert_eq!(
        (report.executed(), report.failed()),
        (1, 0),
        "{:?}",
        report.outcomes()
    );

    // 再利用で登録も同じ単位で失効する（TASK-622 2/6。AUDB-55）。
    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &contract::token::agent_reuse::agent_reuse_cases(),
    )
    .await;
    assert_eq!((report.executed(), report.failed()), (5, 0));

    // 再利用の全段の失敗の注入（TASK-622 4/6。AUDB-55）。
    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &contract::token::agent_reuse::injection::agent_reuse_injection_cases(),
    )
    .await;
    assert_eq!(
        (report.executed(), report.failed()),
        (1, 0),
        "{:?}",
        report.outcomes()
    );

    // 系列 1 本の失効（TASK-609 4/8。AUDB-48）。
    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &contract::token::lineage_revocation_cases(),
    )
    .await;
    assert_eq!(
        (report.executed(), report.failed()),
        (1, 0),
        "{:?}",
        report.outcomes()
    );
    contract::grant_suite::assert_table_matches(
        "token::lineage_revocation_cases",
        report.outcomes().iter().map(|o| o.id()).collect(),
    );

    // 失効・期限切れのセッションの回転の拒否（TASK-609 7/8。AUDB-48）。
    // 失効したセッション数の増分が 100（ケース [0] の試行数）であることも、同じ DB を他の表と共有するので前後の差で見る。
    let revoked_sessions = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM auth_sessions WHERE revoked_at_ms IS NOT NULL",
        )
        .fetch_one(&pool)
        .await
        .expect("count")
    };
    let before = revoked_sessions().await;
    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &contract::token::session_validity::session_validity_cases(),
    )
    .await;
    assert_eq!((report.executed(), report.failed()), (2, 0));
    contract::grant_suite::assert_table_matches(
        "token::session_validity::session_validity_cases",
        report.outcomes().iter().map(|o| o.id()).collect(),
    );
    assert_eq!(revoked_sessions().await - before, 100);

    // 回転と持ち主のセッションの無操作の期限（TASK-224 4/8。SESS-19）。
    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &contract::token::session_idle::session_idle_rotation_cases(),
    )
    .await;
    assert_eq!(
        (report.executed(), report.failed()),
        (13, 0),
        "{:?}",
        report.outcomes()
    );

    pool.close().await;
    running.stop().expect("stops");
}

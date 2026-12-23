//! 失効と延長の競合の契約ケースを PostgreSQL 参照実装に流す（TASK-598 3/4。ADB-12・AUDB-21）。Docker が要るので `#[ignore]`。
//! 参照実装での合格で、組込み先の実装の合格・`AUDB-21` の確定の範囲の拡大に数えない（ACPT-7）。
//! 契約ケースは戻り値だけを見る。行数の確認はここだけが持つ。

mod common;
use common::rand_secret;

use fandhe_auth_adapter_pg::{
    PgRevocationStore, PgSessionStore, SessionRotationFault, install_revocation_schema,
    install_session_schema,
};
use fandhe_auth_core::db_contract::{
    NewRefresh, PresentedSession, Recorded, RefreshJti, Rejection, SessionId,
    SessionOriginRevocation, SessionRecord, SessionRevocation, SessionStore, SessionValueHash,
    StoreError,
};
use fandhe_auth_db_tests::contract::{
    self,
    session::{
        SessionExpirySeed, SessionInterruptedRotate, SessionIssuanceReadBack, SessionLineageSeed,
        SessionNoticeTargetSeed, SessionPausedTouch, SessionPresentedSeed,
        SessionRevocationEffects, SessionRevocationReadBack, SessionRotateInjection,
        SessionValueHashSource, TouchPause,
    },
};
use fandhe_auth_db_tests::runner::run_cases;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::future::Future;

/// 孤児規則のための包み。準備と延長・失効は参照実装へ委譲する。
/// 止められる延長は「判定の SELECT、合図、参照実装と同じ条件付き UPDATE」を別々の文で行う（トランザクションで包まない）。
struct Store {
    inner: PgSessionStore,
    pool: PgPool,
}

impl Store {
    fn new(pool: &PgPool) -> Self {
        Self {
            inner: PgSessionStore::new(pool.clone()),
            pool: pool.clone(),
        }
    }
}

const LIVE: &str = "SELECT 1 FROM auth_sessions \
    WHERE session_id_sha256 = $1 AND revoked_at_ms IS NULL AND $2 < expires_at_ms";

fn sha256(bytes: &[u8]) -> Vec<u8> {
    // SECR-23: 平文は DB へ送らず、SHA-256 だけを送る。
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .to_vec()
}

const LINEAGE_REVOKED: &str = "SELECT l.revoked_at_ms IS NOT NULL FROM refresh_lineages l \
    JOIN refresh_lineage_owners o ON o.lineage_id = l.lineage_id \
    JOIN auth_sessions s ON s.row_id = o.session_row_id WHERE s.session_id_sha256 = $1";
const RECORDS_AT: &str = "SELECT \
    (SELECT count(*) FROM revocation_change_records WHERE kind = 'revocation' AND at_ms = $1) \
    + (SELECT count(*) FROM session_change_records WHERE kind = 'revocation' AND at_ms = $1)";
const ISSUED_AT: &str = "SELECT \
    (SELECT count(*) FROM revocation_change_records WHERE kind = 'issuance' AND at_ms = $1) \
    + (SELECT count(*) FROM session_change_records WHERE kind = 'issuance' AND at_ms = $1)";
const NOTICES_FOR: &str = "SELECT count(*) FROM revocation_notice_targets t \
    JOIN auth_sessions s ON s.row_id = t.session_row_id WHERE s.session_id_sha256 = ANY($1::bytea[])";
const REVOKED_AT: &str = "SELECT revoked_at_ms FROM auth_sessions WHERE session_id_sha256 = $1";

impl SessionExpirySeed for Store {
    fn seed_session_with_expiry(
        &self,
        id: &SessionId,
        created_at_ms: i64,
        auth_time_ms: i64,
        expires_at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let inner = &self.inner;
        let (id, c, a, e) = (id.clone(), created_at_ms, auth_time_ms, expires_at_ms);
        async move { inner.seed_session(&id, c, a, e).await }
    }
}

impl SessionPresentedSeed for Store {
    fn seed_presented_session(
        &self,
        presented: &fandhe_auth_core::db_contract::PresentedSession,
        principal: &fandhe_auth_core::db_contract::PrincipalId,
        created_at_ms: i64,
        auth_time_ms: i64,
        expires_at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let id = self.inner.session_id_for_presented(presented);
        let principal = principal.clone();
        let inner = &self.inner;
        let owners = PgRevocationStore::new(self.pool.clone());
        async move {
            inner
                .seed_session(&id, created_at_ms, auth_time_ms, expires_at_ms)
                .await?;
            owners.seed_principal(&principal).await?;
            owners.seed_session_principal(&id, &principal).await
        }
    }
}

impl SessionValueHashSource for Store {
    fn session_value_hash(
        &self,
        presented: &fandhe_auth_core::db_contract::PresentedSession,
    ) -> SessionValueHash {
        // SECR-16: expose はハッシュ化の直前だけ。参照実装の `authenticate_session` が引ける形（値の SHA-256）。
        let digest = ring::digest::digest(
            &ring::digest::SHA256,
            presented.secret().expose().as_bytes(),
        );
        let mut out = [0u8; 32];
        out.copy_from_slice(digest.as_ref());
        SessionValueHash::new(out)
    }
}

impl SessionStore for Store {
    fn insert_session(
        &self,
        record: Recorded<SessionRecord>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.insert_session(record)
    }
    fn rotate_session_with_notice(
        &self,
        presented: &PresentedSession,
        record: Recorded<SessionRecord>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.rotate_session_with_notice(presented, record)
    }
    fn authenticate_session(
        &self,
        presented: &fandhe_auth_core::db_contract::PresentedSession,
        now_ms: i64,
    ) -> impl std::future::Future<
        Output = Result<
            Option<fandhe_auth_core::db_contract::AuthenticatedSession>,
            fandhe_auth_core::db_contract::StoreError,
        >,
    > + Send {
        self.inner.authenticate_session(presented, now_ms)
    }
    fn list_principal_sessions(
        &self,
        principal: &fandhe_auth_core::db_contract::PrincipalId,
        current: Option<&SessionId>,
        now_ms: i64,
    ) -> impl Future<
        Output = Result<Vec<fandhe_auth_core::db_contract::PrincipalSessionSummary>, StoreError>,
    > + Send {
        self.inner
            .list_principal_sessions(principal, current, now_ms)
    }
    fn touch_session(
        &self,
        id: &SessionId,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.touch_session(id, now_ms)
    }

    fn revoke_session(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.revoke_session(revocation)
    }

    fn revoke_sessions_by_connection(
        &self,
        revocation: Recorded<SessionOriginRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.revoke_sessions_by_connection(revocation)
    }

    fn record_session_reauthentication(
        &self,
        reauthentication: Recorded<fandhe_auth_core::db_contract::SessionReauthentication>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.record_session_reauthentication(reauthentication)
    }

    fn session_authentication(
        &self,
        id: &SessionId,
        now_ms: i64,
    ) -> impl Future<
        Output = Result<Option<fandhe_auth_core::db_contract::SessionAuthentication>, StoreError>,
    > + Send {
        self.inner.session_authentication(id, now_ms)
    }

    fn assign_session_scope(
        &self,
        assignment: Recorded<fandhe_auth_core::db_contract::SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.assign_session_scope(assignment)
    }
}

impl SessionInterruptedRotate for Store {
    fn rotate_session_with_notice_interrupted(
        &self,
        presented: &PresentedSession,
        record: Recorded<SessionRecord>,
        at: SessionRotateInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let at = match at {
            SessionRotateInjection::AfterRevoke => SessionRotationFault::AfterRevoke,
            SessionRotateInjection::AfterNotice => SessionRotationFault::AfterNotice,
            SessionRotateInjection::AfterSave => SessionRotationFault::AfterSave,
        };
        self.inner
            .rotate_session_with_notice_interrupted(presented, record, at)
    }
}

impl SessionNoticeTargetSeed for Store {
    fn seed_notice_target(
        &self,
        session: &SessionId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let owners = PgRevocationStore::new(self.pool.clone());
        let session = session.clone();
        async move { owners.seed_session_client(&session, b"client-a").await }
    }
}

/// 系列の準備と読み出し。系列はセッションの失効から導かず、系列の行の印を読む。
impl SessionLineageSeed for Store {
    fn seed_lineage_credential(
        &self,
        session: &SessionId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let owners = PgRevocationStore::new(self.pool.clone());
        let session = session.clone();
        async move {
            let jti = RefreshJti::new(rand_secret().into_bytes()).ok_or(StoreError::Unknown)?;
            let first = NewRefresh::new(jti, SecretString::new(rand_secret()), 1_000_000_000)
                .ok_or(StoreError::Unknown)?;
            owners.seed_session_lineage(&session, &first).await
        }
    }

    fn lineage_credential_revoked(
        &self,
        session: &SessionId,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        let hash = sha256(session.expose().as_bytes());
        async move {
            let rows: Vec<bool> = sqlx::query_scalar(LINEAGE_REVOKED)
                .bind(hash)
                .fetch_all(&self.pool)
                .await
                .map_err(|_| StoreError::Unknown)?;
            match rows.as_slice() {
                [revoked] => Ok(*revoked),
                _ => Err(StoreError::Unknown),
            }
        }
    }
}

/// 失効の記録は両方の表を数える（二重の記録を見逃さない）。
impl SessionRevocationReadBack for Store {
    fn revocation_effects(
        &self,
        sessions: &[SessionId],
        at_ms: i64,
    ) -> impl Future<Output = Result<SessionRevocationEffects, StoreError>> + Send {
        let hashes: Vec<Vec<u8>> = sessions
            .iter()
            .map(|s| sha256(s.expose().as_bytes()))
            .collect();
        async move {
            let records: i64 = sqlx::query_scalar(RECORDS_AT)
                .bind(at_ms)
                .fetch_one(&self.pool)
                .await
                .map_err(|_| StoreError::Unknown)?;
            let notices: i64 = sqlx::query_scalar(NOTICES_FOR)
                .bind(&hashes)
                .fetch_one(&self.pool)
                .await
                .map_err(|_| StoreError::Unknown)?;
            let mut revoked_at = Vec::with_capacity(hashes.len());
            for hash in &hashes {
                let at: Option<i64> = sqlx::query_scalar(REVOKED_AT)
                    .bind(hash)
                    .fetch_one(&self.pool)
                    .await
                    .map_err(|_| StoreError::Unknown)?;
                revoked_at.push(at);
            }
            Ok(SessionRevocationEffects {
                records: usize::try_from(records).map_err(|_| StoreError::Unknown)?,
                notices: usize::try_from(notices).map_err(|_| StoreError::Unknown)?,
                revoked_at,
            })
        }
    }
}

/// 発行の記録も両方の表を数える。
impl SessionIssuanceReadBack for Store {
    async fn issuance_records(&self, at_ms: i64) -> Result<usize, StoreError> {
        let n: i64 = sqlx::query_scalar(ISSUED_AT)
            .bind(at_ms)
            .fetch_one(&self.pool)
            .await
            .map_err(|_| StoreError::Unknown)?;
        usize::try_from(n).map_err(|_| StoreError::Unknown)
    }
}

impl SessionPausedTouch for Store {
    fn touch_session_paused(
        &self,
        id: &SessionId,
        now_ms: i64,
        pause: &TouchPause,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        // SECR-23: 平文は DB へ送らず、SHA-256 だけを送る。
        let hash = ring::digest::digest(&ring::digest::SHA256, id.expose().as_bytes())
            .as_ref()
            .to_vec();
        let id = id.clone();
        async move {
            let live = sqlx::query(LIVE)
                .bind(&hash)
                .bind(now_ms)
                .fetch_optional(&self.pool)
                .await
                .map_err(|_| StoreError::Unknown)?
                .is_some();
            pause.arrive();
            pause.released().await;
            if !live {
                return Err(StoreError::Rejected(Rejection::Expired));
            }
            self.inner.touch_session(&id, now_ms).await
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn revocation_wins_over_touch() {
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
    // 延長 8 本と失効 1 本が複数の接続から同時に出るよう、接続数に余裕を持たせる。
    let pool = PgPoolOptions::new()
        .max_connections(16)
        .connect_with(opts)
        .await
        .expect("connect");
    install_session_schema(&pool).await.expect("schema");

    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &contract::session::revocation_race_cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (3, 0));

    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_sessions")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(total, 300);
    let live: i64 =
        sqlx::query_scalar("SELECT count(*) FROM auth_sessions WHERE revoked_at_ms IS NULL")
            .fetch_one(&pool)
            .await
            .expect("live count");
    assert_eq!(live, 0);
    let records: i64 = sqlx::query_scalar("SELECT count(*) FROM session_change_records")
        .fetch_one(&pool)
        .await
        .expect("records");
    assert_eq!(records, 300);

    pool.close().await;
    running.stop().expect("stops");
}

/// 再認証・スコープの契約ケース（AUDB-49）を流す。参照実装での合格で、組込み先の合格に数えない（ACPT-7）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn reauthentication_cases_pass_on_reference_impl() {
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
        .max_connections(64)
        .connect_with(opts)
        .await
        .expect("connect");
    install_session_schema(&pool).await.expect("schema");

    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &contract::session::reauthentication_cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (4, 0));

    pool.close().await;
    running.stop().expect("stops");
}

/// 失効したセッションの値の認証の契約ケース（AUDB-59・AUDB-21。TASK-625 4/6）を流す。
/// 参照実装での合格で、組込み先の合格・AUDB-59 の確定に数えない（ACPT-7）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn revoked_authentication_cases_pass_on_reference_impl() {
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
        .max_connections(16)
        .connect_with(opts)
        .await
        .expect("connect");
    install_session_schema(&pool).await.expect("schema");
    install_revocation_schema(&pool).await.expect("schema");

    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &contract::session::revoked_authentication_cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (3, 0));

    // 失効の後に未失効で残るのは、[2] の未失効の 1 件と期限の境界の 1 件だけ（試行ごと。[0]・[1] は 0 件）。
    let live: i64 =
        sqlx::query_scalar("SELECT count(*) FROM auth_sessions WHERE revoked_at_ms IS NULL")
            .fetch_one(&pool)
            .await
            .expect("live count");
    assert_eq!(live, 200);

    pool.close().await;
    running.stop().expect("stops");
}

/// 4 つの時刻の契約ケース（SESS-13。TASK-213 6/8）を流す。参照実装の合格で、組込み先の合格に数えない（ACPT-7）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn session_times_cases_pass_on_reference_impl() {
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
    install_session_schema(&pool).await.expect("schema");
    install_revocation_schema(&pool).await.expect("schema");

    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &contract::session::session_times_cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (2, 0));

    pool.close().await;
    running.stop().expect("stops");
}

/// 入れ替えの契約ケース（SESS-10・AUDB-2。TASK-218）を流す。参照実装の合格で、組込み先の合格・確定に数えない（ACPT-7）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn session_rotation_cases_pass_on_reference_impl() {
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
        .max_connections(16)
        .connect_with(opts)
        .await
        .expect("connect");
    install_revocation_schema(&pool).await.expect("schema");

    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &contract::session::session_rotation_cases(),
    )
    .await;
    let failures: Vec<_> = report
        .outcomes
        .iter()
        .filter_map(|o| o.failure.clone())
        .collect();
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (5, 0), "{failures:?}");

    pool.close().await;
    running.stop().expect("stops");
}

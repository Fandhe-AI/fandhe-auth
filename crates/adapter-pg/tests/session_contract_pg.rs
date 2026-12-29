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
    AgentRegistrationRevocation, ChangeKind, CredentialRevocation, LeasedOutboxNotice, NewRefresh,
    OutboxEntryId, OutboxSenderId, OwnSessionRevocation, OwnSessionRevoked, PresentedSession,
    PrincipalId, PrincipalRevocation, PrincipalSessionsRevocation, Recorded, RefreshJti, Rejection,
    RevocationStore, SessionId, SessionLineageId, SessionOriginRevocation, SessionRecord,
    SessionRenewal, SessionRevocation, SessionStore, SessionTouchInterval, SessionTouchOutcome,
    SessionValueHash, StoreError,
};
use fandhe_auth_db_tests::contract::{
    self,
    acting_change::{InterleavedOperation, InterleavedOutcome},
    session::{
        OwnRevocationInterleavedChange, SessionExpirySeed, SessionInterruptedRotate,
        SessionIssuanceReadBack, SessionLineageSeed, SessionNoticeTargetSeed, SessionPausedTouch,
        SessionPresentedSeed, SessionReauthRecordReadBack, SessionRecordFailure,
        SessionRevocationEffects, SessionRevocationReadBack, SessionRotateInjection,
        SessionStateReadBack, SessionStateSnapshot, SessionValueHashSource, TabDelay, TabOutcome,
        TabRaceConfig, TouchPause,
    },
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

/// 孤児規則のための包み。準備と延長・失効は参照実装へ委譲する。
/// 止められる延長は「判定の SELECT、合図、参照実装と同じ条件付き UPDATE」を別々の文で行う（トランザクションで包まない）。
struct Store {
    inner: PgSessionStore,
    revocation: PgRevocationStore,
    pool: PgPool,
}

impl Store {
    fn new(pool: &PgPool) -> Self {
        Self {
            inner: PgSessionStore::new(pool.clone()),
            revocation: PgRevocationStore::new(pool.clone()),
            pool: pool.clone(),
        }
    }
}

// 記録の表への挿入だけを拒む罠。表全体に効くので、ケースは逐次で流す。文は固定の文字列だけ。
// 順序は巻き戻らないので、罠が働いた回数を数えられる。
const FAIL_SEQUENCE: &str = "CREATE SEQUENCE IF NOT EXISTS fail_record_hits";
const FAIL_FUNCTION: &str = "CREATE OR REPLACE FUNCTION fail_record() RETURNS trigger \
    LANGUAGE plpgsql AS $$ BEGIN PERFORM nextval('fail_record_hits'); \
    RAISE EXCEPTION 'blocked'; END $$";
const FAIL_HITS: &str =
    "SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM fail_record_hits";
const FAIL_TRIGGER: &str = "CREATE TRIGGER fail_record BEFORE INSERT ON session_change_records \
    FOR EACH ROW EXECUTE FUNCTION fail_record()";
const DROP_TRIGGER: &str = "DROP TRIGGER fail_record ON session_change_records";

impl Store {
    async fn failing_record_hits(&self) -> i64 {
        sqlx::query_scalar(FAIL_HITS)
            .fetch_one(&self.pool)
            .await
            .expect("read trap hits")
    }

    /// 記録の保存が失敗する状態で `op` を流し、成否によらず罠を外す。
    /// 罠を置けない・`op` が罠に届かないときは、何も確かめていないので試験を止める。
    async fn with_failing_record(
        &self,
        op: impl Future<Output = Result<(), StoreError>>,
    ) -> Result<(), StoreError> {
        for sql in [FAIL_SEQUENCE, FAIL_FUNCTION, FAIL_TRIGGER] {
            sqlx::query(sql)
                .execute(&self.pool)
                .await
                .expect("install trap");
        }
        let before = self.failing_record_hits().await;
        let out = op.await;
        // 外せなければ後続が全部壊れるので、試験を止める。
        sqlx::query(DROP_TRIGGER)
            .execute(&self.pool)
            .await
            .expect("drop trigger");
        assert!(
            self.failing_record_hits().await > before,
            "trap not reached"
        );
        out
    }
}

impl OwnRevocationInterleavedChange for Store {
    async fn revoke_own_session_with_interleaved_change<'a>(
        &'a self,
        revocation: Recorded<OwnSessionRevocation>,
        change: InterleavedOperation<'a>,
    ) -> Result<InterleavedOutcome<OwnSessionRevoked>, StoreError> {
        let write = self.revocation.revoke_own_session_with_notice(revocation);
        common::acting_change::drive(&self.pool, change, write).await
    }
}

impl SessionRecordFailure for Store {
    fn insert_session_failing_record(
        &self,
        record: Recorded<SessionRecord>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.with_failing_record(self.inner.insert_session(record))
    }

    fn assign_session_scope_failing_record(
        &self,
        assignment: Recorded<fandhe_auth_core::db_contract::SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.with_failing_record(self.inner.assign_session_scope(assignment))
    }
}

const LIVE: &str = "SELECT 1 FROM auth_sessions \
    WHERE session_id_sha256 = $1 AND revoked_at_ms IS NULL AND $2 < expires_at_ms \
    AND $2 < last_active_at_ms + idle_timeout_ms";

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
const REAUTHENTICATED_AT: &str =
    "SELECT count(*) FROM session_change_records WHERE kind = 'reauthentication' AND at_ms = $1";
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

impl fandhe_auth_db_tests::contract::session::SessionRecoveryScopeSeed for Store {
    async fn seed_recovery_scope(&self, session: &SessionId) -> Result<(), StoreError> {
        common::recovery_scope::seed_recovery_scope(&self.pool, session).await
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
    fn renew_session_value(
        &self,
        presented: &PresentedSession,
        renewal: Recorded<SessionRenewal>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.renew_session_value(presented, renewal)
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
        interval: SessionTouchInterval,
    ) -> impl Future<Output = Result<SessionTouchOutcome, StoreError>> + Send {
        self.inner.touch_session(id, now_ms, interval)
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

impl RevocationStore for Store {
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

    fn revoke_own_session_with_notice(
        &self,
        revocation: Recorded<OwnSessionRevocation>,
    ) -> impl Future<Output = Result<OwnSessionRevoked, StoreError>> + Send {
        self.revocation.revoke_own_session_with_notice(revocation)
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
            owners
                .seed_session_lineage(&session, &first, &client())
                .await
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

/// 本人の全ての行。`row_id` を行の印にする。
const STATES_OF_PRINCIPAL: &str = "SELECT s.row_id, s.session_lineage_id, s.created_at_ms, \
    s.auth_time_ms, s.last_active_at_ms, s.expires_at_ms, s.revoked_at_ms \
    FROM auth_sessions s JOIN session_principals p ON p.session_row_id = s.row_id \
    WHERE p.principal_id = $1";

type StateRow = (
    i64,
    Option<Vec<u8>>,
    i64,
    Option<i64>,
    i64,
    i64,
    Option<i64>,
);

impl SessionStateReadBack for Store {
    fn session_states(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<Vec<SessionStateSnapshot>, StoreError>> + Send {
        let principal = principal.as_bytes().to_vec();
        async move {
            let rows: Vec<StateRow> = sqlx::query_as(STATES_OF_PRINCIPAL)
                .bind(principal)
                .fetch_all(&self.pool)
                .await
                .map_err(|_| StoreError::Unknown)?;
            Ok(rows
                .into_iter()
                .map(|(row, lineage, created, auth, active, expires, revoked)| {
                    SessionStateSnapshot::new(
                        row.to_be_bytes().to_vec(),
                        lineage.unwrap_or_default(),
                        created,
                        auth,
                        active,
                        expires,
                        revoked,
                    )
                })
                .collect())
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

impl SessionReauthRecordReadBack for Store {
    async fn reauthentication_records(&self, at_ms: i64) -> Result<usize, StoreError> {
        let n: i64 = sqlx::query_scalar(REAUTHENTICATED_AT)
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
        interval: SessionTouchInterval,
        pause: &TouchPause,
    ) -> impl Future<Output = Result<SessionTouchOutcome, StoreError>> + Send {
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
            self.inner.touch_session(&id, now_ms, interval).await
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

/// 期限の範囲の契約ケース（SESS-18・HOST-17。TASK-223）を流す。参照実装の合格で、組込み先の合格に数えない（ACPT-7）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn session_lifetime_cases_pass_on_reference_impl() {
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
    install_session_schema(&pool).await.expect("schema");
    install_revocation_schema(&pool).await.expect("schema");

    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &contract::session::session_lifetime_cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (3, 0));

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
    assert_eq!((report.executed(), report.failed()), (3, 0));

    pool.close().await;
    running.stop().expect("stops");
}

/// 無操作の期限の契約ケース（SESS-19。TASK-224 1/8）を流す。参照実装の合格で、組込み先の合格に数えない（ACPT-7）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn session_idle_cases_pass_on_reference_impl() {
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
        &contract::session::session_idle_cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (5, 0));

    pool.close().await;
    running.stop().expect("stops");
}

/// 延長の有効の判定と間引きの契約ケース（SESS-19・SESS-20。TASK-224 3/8）を流す。参照実装の合格で、組込み先の合格に数えない（ACPT-7）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn session_touch_cases_pass_on_reference_impl() {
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
    install_session_schema(&pool).await.expect("schema");
    install_revocation_schema(&pool).await.expect("schema");

    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &contract::session::session_touch_cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (6, 0));

    pool.close().await;
    running.stop().expect("stops");
}

/// 一覧の契約ケース（SESS-37・SESS-36。TASK-231 1/8・3/8）を流す。参照実装の合格で、組込み先の合格に数えない（ACPT-7）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn session_list_cases_pass_on_reference_impl() {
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
        &contract::session::session_list_cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (5, 0));

    pool.close().await;
    running.stop().expect("stops");
}

/// 個別失効の契約ケース（SESS-29。TASK-231 5/8）を流す。参照実装の合格で、組込み先の合格・確定に数えない（ACPT-7）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn own_session_revocation_cases_pass_on_reference_impl() {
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
    install_session_schema(&pool).await.expect("schema");
    install_revocation_schema(&pool).await.expect("schema");
    common::acting_change::install_gate(&pool).await;

    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &contract::session::own_session_revocation_cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!(
        (report.executed(), report.failed()),
        (9, 0),
        "{:?}",
        report.outcomes()
    );

    pool.close().await;
    running.stop().expect("stops");
}

/// 個別失効が書くものの件数の契約ケース（SESS-29。TASK-231）を流す。参照実装の合格で、組込み先の合格・確定に数えない（ACPT-7）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn own_session_revocation_effect_cases_pass_on_reference_impl() {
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
        &contract::session::own_session_revocation_effect_cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (3, 0));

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
        .outcomes()
        .iter()
        .filter_map(|o| o.failure().map(str::to_string))
        .collect();
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (7, 0), "{failures:?}");

    pool.close().await;
    running.stop().expect("stops");
}

/// 引き継ぐ再認証の値の入れ替えの契約ケース（SESS-12。TASK-219）を流す。参照実装の合格で、組込み先の合格・確定に数えない（ACPT-7）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn session_renewal_cases_pass_on_reference_impl() {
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

    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &contract::session::session_renewal_cases(),
    )
    .await;
    let failures: Vec<_> = report
        .outcomes()
        .iter()
        .filter_map(|o| o.failure().map(str::to_string))
        .collect();
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (5, 0), "{failures:?}");

    pool.close().await;
    running.stop().expect("stops");
}

/// 値の入れ替えが失効の通知を出さない契約ケース（SESS-12。TASK-219）を流す。参照実装の合格で、組込み先の合格・確定に数えない（ACPT-7）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn session_renewal_notice_cases_pass_on_reference_impl() {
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

    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &contract::session::session_renewal_notice_cases(),
    )
    .await;
    let failures: Vec<_> = report
        .outcomes()
        .iter()
        .filter_map(|o| o.failure().map(str::to_string))
        .collect();
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (2, 0), "{failures:?}");

    pool.close().await;
    running.stop().expect("stops");
}

/// 行の鍵に結び付く記録の種別（名前順）。
const KINDS_OF_ROW: &str = "SELECT r.kind FROM session_change_records r \
    JOIN auth_sessions s ON s.row_id = r.session_row_id \
    WHERE s.session_id_sha256 = $1 ORDER BY r.kind";
const ROWS_OF_KEY: &str = "SELECT count(*) FROM auth_sessions WHERE session_id_sha256 = $1";

/// 再認証の完了の記録（TASK-219 5/8。SESS-12・AAUD-36）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn session_renewal_record_cases_pass_on_reference_impl() {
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

    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &contract::session::session_renewal_record_cases(),
    )
    .await;
    let failures: Vec<_> = report
        .outcomes()
        .iter()
        .filter_map(|o| o.failure().map(str::to_string))
        .collect();
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (2, 0), "{failures:?}");

    pool.close().await;
    running.stop().expect("stops");
}

/// 再認証の前後の行・通知・監査の件数（TASK-219 7/8。SESS-12・OPRV-25・OPRV-26）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn session_renewal_count_cases_pass_on_reference_impl() {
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

    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &contract::session::session_renewal_count_cases(),
    )
    .await;
    let failures: Vec<_> = report
        .outcomes()
        .iter()
        .filter_map(|o| o.failure().map(str::to_string))
        .collect();
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (2, 0), "{failures:?}");

    pool.close().await;
    running.stop().expect("stops");
}

/// 保存の記録と、記録の失敗の巻き戻し（HOST-11・HOST-12）。
/// 参照実装が合格しても、組込み先の合格にも行の確定にも数えない（ACPT-7）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn session_write_record_cases_pass_on_reference_impl() {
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

    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &contract::session::session_write_record_cases(),
    )
    .await;
    let failures: Vec<_> = report
        .outcomes()
        .iter()
        .filter_map(|o| o.failure().map(str::to_string))
        .collect();
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (4, 0), "{failures:?}");

    pool.close().await;
    running.stop().expect("stops");
}

struct TokioDelay;

impl TabDelay for TokioDelay {
    fn wait(&self, delay: std::time::Duration) -> impl Future<Output = ()> + Send {
        tokio::time::sleep(delay)
    }
}

const AUTH_TIME_OF_PRINCIPAL: &str = "SELECT s.auth_time_ms FROM auth_sessions s \
    JOIN session_principals p ON p.session_row_id = s.row_id WHERE p.principal_id = $1";

/// 2 つのタブの再認証の後、有効な値と行が 1 つのままで、`auth_time` が成功した側の時刻であり、
/// 無効な値のタブがログインの誘導へ送られることを判定する（SESS-16。TASK-221 2/4〜4/4）。
/// 参照実装が合格しても、組込み先の合格にも `SESS-16` の確定にも数えない（ACPT-7）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn reauthentication_tab_race_sends_invalid_tab_to_sign_in_on_reference_impl() {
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
    // 接続の確立の時間が遅れの差に混ざらないように、2 本を先に張る。
    let warm = (
        pool.acquire().await.expect("warm"),
        pool.acquire().await.expect("warm"),
    );
    drop(warm);

    let store = Store::new(&pool);
    let config = TabRaceConfig::new();
    let races = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        contract::session::race_tabs_send_invalid_to_sign_in(&store, &TokioDelay, config),
    )
    .await
    .expect("within the time limit")
    .expect("one value, confirmed auth_time and login for the invalid tab in every trial");
    assert_eq!(races.len(), 20);
    let (mut renewed, mut rejected, mut failed) = (0, 0, 0);
    for race in &races {
        let jitter = contract::session::TabJitter::for_trial(race.trial());
        for attempt in race.attempts() {
            assert_eq!(attempt.delay_ms(), jitter.delay_ms(attempt.tab()));
            match attempt.outcome() {
                TabOutcome::Renewed => renewed += 1,
                TabOutcome::Rejected => rejected += 1,
                TabOutcome::Failed => failed += 1,
            }
        }
    }
    assert_eq!((renewed, rejected, failed), (20, 20, 0));
    // 判定の読み返しとは別に、保存された `auth_time` を直接読む。
    for race in &races {
        let winner = race
            .attempts()
            .iter()
            .find(|a| a.outcome() == TabOutcome::Renewed)
            .expect("renewed tab");
        let stored: Vec<i64> = sqlx::query_scalar(AUTH_TIME_OF_PRINCIPAL)
            .bind(race.principal().as_bytes().to_vec())
            .fetch_all(&pool)
            .await
            .expect("read auth_time");
        assert_eq!(stored, [winner.at_ms()]);
    }
    // 契約の読み返しは本人に結び付いた行だけを見るので、全行も数える（1 試行 1 行）。
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_sessions")
        .fetch_one(&pool)
        .await
        .expect("count rows");
    assert_eq!(rows, 20);

    pool.close().await;
    running.stop().expect("stops");
}

/// 入れ替えに足した記録は、旧い行の一致の有無によらず新しい行に残る（AUDB-2・HOST-11）。
/// 必須の記録を欠く入れ替えは、何も変えず誤りになる（HOST-11・HOST-12）。
/// 契約の読み返しは発行と失効しか数えないので、ここで行ごとの種別を読む。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn rotation_keeps_extra_records_on_new_row() {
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

    let store = Store::new(&pool);
    let presented =
        || PresentedSession::new(SecretString::new(rand_secret())).expect("presented value");
    let record = |lineage: u8, p: &PresentedSession, at_ms: i64| {
        SessionRecord::at_login(
            SessionLineageId::new(vec![0xE7, lineage]).expect("lineage"),
            PrincipalId::new(vec![0xE7]).expect("principal"),
            store.session_value_hash(p),
            at_ms,
            1_000_000,
            fandhe_auth_core::auth_config::AuthConfig::new().session_idle_timeout(),
            at_ms,
        )
        .expect("row")
    };
    let kinds_of = async |p: &PresentedSession| -> Vec<String> {
        let id = store.inner.session_id_for_presented(p);
        sqlx::query_scalar(KINDS_OF_ROW)
            .bind(sha256(id.expose().as_bytes()))
            .fetch_all(&pool)
            .await
            .expect("kinds")
    };
    let rotation = |r: SessionRecord| {
        Recorded::new(r, ChangeKind::Issuance)
            .with_kind(ChangeKind::Revocation)
            .with_kind(ChangeKind::Link)
    };

    let (old, new) = (presented(), presented());
    store
        .insert_session(Recorded::new(record(0, &old, 1_000), ChangeKind::Issuance))
        .await
        .expect("setup");
    store
        .rotate_session_with_notice(&old, rotation(record(1, &new, 2_000)))
        .await
        .expect("rotate matched");
    assert_eq!(kinds_of(&new).await, ["issuance", "link"]);
    // 旧い行の失効の記録は別の表なので、ここに増えた種別が無いことだけを見る。
    assert_eq!(kinds_of(&old).await, ["issuance"]);
    let old_id = store.inner.session_id_for_presented(&old);
    let effects = store
        .revocation_effects(std::slice::from_ref(&old_id), 2_000)
        .await
        .expect("effects");
    assert_eq!(
        (effects.records, effects.revoked_at),
        (1, vec![Some(2_000)])
    );

    let fresh = presented();
    store
        .rotate_session_with_notice(&presented(), rotation(record(2, &fresh, 3_000)))
        .await
        .expect("rotate without match");
    assert_eq!(kinds_of(&fresh).await, ["issuance", "link"]);
    let effects = store.revocation_effects(&[], 3_000).await.expect("effects");
    assert_eq!(effects.records, 0);

    // 通知の件数が常に 0 にならないよう、旧い行に通知の宛先を置く。
    let kept = presented();
    store
        .insert_session(Recorded::new(record(3, &kept, 1_000), ChangeKind::Issuance))
        .await
        .expect("setup");
    let kept_id = store.inner.session_id_for_presented(&kept);
    store.seed_notice_target(&kept_id).await.expect("target");
    let observed = async |at_ms: i64| {
        let e = store
            .revocation_effects(std::slice::from_ref(&kept_id), at_ms)
            .await
            .expect("effects");
        (e.records, e.notices, e.revoked_at)
    };
    for (lineage, only, at_ms) in [
        (4, ChangeKind::Issuance, 4_000),
        (5, ChangeKind::Revocation, 5_000),
    ] {
        let next = presented();
        let result = store
            .rotate_session_with_notice(&kept, Recorded::new(record(lineage, &next, at_ms), only))
            .await;
        assert_eq!(result, Err(StoreError::Unknown), "{only:?}");
        let next_id = store.inner.session_id_for_presented(&next);
        let rows: i64 = sqlx::query_scalar(ROWS_OF_KEY)
            .bind(sha256(next_id.expose().as_bytes()))
            .fetch_one(&pool)
            .await
            .expect("rows");
        assert_eq!(rows, 0, "{only:?}");
        assert_eq!(observed(at_ms).await, (0, 0, vec![None]), "{only:?}");
        let live = store.authenticate_session(&kept, at_ms).await;
        assert!(matches!(live, Ok(Some(_))), "{only:?}");
    }
    // 陽性対照: 同じ旧い行は、揃った組では失効の記録と通知が 1 件ずつ増える。
    store
        .rotate_session_with_notice(&kept, rotation(record(6, &presented(), 6_000)))
        .await
        .expect("rotate kept");
    assert_eq!(observed(6_000).await, (1, 1, vec![Some(6_000)]));

    pool.close().await;
    running.stop().expect("stops");
}

//! セッションのある credential の追加（TASK-236。SESS-38・AUDB-2）を PostgreSQL 参照実装で確かめる。Docker が要るので `#[ignore]`。
//! 追加と削除の契約の表（実際の操作を挟むケースを含む）と、行を直接書き換える並行の失効・値の入れ替え、
//! 書き込みを先に始める逆順を見る。
//! 合格は組込み先の合格にも確定にも数えない（ACPT-7）。失敗の表示に提示値・ハッシュを出さない（SECR-23）。

mod common;
use common::{rand_secret, sha256};

use fandhe_auth_adapter_pg::{
    PgCredentialStore, PgEnrollmentStore, PgRevocationStore, PgSessionStore,
    install_revocation_schema, install_schema, install_session_schema,
};
use fandhe_auth_core::db_contract::{
    ActingSessionAfter, ActingSessionCondition, AgentRegistrationRevocation, AuthenticatedSession,
    ChangeKind, CredentialAddition, CredentialEnrollment, CredentialId, CredentialName,
    CredentialRevocation, CredentialStore, EnrollmentStore, LeasedOutboxNotice, NewCredential,
    OutboxEntryId, OutboxSenderId, PresentedSession, PrincipalHandle, PrincipalId,
    PrincipalRevocation, PrincipalSessionSummary, Recorded, Rejection, RevocationStore,
    SessionAuthentication, SessionId, SessionLineageId, SessionOriginRevocation,
    SessionReauthentication, SessionRecord, SessionRenewal, SessionRevocation,
    SessionScopeAssignment, SessionStore, SessionTouchInterval, SessionTouchOutcome,
    SessionValueHash, StoreError, StoredCredential,
};
use fandhe_auth_db_tests::contract::acting_change::{InterleavedOperation, InterleavedOutcome};
use fandhe_auth_db_tests::contract::credential::additional::{
    CredentialInterleavedAddition, additional_cases,
};
use fandhe_auth_db_tests::contract::credential::delete_condition::{
    CredentialInterleavedRevocation, delete_condition_cases,
};
use fandhe_auth_db_tests::contract::enrollment::EnrollmentSeed;
use fandhe_auth_db_tests::contract::session::SessionValueHashSource;
use fandhe_auth_db_tests::runner::run_cases;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig, RunningHarness};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::future::Future;
use std::num::NonZeroU32;
use std::time::Duration;

const CREATED: i64 = 1_000;
const AT: i64 = 2_000;
const EXPIRES: i64 = 100_000;

const REFUSED: Result<(), StoreError> = Err(StoreError::Rejected(Rejection::AlreadyConsumed));

/// 本人の credential の行数。
const CREDENTIAL_ROWS: &str = "SELECT count(*) FROM credentials WHERE principal_id = $1";

async fn start_database() -> (RunningHarness, PgPool) {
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
    install_schema(&pool).await.expect("schema");
    // 値の入れ替えは失効の通知と記録の表を使う。
    install_revocation_schema(&pool).await.expect("schema");
    (running, pool)
}

/// 契約の操作は参照実装へ委譲し、準備だけを足す包み。
struct Store {
    pool: PgPool,
    creds: PgCredentialStore,
    sessions: PgSessionStore,
    revocations: PgRevocationStore,
    enrollments: PgEnrollmentStore,
}

impl Store {
    fn new(pool: &PgPool) -> Self {
        Self {
            pool: pool.clone(),
            creds: PgCredentialStore::new(pool.clone()),
            sessions: PgSessionStore::new(pool.clone()),
            revocations: PgRevocationStore::new(pool.clone()),
            enrollments: PgEnrollmentStore::new(pool.clone()),
        }
    }
}

impl SessionValueHashSource for Store {
    fn session_value_hash(&self, presented: &PresentedSession) -> SessionValueHash {
        // SECR-16: expose はハッシュ化の直前だけ。
        let mut out = [0u8; 32];
        out.copy_from_slice(&sha256(presented.secret().expose()));
        SessionValueHash::new(out)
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

impl EnrollmentSeed for Store {
    fn seed_not_enrolled(
        &self,
        p: &PrincipalId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.enrollments.seed_not_enrolled(p)
    }
}

impl CredentialStore for Store {
    fn register_credential(
        &self,
        c: &NewCredential,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.creds.register_credential(c)
    }
    fn register_additional_credential(
        &self,
        a: &CredentialAddition,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.creds.register_additional_credential(a)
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

impl CredentialInterleavedAddition for Store {
    async fn register_additional_credential_with_interleaved_change<'a>(
        &'a self,
        addition: &'a CredentialAddition,
        change: InterleavedOperation<'a>,
    ) -> Result<InterleavedOutcome<()>, StoreError> {
        let write = self.creds.register_additional_credential(addition);
        common::acting_change::drive(&self.pool, change, write).await
    }
}

impl CredentialInterleavedRevocation for Store {
    async fn revoke_credential_with_interleaved_change<'a>(
        &'a self,
        revocation: Recorded<CredentialRevocation>,
        change: InterleavedOperation<'a>,
    ) -> Result<InterleavedOutcome<()>, StoreError> {
        let write = self.revocations.revoke_credential_with_notice(revocation);
        common::acting_change::drive(&self.pool, change, write).await
    }
}

impl fandhe_auth_db_tests::contract::session::SessionRecoveryScopeSeed for Store {
    async fn seed_recovery_scope(&self, session: &SessionId) -> Result<(), StoreError> {
        common::recovery_scope::seed_recovery_scope(&self.pool, session).await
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

impl SessionStore for Store {
    fn renew_session_value(
        &self,
        p: &PresentedSession,
        r: Recorded<SessionRenewal>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.sessions.renew_session_value(p, r)
    }
    fn insert_session(
        &self,
        r: Recorded<SessionRecord>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.sessions.insert_session(r)
    }
    fn authenticate_session(
        &self,
        p: &PresentedSession,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<AuthenticatedSession>, StoreError>> + Send {
        self.sessions.authenticate_session(p, now_ms)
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
        r: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.sessions.revoke_session(r)
    }
    fn rotate_session_with_notice(
        &self,
        p: &PresentedSession,
        r: Recorded<SessionRecord>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.sessions.rotate_session_with_notice(p, r)
    }
    fn revoke_sessions_by_connection(
        &self,
        r: Recorded<SessionOriginRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.sessions.revoke_sessions_by_connection(r)
    }
    fn record_session_reauthentication(
        &self,
        r: Recorded<SessionReauthentication>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.sessions.record_session_reauthentication(r)
    }
    fn session_authentication(
        &self,
        id: &SessionId,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<SessionAuthentication>, StoreError>> + Send {
        self.sessions.session_authentication(id, now_ms)
    }
    fn assign_session_scope(
        &self,
        a: Recorded<SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.sessions.assign_session_scope(a)
    }
    fn list_principal_sessions(
        &self,
        p: &PrincipalId,
        current: Option<&SessionId>,
        now_ms: i64,
    ) -> impl Future<Output = Result<Vec<PrincipalSessionSummary>, StoreError>> + Send {
        self.sessions.list_principal_sessions(p, current, now_ms)
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn additional_table_runs_on_pg() {
    let (running, pool) = start_database().await;
    common::acting_change::install_gate(&pool).await;
    let table = additional_cases();
    assert_eq!(table.len(), 8);
    let report = run_cases("adapter-pg", || Store::new(&pool), &table).await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!(
        (report.executed(), report.failed()),
        (8, 0),
        "{:?}",
        report.outcomes()
    );
    pool.close().await;
    running.stop().expect("stops");
}

/// passkey の削除の、操作中のセッションの条件の表（`SESS-38`・`SESS-19`）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn delete_condition_table_runs_on_pg() {
    let (running, pool) = start_database().await;
    common::acting_change::install_gate(&pool).await;
    let table = delete_condition_cases();
    assert_eq!(table.len(), 6);
    let report = run_cases("adapter-pg", || Store::new(&pool), &table).await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!(
        (report.executed(), report.failed()),
        (6, 0),
        "{:?}",
        report.outcomes()
    );
    pool.close().await;
    running.stop().expect("stops");
}

struct Login {
    principal: PrincipalId,
    current: SessionId,
    value: PresentedSession,
}

/// 最初の登録で作る credential の印（追加で使う印と重ねない）。
const FIRST: u8 = 0xF0;

/// 登録済みの本人（credential が 1 件）に、通常のスコープのセッションを 1 件作る。
async fn login(pool: &PgPool, n: u8) -> Login {
    let principal = PrincipalId::new(vec![n]).expect("principal");
    PgEnrollmentStore::new(pool.clone())
        .seed_not_enrolled(&principal)
        .await
        .expect("seed");
    let first = CredentialId::new(vec![FIRST, n]).expect("credential id");
    PgCredentialStore::new(pool.clone())
        .register_credential(&NewCredential::new(principal.clone(), first))
        .await
        .expect("first registration");
    let sessions = PgSessionStore::new(pool.clone());
    let value = rand_secret();
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&sha256(&value));
    let record = SessionRecord::at_login(
        SessionLineageId::new(vec![n]).expect("lineage"),
        principal.clone(),
        SessionValueHash::new(hash),
        CREATED,
        EXPIRES,
        fandhe_auth_core::auth_config::AuthConfig::new().session_idle_timeout(),
        CREATED,
    )
    .expect("record");
    sessions
        .insert_session(Recorded::new(record, ChangeKind::Issuance))
        .await
        .expect("insert");
    let value = PresentedSession::new(SecretString::new(value)).expect("presented");
    let current = sessions
        .authenticate_session(&value, CREATED)
        .await
        .expect("authenticate")
        .expect("found")
        .session()
        .clone();
    let scope = SessionScopeAssignment::standard(current.clone(), CREATED);
    sessions
        .assign_session_scope(Recorded::new(scope, ChangeKind::Issuance))
        .await
        .expect("scope");
    Login {
        principal,
        current,
        value,
    }
}

async fn add(
    pool: PgPool,
    principal: PrincipalId,
    current: SessionId,
    n: u8,
) -> Result<(), StoreError> {
    let acting = ActingSessionCondition::new(AuthenticatedSession::new(current, principal), AT);
    let id = CredentialId::new(vec![n; 8]).expect("credential id");
    let addition = CredentialAddition::new(acting, id);
    PgCredentialStore::new(pool)
        .register_additional_credential(&addition)
        .await
}

async fn rows(pool: &PgPool, principal: &PrincipalId) -> i64 {
    sqlx::query_scalar(CREDENTIAL_ROWS)
        .bind(principal.as_bytes())
        .fetch_one(pool)
        .await
        .expect("rows")
}

async fn enrollment(pool: &PgPool, principal: &PrincipalId) -> Option<CredentialEnrollment> {
    PgEnrollmentStore::new(pool.clone())
        .credential_enrollment(principal)
        .await
        .expect("enrollment")
}

/// 別のトランザクションが操作中の行を変えている間に追加を始め、ロック待ちに入ってから commit する。
/// 事前に読むだけの実装は commit 前の値を読んで追加する。
async fn add_while_current_changes(pool: &PgPool, n: u8, change: &'static str) {
    let login = login(pool, n).await;
    let mut tx = pool.begin().await.expect("begin");
    let changed = sqlx::query(change)
        // 行の鍵は参照実装の `SessionId` の SHA-256。
        .bind(sha256(login.current.expose()))
        .execute(&mut *tx)
        .await
        .expect("change");
    assert_eq!(changed.rows_affected(), 1);

    let pending = tokio::spawn(add(
        pool.clone(),
        login.principal.clone(),
        login.current.clone(),
        n,
    ));
    let mut waiting = 0i64;
    for _ in 0..500 {
        waiting = sqlx::query_scalar(concat!(
            "SELECT count(*) FROM pg_stat_activity ",
            "WHERE wait_event_type = 'Lock' AND datname = current_database()",
        ))
        .fetch_one(pool)
        .await
        .expect("activity");
        if waiting > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(waiting, 1, "the addition waits for the current row");
    tx.commit().await.expect("commit");

    assert_eq!(pending.await.expect("join"), REFUSED);
    assert_eq!(rows(pool, &login.principal).await, 1);
    let state = enrollment(pool, &login.principal).await;
    assert_eq!(state, Some(CredentialEnrollment::Enrolled));
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn a_concurrent_change_of_the_current_session_refuses_the_addition() {
    let (running, pool) = start_database().await;
    add_while_current_changes(
        &pool,
        1,
        "UPDATE auth_sessions SET revoked_at_ms = 1500 WHERE session_id_sha256 = $1",
    )
    .await;
    // 値の入れ替え（行の鍵が変わる）。
    add_while_current_changes(
        &pool,
        2,
        concat!(
            "UPDATE auth_sessions SET session_id_sha256 = sha256(session_id_sha256) ",
            "WHERE session_id_sha256 = $1",
        ),
    )
    .await;

    // 追加が先に成立した場合は、後の失効も成立する。
    let later = login(&pool, 3).await;
    let got = add(
        pool.clone(),
        later.principal.clone(),
        later.current.clone(),
        3,
    )
    .await;
    assert_eq!(got, Ok(()));
    let revocation = SessionRevocation::new(later.current.clone(), AT);
    PgSessionStore::new(pool.clone())
        .revoke_session(Recorded::new(revocation, ChangeKind::Revocation))
        .await
        .expect("revoke");
    assert_eq!(rows(&pool, &later.principal).await, 2);
    let state = enrollment(&pool, &later.principal).await;
    assert_eq!(state, Some(CredentialEnrollment::Enrolled));

    pool.close().await;
    running.stop().expect("stops");
}

/// 追加だけが書く表を押さえる文。
const GATE_LOCK: &str = "LOCK TABLE credentials IN EXCLUSIVE MODE";

/// 重ねる参照実装の実際の操作。
#[derive(Clone, Copy, Debug)]
enum Other {
    Revoke,
    Renew,
}

/// 追加が操作中の行を確かめた後の実際の操作は、追加の確定を待ってから成立する（確認のロックを手放さない）。
async fn addition_first(pool: &PgPool, n: u8, other: Other) {
    let Login {
        principal,
        current,
        value,
    } = login(pool, n).await;
    let sessions = PgSessionStore::new(pool.clone());
    let next = PresentedSession::new(SecretString::new(rand_secret())).expect("value");
    let next_hash = Store::new(pool).session_value_hash(&next);
    let id = CredentialId::new(vec![n; 8]).expect("credential id");
    let acting = ActingSessionCondition::new(
        AuthenticatedSession::new(current.clone(), principal.clone()),
        AT,
    );
    let addition = CredentialAddition::new(acting, id);
    let creds = PgCredentialStore::new(pool.clone());
    let operation: InterleavedOperation<'_> = match other {
        Other::Revoke => Box::pin(sessions.revoke_session(Recorded::new(
            SessionRevocation::new(current, AT),
            ChangeKind::Revocation,
        ))),
        Other::Renew => Box::pin(sessions.renew_session_value(
            &value,
            Recorded::new(
                SessionRenewal::new(next_hash, AT),
                ChangeKind::Reauthentication,
            ),
        )),
    };
    let write = creds.register_additional_credential(&addition);
    let (added, operated) =
        common::acting_change::drive_write_first(pool, GATE_LOCK, write, operation).await;
    assert_eq!(added, Ok(()), "{other:?}");
    assert_eq!(operated, Ok(()), "{other:?}");
    assert_eq!(rows(pool, &principal).await, 2, "{other:?}");
    let accepted = sessions
        .authenticate_session(&value, AT)
        .await
        .expect("authenticate");
    assert!(accepted.is_none(), "{other:?}: still accepted");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn a_real_operation_after_the_addition_waits_for_it() {
    let (running, pool) = start_database().await;
    addition_first(&pool, 61, Other::Revoke).await;
    addition_first(&pool, 62, Other::Renew).await;
    pool.close().await;
    running.stop().expect("stops");
}

/// 削除が操作中の行の確認の後に書き、失効と値の入れ替えが書かない表を押さえる文。
const REMOVAL_GATE_LOCK: &str = "LOCK TABLE revocation_change_records IN EXCLUSIVE MODE";

/// 削除が操作中の行を確かめた後の実際の操作は、削除の確定を待ってから成立する（確認のロックを手放さない）。
async fn removal_first(pool: &PgPool, n: u8, other: Other) {
    let Login {
        principal,
        current,
        value,
    } = login(pool, n).await;
    let added = add(pool.clone(), principal.clone(), current.clone(), n).await;
    assert_eq!(added, Ok(()), "{other:?}: setup");
    let sessions = PgSessionStore::new(pool.clone());
    let next = PresentedSession::new(SecretString::new(rand_secret())).expect("value");
    let next_hash = Store::new(pool).session_value_hash(&next);
    let acting = ActingSessionCondition::new(
        AuthenticatedSession::new(current.clone(), principal.clone()),
        AT,
    );
    let removal = CredentialRevocation::new(
        acting,
        CredentialId::new(vec![n; 8]).expect("credential id"),
        ActingSessionAfter::Keep,
    );
    let operation: InterleavedOperation<'_> = match other {
        Other::Revoke => Box::pin(sessions.revoke_session(Recorded::new(
            SessionRevocation::new(current, AT),
            ChangeKind::Revocation,
        ))),
        Other::Renew => Box::pin(sessions.renew_session_value(
            &value,
            Recorded::new(
                SessionRenewal::new(next_hash, AT),
                ChangeKind::Reauthentication,
            ),
        )),
    };
    let revocations = PgRevocationStore::new(pool.clone());
    let write =
        revocations.revoke_credential_with_notice(Recorded::new(removal, ChangeKind::Revocation));
    let (removed, operated) =
        common::acting_change::drive_write_first(pool, REMOVAL_GATE_LOCK, write, operation).await;
    assert_eq!(removed, Ok(()), "{other:?}");
    assert_eq!(operated, Ok(()), "{other:?}");
    let listed = PgCredentialStore::new(pool.clone())
        .list_credentials(&principal)
        .await
        .expect("list");
    assert_eq!(listed.len(), 1, "{other:?}");
    let accepted = sessions
        .authenticate_session(&value, AT)
        .await
        .expect("authenticate");
    assert!(accepted.is_none(), "{other:?}: still accepted");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn a_real_operation_after_the_removal_waits_for_it() {
    let (running, pool) = start_database().await;
    removal_first(&pool, 71, Other::Revoke).await;
    removal_first(&pool, 72, Other::Renew).await;
    pool.close().await;
    running.stop().expect("stops");
}

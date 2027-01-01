//! 入れ替えの後の refresh と発行済みトークンの契約ケース（TASK-219 3/8。SESS-12）と、
//! 失効の前後を比べる契約ケース（TASK-232 1/4・2/4・3/4。SESS-30）と、持ち主のスコープと回転の契約ケース（LIFE-29）を PostgreSQL 参照実装に流す。
//! 交換したクライアントの通知の宛先のケース（TASK-389。SESS-31）も流す。
//! 失効の操作の後の再利用の判定のケース（`revoked_reuse_cases`。TASK-617）も流す。接続 ID の失効の表は
//! 参照実装が未実装（#5592）のため流さない。
//! Docker が要るので `#[ignore]`。参照実装での合格で、組込み先の合格にも `SESS-12`・`SESS-30` の確定にも数えない（ACPT-7）。

mod common;

use fandhe_auth_adapter_pg::{
    AuthCodeFault, PgAuthCodeStore, PgCredentialStore, PgRevocationStore, PgSessionStore,
    PgTokenStore, RevocationFault, install_auth_code_schema, install_revocation_schema,
    install_schema, install_session_schema, install_token_schema,
};
use fandhe_auth_core::db_contract::{
    AgentRegistrationId, AgentRegistrationRevocation, AuthCodeBinding, AuthCodeClientId,
    AuthCodeGrant, AuthCodeStore, AuthCodeValue, AuthenticatedSession, CredentialAddition,
    CredentialId, CredentialName, CredentialRevocation, CredentialStore, IssuedTokenSet,
    LeasedOutboxNotice, NewAuthCode, NewCredential, NewRefresh, OutboxEntryId, OutboxSenderId,
    OwnSessionRevocation, OwnSessionRevoked, PresentedSession, PrincipalHandle, PrincipalId,
    PrincipalRevocation, PrincipalSessionSummary, PrincipalSessionsRevocation, Recorded,
    RefreshJti, RefreshLineageRevocation, RefreshRotation, RefreshRotationOutcome, RevocationStore,
    SessionAuthentication, SessionId, SessionOriginRevocation, SessionReauthentication,
    SessionRecord, SessionRenewal, SessionRevocation, SessionScopeAssignment, SessionStore,
    SessionTouchInterval, SessionTouchOutcome, SessionValueHash, StoreError, StoredCredential,
    TokenStore,
};
use fandhe_auth_db_tests::contract::ledger_backed::lineages::RefreshLineageNoticeReadBack;
use fandhe_auth_db_tests::contract::revocation::notice::{
    RevocationInterruptedRevoke, RevokeInjection,
};
use fandhe_auth_db_tests::contract::{
    auth_code::{
        AuthCodeIssuedReadBack, IssuedCounts,
        injection::{AuthCodeInterruptedExchange, ExchangeInjection},
    },
    session::SessionValueHashSource,
    token::agent_reuse::AgentLineageSeed,
    token::exchange_lineage::notice::{ExchangeNoticeReadBack, exchange_notice_cases},
    token::exchange_lineage::{
        client_binding_exchange_cases, code_lineage_cases, code_lineage_notice_cases,
    },
    token::revoked_reuse::{
        revoked_lineage_interrupted_cases, revoked_lineage_notice_cases, revoked_reuse_cases,
    },
    token::session_idle::session_idle_exchange_cases,
    token::session_renewal::session_renewal_token_cases,
    token::session_revoked_tokens::session_revoked_token_cases,
    token::session_scope::session_scope_cases,
    token::session_validity::SessionOwnedRefreshSeed,
    token::{RefreshReuseEffects, RefreshReuseReadBack},
};
use fandhe_auth_db_tests::runner::{Case, run_cases};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::future::Future;

/// 孤児規則のための包み。契約の操作は参照実装へ委譲し、読み返しは表を数える。
struct Store {
    inner: PgSessionStore,
    tokens: PgTokenStore,
    revocation: PgRevocationStore,
    codes: PgAuthCodeStore,
    credentials: PgCredentialStore,
    pool: PgPool,
}

impl Store {
    fn new(pool: &PgPool) -> Self {
        Self {
            inner: PgSessionStore::new(pool.clone()),
            tokens: PgTokenStore::new(pool.clone()),
            revocation: PgRevocationStore::new(pool.clone()),
            codes: PgAuthCodeStore::new(pool.clone()),
            credentials: PgCredentialStore::new(pool.clone()),
            pool: pool.clone(),
        }
    }
}

fn sha256(s: &str) -> Vec<u8> {
    ring::digest::digest(&ring::digest::SHA256, s.as_bytes())
        .as_ref()
        .to_vec()
}

impl SessionOwnedRefreshSeed for Store {
    fn seed_session_refresh(
        &self,
        session: &SessionId,
        first: &NewRefresh,
        client: &AuthCodeClientId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.revocation.seed_session_lineage(session, first, client)
    }
}

impl SessionValueHashSource for Store {
    fn session_value_hash(&self, presented: &PresentedSession) -> SessionValueHash {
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
        presented: &PresentedSession,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<AuthenticatedSession>, StoreError>> + Send {
        self.inner.authenticate_session(presented, now_ms)
    }

    fn revoke_session(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.revoke_session(revocation)
    }

    fn touch_session(
        &self,
        id: &SessionId,
        now_ms: i64,
        interval: SessionTouchInterval,
    ) -> impl Future<Output = Result<SessionTouchOutcome, StoreError>> + Send {
        self.inner.touch_session(id, now_ms, interval)
    }

    fn revoke_sessions_by_connection(
        &self,
        revocation: Recorded<SessionOriginRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.revoke_sessions_by_connection(revocation)
    }

    fn record_session_reauthentication(
        &self,
        reauthentication: Recorded<SessionReauthentication>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.record_session_reauthentication(reauthentication)
    }

    fn session_authentication(
        &self,
        id: &SessionId,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<SessionAuthentication>, StoreError>> + Send {
        self.inner.session_authentication(id, now_ms)
    }

    fn assign_session_scope(
        &self,
        assignment: Recorded<SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.assign_session_scope(assignment)
    }

    fn list_principal_sessions(
        &self,
        principal: &PrincipalId,
        current: Option<&SessionId>,
        now_ms: i64,
    ) -> impl Future<Output = Result<Vec<PrincipalSessionSummary>, StoreError>> + Send {
        self.inner
            .list_principal_sessions(principal, current, now_ms)
    }
}

impl TokenStore for Store {
    fn rotate_refresh(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> impl Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send {
        self.tokens.rotate_refresh(rotation)
    }

    fn revoke_refresh_lineage(
        &self,
        revocation: Recorded<RefreshLineageRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.tokens.revoke_refresh_lineage(revocation)
    }
}

impl ExchangeNoticeReadBack for Store {
    async fn session_notice_clients(
        &self,
        session: &SessionId,
    ) -> Result<Vec<AuthCodeClientId>, StoreError> {
        let rows: Vec<(Vec<u8>,)> = sqlx::query_as(
            "SELECT t.client_id FROM revocation_notice_targets t \
            JOIN auth_sessions s ON s.row_id = t.session_row_id \
            WHERE s.session_id_sha256 = $1",
        )
        .bind(sha256(session.expose()))
        .fetch_all(&self.pool)
        .await
        .map_err(|_| StoreError::Unknown)?;
        rows.into_iter()
            .map(|(c,)| AuthCodeClientId::new(c).ok_or(StoreError::Unknown))
            .collect()
    }
}

impl AuthCodeStore for Store {
    fn issue_auth_code(
        &self,
        code: &NewAuthCode,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.codes.issue_auth_code(code)
    }

    fn exchange_auth_code(
        &self,
        code: &AuthCodeValue,
        presented: &AuthCodeBinding,
        now_ms: i64,
        issued: Recorded<&IssuedTokenSet>,
    ) -> impl Future<Output = Result<AuthCodeGrant, StoreError>> + Send {
        self.codes
            .exchange_auth_code(code, presented, now_ms, issued)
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
        client: &AuthCodeClientId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.revocation
            .seed_agent_lineage(registration, first, client)
    }

    /// このファイルが流す表は呼ばない。
    async fn revoke_lineage_only(&self, _: &RefreshJti, _: i64) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }
}

impl RevocationStore for Store {
    fn lease_outbox_notice(
        &self,
        sender: &OutboxSenderId,
        now_ms: i64,
        lease_ms: std::num::NonZeroU32,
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
        r: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.revocation.revoke_session_with_notice(r)
    }

    fn revoke_own_session_with_notice(
        &self,
        r: Recorded<OwnSessionRevocation>,
    ) -> impl Future<Output = Result<OwnSessionRevoked, StoreError>> + Send {
        self.revocation.revoke_own_session_with_notice(r)
    }

    fn revoke_principal_with_notice(
        &self,
        r: Recorded<PrincipalRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.revocation.revoke_principal_with_notice(r)
    }

    fn revoke_principal_sessions_with_notice(
        &self,
        r: Recorded<PrincipalSessionsRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.revocation.revoke_principal_sessions_with_notice(r)
    }

    fn revoke_credential_with_notice(
        &self,
        r: Recorded<CredentialRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.revocation.revoke_credential_with_notice(r)
    }

    fn revoke_agent_registration_with_notice(
        &self,
        r: Recorded<AgentRegistrationRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.revocation.revoke_agent_registration_with_notice(r)
    }
}

impl CredentialStore for Store {
    fn register_credential(
        &self,
        credential: &NewCredential,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.credentials.register_credential(credential)
    }

    fn register_additional_credential(
        &self,
        addition: &CredentialAddition,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.credentials.register_additional_credential(addition)
    }

    fn list_credentials(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<Vec<StoredCredential>, StoreError>> + Send {
        self.credentials.list_credentials(principal)
    }

    fn update_sign_count(
        &self,
        principal: &PrincipalId,
        credential_id: &CredentialId,
        sign_count: u32,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.credentials
            .update_sign_count(principal, credential_id, sign_count)
    }

    fn find_principal_by_handle(
        &self,
        handle: &PrincipalHandle,
    ) -> impl Future<Output = Result<Option<PrincipalId>, StoreError>> + Send {
        self.credentials.find_principal_by_handle(handle)
    }

    fn rename_credential(
        &self,
        principal: &PrincipalId,
        credential_id: &CredentialId,
        name: &CredentialName,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.credentials
            .rename_credential(principal, credential_id, name)
    }
}

fn fault(at: RevokeInjection) -> RevocationFault {
    match at {
        RevokeInjection::AfterRevoke => RevocationFault::AfterRevoke,
        RevokeInjection::AfterNotice => RevocationFault::AfterNotice,
        RevokeInjection::BeforeCommit => RevocationFault::BeforeCommit,
    }
}

impl RevocationInterruptedRevoke for Store {
    fn revoke_session_with_notice_interrupted(
        &self,
        r: Recorded<SessionRevocation>,
        at: RevokeInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.revocation
            .revoke_session_with_notice_interrupted(r, fault(at))
    }
    fn revoke_principal_with_notice_interrupted(
        &self,
        r: Recorded<PrincipalRevocation>,
        at: RevokeInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.revocation
            .revoke_principal_with_notice_interrupted(r, fault(at))
    }
    fn revoke_credential_with_notice_interrupted(
        &self,
        r: Recorded<CredentialRevocation>,
        at: RevokeInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.revocation
            .revoke_credential_with_notice_interrupted(r, fault(at))
    }
    fn revoke_agent_registration_with_notice_interrupted(
        &self,
        r: Recorded<AgentRegistrationRevocation>,
        at: RevokeInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.revocation
            .revoke_agent_registration_with_notice_interrupted(r, fault(at))
    }
}

/// 系列の通知の読み返し（試験専用）。`$n` 束縛だけで、誤りは `Unknown` に畳む（AUDB-5）。
///
/// - 前提: 系列を `refresh_tokens` の行から引くので、行を消さないこの参照実装だけに使う。行を消す保存先に
///   写すと、通知があっても 0 件と読む。
impl RefreshLineageNoticeReadBack for Store {
    async fn count_lineage_notices(&self, jtis: &[RefreshJti]) -> Result<usize, StoreError> {
        let ids: Vec<Vec<u8>> = jtis.iter().map(|j| j.as_bytes().to_vec()).collect();
        let count: i64 = sqlx::query_scalar(concat!(
            "SELECT count(*) FROM refresh_lineage_notice_targets WHERE lineage_id IN ",
            "(SELECT lineage_id FROM refresh_tokens WHERE jti = ANY($1))"
        ))
        .bind(ids)
        .fetch_one(&self.pool)
        .await
        .map_err(|_| StoreError::Unknown)?;
        usize::try_from(count).map_err(|_| StoreError::Unknown)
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

/// refresh の有効は系列の失効の印から、jti の有効は発行物の行の印から読む。
const COUNT: &str = "SELECT count(*), \
    count(*) FILTER (WHERE l.revoked_at_ms IS NULL), \
    count(*) FILTER (WHERE i.revoked_at_ms IS NULL) \
    FROM auth_code_issued_tokens i \
    JOIN refresh_lineages l ON l.lineage_id = i.lineage_id WHERE i.code_sha256 = $1";

impl AuthCodeIssuedReadBack for Store {
    fn count_issued(
        &self,
        code: &AuthCodeValue,
    ) -> impl Future<Output = Result<IssuedCounts, StoreError>> + Send {
        // 平文は DB へ送らない（SECR-23）。
        let hash = sha256(code.secret().expose());
        async move {
            let (stored, refresh, jti): (i64, i64, i64) = sqlx::query_as(COUNT)
                .bind(hash)
                .fetch_one(&self.pool)
                .await
                .map_err(|_| StoreError::Unknown)?;
            let count = |n| usize::try_from(n).map_err(|_| StoreError::Unknown);
            Ok(IssuedCounts {
                stored: count(stored)?,
                live_refresh: count(refresh)?,
                live_access_jti: count(jti)?,
            })
        }
    }
}

/// 契約の操作と同じ関数を通る注入つきの交換。
impl AuthCodeInterruptedExchange for Store {
    fn exchange_auth_code_interrupted(
        &self,
        code: &AuthCodeValue,
        presented: &AuthCodeBinding,
        now_ms: i64,
        issued: Recorded<&IssuedTokenSet>,
        at: ExchangeInjection,
    ) -> impl Future<Output = Result<AuthCodeGrant, StoreError>> + Send {
        let at = match at {
            ExchangeInjection::AfterConsume => AuthCodeFault::AfterConsume,
            ExchangeInjection::AfterLineageStart => AuthCodeFault::AfterLineageStart,
            ExchangeInjection::AfterIssue => AuthCodeFault::AfterIssue,
            ExchangeInjection::AfterIssueRecord => AuthCodeFault::AfterIssueRecord,
            ExchangeInjection::AfterRevoke => AuthCodeFault::AfterRevoke,
            ExchangeInjection::AfterLineageRevoke => AuthCodeFault::AfterLineageRevoke,
            ExchangeInjection::AfterRevocationRecord => AuthCodeFault::AfterRevocationRecord,
        };
        self.codes
            .exchange_auth_code_interrupted(code, presented, now_ms, issued, at)
    }
}

/// 参照実装の DB を起こして表を流し、`cases` の全件が合格することを確かめる。
async fn run_on_reference_impl(cases: Vec<Case<Store>>, want: usize) {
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
    install_session_schema(&pool).await.expect("session schema");
    install_token_schema(&pool).await.expect("token schema");
    install_auth_code_schema(&pool).await.expect("code schema");
    install_schema(&pool).await.expect("credential schema");
    install_revocation_schema(&pool)
        .await
        .expect("revocation schema");

    let report = run_cases("adapter-pg", || Store::new(&pool), &cases).await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!(
        (report.executed(), report.failed()),
        (want, 0),
        "{:?}",
        report.outcomes()
    );

    pool.close().await;
    running.stop().expect("stops");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn session_renewal_token_cases_pass_on_reference_impl() {
    run_on_reference_impl(session_renewal_token_cases(), 3).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn revoked_reuse_cases_pass_on_reference_impl() {
    run_on_reference_impl(revoked_reuse_cases(), 7).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn session_revoked_token_cases_pass_on_reference_impl() {
    run_on_reference_impl(session_revoked_token_cases(), 3).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn session_scope_cases_pass_on_reference_impl() {
    run_on_reference_impl(session_scope_cases(), 2).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn code_lineage_cases_pass_on_reference_impl() {
    run_on_reference_impl(code_lineage_cases(), 6).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn client_binding_exchange_cases_pass_on_reference_impl() {
    run_on_reference_impl(client_binding_exchange_cases(), 1).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn session_idle_exchange_cases_pass_on_reference_impl() {
    run_on_reference_impl(session_idle_exchange_cases(), 6).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn exchange_notice_cases_pass_on_reference_impl() {
    run_on_reference_impl(exchange_notice_cases(), 6).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn revoked_lineage_notice_cases_pass_on_reference_impl() {
    run_on_reference_impl(revoked_lineage_notice_cases(), 3).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn code_lineage_notice_cases_pass_on_reference_impl() {
    run_on_reference_impl(code_lineage_notice_cases(), 3).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn revoked_lineage_interrupted_cases_pass_on_reference_impl() {
    run_on_reference_impl(revoked_lineage_interrupted_cases(), 2).await;
}

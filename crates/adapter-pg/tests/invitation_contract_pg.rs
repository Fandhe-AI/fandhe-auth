//! 発行の契約ケース（TASK-245 1/8。LIFE-7・SESS-38）と、失敗の注入・同時消費・全文の後の注入と再試行の契約ケースを PostgreSQL 参照実装に流す（TASK-592 3/4・TASK-620 3/4。ADB-6・AUDB-14・AUDB-53）。Docker が要るので `#[ignore]`。
//! 参照実装での合格で、組込み先の実装の合格・`AUDB-14` の確定の範囲の拡大に数えない（ACPT-7）。
//! 契約ケースは戻り値と読み返しだけを見る。表の全体の数え直しはここだけが持つ。
//! 変異 M6-1（全文を別々の自動 commit にする）は試験の中の包み `M6Store` で PostgreSQL に流す（TASK-592 4/4）。

mod common;
mod ledger_rows;

use fandhe_auth_adapter_pg::{
    InvitationFault, PgInvitationStore, PgPrincipalStateStore, PgPrincipalStore, PgSessionStore,
    install_invitation_schema, install_session_schema,
};
use fandhe_auth_core::db_contract::{
    AuthenticatedSession, ChangeKind, Contact, ContactRegistration, CredentialId,
    InvitationIssuance, InvitationListLimit, InvitationListPosition, InvitationRedemption,
    InvitationRevocation, InvitationStore, LedgerHead, LedgerPage, LedgerReceipt,
    OpenInvitationList, PresentedInvitation, PresentedSession, PrincipalId, PrincipalRole,
    PrincipalSessionSummary, PrincipalStore, Recorded, RegistrationBinding, Rejection,
    RoleAssignment, SessionAuthentication, SessionId, SessionOriginRevocation,
    SessionReauthentication, SessionRecord, SessionRenewal, SessionRevocation,
    SessionScopeAssignment, SessionStore, SessionTouchInterval, SessionTouchOutcome,
    SessionValueHash, StoreError, WebauthnStateId,
};
use fandhe_auth_db_tests::contract::{
    self,
    invitation::{
        InvitationContactSeed, InvitationInterruptedRedeem, InvitationReadBack, InvitationSeed,
        RedeemInjection, RedemptionEffects, ReinvitationSeed,
        issue::InterleavedWrite,
        issue::InvitationInterleavedRevocation,
        issue::InvitationInterruptedIssue,
        issue::InvitationIssueReadBack,
        issuer::{
            InvitationInterleavedIssuerChange, InvitationIssuerChange, InvitationIssuerSeed,
            InvitationWithoutIssuerSeed, IssuerChange, issuer_cases,
        },
        revoke::{
            InterleavedRevocationRace, InvitationInterleavedInvitationRevocation,
            InvitationInterruptedInvitationRevocation, revoke_cases,
        },
    },
    principal::PrincipalSeed,
    principal::profile::{PrincipalProfileReadBack, PrincipalProfileRows},
    session::SessionValueHashSource,
};
use fandhe_auth_db_tests::runner::run_cases;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::future::Future;
use std::hash::{BuildHasher, Hasher};

/// 孤児規則のための包み。注入は参照実装の固有の口へ、ほかは契約の操作・固有の準備へ委譲する。
struct Store {
    inner: PgInvitationStore,
    principals: PgPrincipalStore,
    sessions: PgSessionStore,
    pool: PgPool,
    /// 陰性対照: 消費を、発行者を確かめない `M6Store` の文で流す。
    consume_as_m6: bool,
}

impl Store {
    fn new(pool: &PgPool) -> Self {
        Self {
            inner: PgInvitationStore::new(pool.clone()),
            principals: PgPrincipalStore::new(pool.clone()),
            sessions: PgSessionStore::new(pool.clone()),
            pool: pool.clone(),
            consume_as_m6: false,
        }
    }
}

fn fault(at: RedeemInjection) -> InvitationFault {
    match at {
        RedeemInjection::AfterConsume => InvitationFault::AfterConsume,
        RedeemInjection::AfterPrincipal => InvitationFault::AfterPrincipal,
        RedeemInjection::AfterCredential => InvitationFault::AfterCredential,
        RedeemInjection::AfterContact => InvitationFault::AfterContact,
        RedeemInjection::AfterRole => InvitationFault::AfterRole,
        RedeemInjection::AfterAttempt => InvitationFault::AfterAttempt,
        RedeemInjection::BeforeCommit => InvitationFault::BeforeCommit,
    }
}

/// 記録の種別名。この試験の操作が書く種別だけを読み、知らない名前は `Unknown`。
fn read_kind(name: &str) -> Result<ChangeKind, StoreError> {
    Ok(match name {
        "issuance" => ChangeKind::Issuance,
        "revocation" => ChangeKind::Revocation,
        "principal_creation" => ChangeKind::PrincipalCreation,
        "administrator_invitation_issuance" => ChangeKind::AdministratorInvitationIssuance,
        _ => return Err(StoreError::Unknown),
    })
}

fn read_role(name: &str) -> Result<PrincipalRole, StoreError> {
    Ok(match name {
        "member" => PrincipalRole::Member,
        "administrator" => PrincipalRole::Administrator,
        _ => return Err(StoreError::Unknown),
    })
}

impl PrincipalProfileReadBack for Store {
    async fn principal_profile(
        &self,
        principal: &PrincipalId,
    ) -> Result<PrincipalProfileRows, StoreError> {
        let id = principal.as_bytes();
        let texts = async |sql: &'static str| -> Result<Vec<String>, StoreError> {
            sqlx::query_scalar(sql)
                .bind(id.to_vec())
                .fetch_all(&self.pool)
                .await
                .map_err(|_| StoreError::Unknown)
        };
        let count = async |sql: &'static str| -> Result<usize, StoreError> {
            let n: i64 = sqlx::query_scalar(sql)
                .bind(id.to_vec())
                .fetch_one(&self.pool)
                .await
                .map_err(|_| StoreError::Unknown)?;
            usize::try_from(n).map_err(|_| StoreError::Unknown)
        };
        let roles = texts("SELECT role FROM principal_roles WHERE principal_id = $1").await?;
        let records = texts("SELECT kind FROM change_records WHERE principal_id = $1").await?;
        Ok(PrincipalProfileRows {
            principals: count("SELECT count(*) FROM principals WHERE principal_id = $1").await?,
            contacts: count("SELECT count(*) FROM principal_contacts WHERE principal_id = $1")
                .await?,
            roles: roles
                .iter()
                .map(|r| read_role(r))
                .collect::<Result<_, _>>()?,
            records: records
                .iter()
                .map(|k| read_kind(k))
                .collect::<Result<_, _>>()?,
        })
    }
}

impl InvitationStore for Store {
    fn find_invitation(
        &self,
        invitation: &fandhe_auth_core::db_contract::PresentedInvitation,
    ) -> impl std::future::Future<
        Output = Result<
            fandhe_auth_core::invitation::InviteRecord,
            fandhe_auth_core::db_contract::StoreError,
        >,
    > + Send {
        self.inner.find_invitation(invitation)
    }
    fn issue_invitation(
        &self,
        issuance: Recorded<InvitationIssuance>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.issue_invitation(issuance)
    }
    fn revoke_invitation(
        &self,
        revocation: Recorded<InvitationRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.revoke_invitation(revocation)
    }
    fn list_open_invitations(
        &self,
        limit: InvitationListLimit,
        position: &InvitationListPosition,
        now_ms: i64,
    ) -> impl Future<Output = Result<OpenInvitationList, StoreError>> + Send {
        self.inner.list_open_invitations(limit, position, now_ms)
    }
    fn record_registration_attempt(
        &self,
        attempt: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::RegistrationAttempt,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        self.inner.record_registration_attempt(attempt)
    }
    fn match_registration_attempt(
        &self,
        replay: &fandhe_auth_core::db_contract::RegistrationReplay,
    ) -> impl std::future::Future<
        Output = Result<
            Option<fandhe_auth_core::db_contract::PrincipalId>,
            fandhe_auth_core::db_contract::StoreError,
        >,
    > + Send {
        self.inner.match_registration_attempt(replay)
    }
    fn redeem_reinvitation(
        &self,
        redemption: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::ReinvitationRedemption,
        >,
        now_ms: i64,
    ) -> impl std::future::Future<
        Output = Result<fandhe_auth_core::db_contract::PrincipalId, StoreError>,
    > + Send {
        self.inner.redeem_reinvitation(redemption, now_ms)
    }
    async fn redeem_invitation(
        &self,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        if self.consume_as_m6 {
            M6Store::new(&self.pool)
                .redeem(redemption, now_ms, None)
                .await
        } else {
            self.inner.redeem_invitation(redemption, now_ms).await
        }
    }
}

impl InvitationSeed for Store {
    fn seed_invitation(
        &self,
        invitation: &PresentedInvitation,
        expires_at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.seed_invitation(invitation, expires_at_ms)
    }
}

impl PrincipalStore for Store {
    fn register_principal_contact(
        &self,
        registration: Recorded<ContactRegistration>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.principals.register_principal_contact(registration)
    }

    fn assign_principal_role(
        &self,
        assignment: Recorded<RoleAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.principals.assign_principal_role(assignment)
    }
}

impl PrincipalSeed for Store {
    fn seed_principal(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.principals.seed_principal(principal)
    }
}

impl InvitationContactSeed for Store {
    fn seed_invitation_with_contact(
        &self,
        invitation: &PresentedInvitation,
        contact: &Contact,
        expires_at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner
            .seed_invitation_with_contact(invitation, contact, expires_at_ms)
    }
}

impl ReinvitationSeed for Store {
    fn seed_reinvitation(
        &self,
        reinvitation: &fandhe_auth_core::db_contract::PresentedReinvitation,
        principal: &PrincipalId,
        expires_at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner
            .seed_reinvitation(reinvitation, principal, expires_at_ms)
    }
}

impl InvitationInterruptedRedeem for Store {
    fn redeem_invitation_interrupted(
        &self,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
        at: RedeemInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner
            .redeem_invitation_interrupted(redemption, now_ms, fault(at))
    }
}

impl SessionValueHashSource for Store {
    fn session_value_hash(&self, presented: &PresentedSession) -> SessionValueHash {
        // 参照実装の `authenticate_session` が引ける形（値の SHA-256）。
        let mut out = [0u8; 32];
        out.copy_from_slice(&sha256(presented.secret()));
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
        self.sessions.insert_session(record)
    }
    fn renew_session_value(
        &self,
        presented: &PresentedSession,
        renewal: Recorded<SessionRenewal>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.sessions.renew_session_value(presented, renewal)
    }
    fn authenticate_session(
        &self,
        presented: &PresentedSession,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<AuthenticatedSession>, StoreError>> + Send {
        self.sessions.authenticate_session(presented, now_ms)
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
        reauthentication: Recorded<SessionReauthentication>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.sessions
            .record_session_reauthentication(reauthentication)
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
        assignment: Recorded<SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.sessions.assign_session_scope(assignment)
    }
    fn list_principal_sessions(
        &self,
        principal: &PrincipalId,
        current: Option<&SessionId>,
        now_ms: i64,
    ) -> impl Future<Output = Result<Vec<PrincipalSessionSummary>, StoreError>> + Send {
        self.sessions
            .list_principal_sessions(principal, current, now_ms)
    }
}

/// 変更の記録の挿入をトリガーで失敗させて、契約の操作そのものを流す（試験の DB はケースを順に使う）。
impl InvitationInterruptedIssue for Store {
    async fn issue_invitation_interrupted(
        &self,
        issuance: Recorded<InvitationIssuance>,
    ) -> Result<(), StoreError> {
        // 準備と片付けの失敗は `Ok` にして、注入が効かないとして不合格にする。
        let installed = sqlx::raw_sql(concat!(
            "CREATE OR REPLACE FUNCTION fail_change_record() RETURNS trigger LANGUAGE plpgsql ",
            "AS $$ BEGIN RAISE EXCEPTION 'injected'; END $$; ",
            "CREATE TRIGGER fail_change_record BEFORE INSERT ON change_records ",
            "FOR EACH ROW EXECUTE FUNCTION fail_change_record()"
        ))
        .execute(&self.pool)
        .await;
        if installed.is_err() {
            return Ok(());
        }
        let got = self.inner.issue_invitation(issuance).await;
        let removed = sqlx::raw_sql("DROP TRIGGER fail_change_record ON change_records")
            .execute(&self.pool)
            .await;
        if removed.is_err() {
            return Ok(());
        }
        got
    }
}

impl InvitationInterruptedInvitationRevocation for Store {
    async fn revoke_invitation_interrupted(
        &self,
        revocation: Recorded<InvitationRevocation>,
    ) -> Result<(), StoreError> {
        // 準備と片付けの失敗は `Ok` にして、注入が効かないとして不合格にする。
        let installed = sqlx::raw_sql(concat!(
            "CREATE OR REPLACE FUNCTION fail_change_record() RETURNS trigger LANGUAGE plpgsql ",
            "AS $$ BEGIN RAISE EXCEPTION 'injected'; END $$; ",
            "CREATE TRIGGER fail_change_record BEFORE INSERT ON change_records ",
            "FOR EACH ROW EXECUTE FUNCTION fail_change_record()"
        ))
        .execute(&self.pool)
        .await;
        if installed.is_err() {
            return Ok(());
        }
        let got = self.inner.revoke_invitation(revocation).await;
        let removed = sqlx::raw_sql("DROP TRIGGER fail_change_record ON change_records")
            .execute(&self.pool)
            .await;
        if removed.is_err() {
            return Ok(());
        }
        got
    }
}

/// 失効のトランザクションを開いたまま発行を始め、発行がそのロックを待つことを確かめてから確定する。
/// 失効は本人の全セッションに掛ける（操作中のセッションを含む。ケースの本人は 1 件だけ持つ）。
impl InvitationInterleavedRevocation for Store {
    async fn issue_invitation_with_interleaved_revocation(
        &self,
        issuance: Recorded<InvitationIssuance>,
    ) -> Result<InterleavedWrite, StoreError> {
        let (change, records) = issuance.into_parts();
        let acting = change.acting_session();
        let principal = acting.principal().as_bytes().to_vec();
        let at_ms = acting.at_ms();
        let mut kinds = records.iter().map(|r| r.kind());
        let first = kinds.next().ok_or(StoreError::Unknown)?;
        let recorded = kinds.fold(Recorded::new(change, first), Recorded::with_kind);

        let failed = |_: sqlx::Error| StoreError::Unknown;
        let mut tx = self.pool.begin().await.map_err(failed)?;
        let holder: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *tx)
            .await
            .map_err(failed)?;
        let revoked = sqlx::query(concat!(
            "UPDATE auth_sessions s SET revoked_at_ms = $1 FROM session_principals p ",
            "WHERE p.session_row_id = s.row_id AND p.principal_id = $2"
        ))
        .bind(at_ms)
        .bind(principal)
        .execute(&mut *tx)
        .await
        .map_err(failed)?;
        if revoked.rows_affected() == 0 {
            return Err(StoreError::Unknown);
        }
        let inner = PgInvitationStore::new(self.pool.clone());
        let issuing = tokio::spawn(async move { inner.issue_invitation(recorded).await });
        // 発行がこの取引を待つか、待たずに終わるかのどちらかまで見る。
        let mut waiting = false;
        for _ in 0..500 {
            let n: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))",
            )
            .bind(holder)
            .fetch_one(&self.pool)
            .await
            .map_err(failed)?;
            waiting = n > 0;
            if waiting || issuing.is_finished() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        tx.commit().await.map_err(failed)?;
        Ok(InterleavedWrite {
            revocation_committed_first: waiting,
            outcome: issuing.await.map_err(|_| StoreError::Unknown)?,
        })
    }
}

impl InvitationIssueReadBack for Store {
    fn count_issuer_records(
        &self,
        issuer: &PrincipalId,
    ) -> impl Future<Output = Result<usize, StoreError>> + Send {
        let id = issuer.as_bytes().to_vec();
        async move {
            let n: i64 =
                sqlx::query_scalar("SELECT count(*) FROM change_records WHERE principal_id = $1")
                    .bind(id)
                    .fetch_one(&self.pool)
                    .await
                    .map_err(|_| StoreError::Unknown)?;
            usize::try_from(n).map_err(|_| StoreError::Unknown)
        }
    }
    fn count_invitation_rows(
        &self,
        invitation: &PresentedInvitation,
    ) -> impl Future<Output = Result<usize, StoreError>> + Send {
        let hash = sha256(invitation.secret());
        async move {
            let n: i64 =
                sqlx::query_scalar("SELECT count(*) FROM invitations WHERE secret_sha256 = $1")
                    .bind(hash)
                    .fetch_one(&self.pool)
                    .await
                    .map_err(|_| StoreError::Unknown)?;
            usize::try_from(n).map_err(|_| StoreError::Unknown)
        }
    }
}

impl InvitationIssuerSeed for Store {
    fn seed_issuer(
        &self,
        issuer: &PrincipalId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.seed_issuer(issuer)
    }
}

/// 発行者の状態の変化を、流すトランザクションで書く。停止・削除は台帳の適用と同じ表、降格は役割の表。
async fn write_issuer_change(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    issuer: &[u8],
    change: IssuerChange,
) -> Result<(), sqlx::Error> {
    let sql = match change {
        IssuerChange::Suspend => {
            "INSERT INTO principal_ledger_states (principal_id, state, state_seq) \
            VALUES ($1, 'suspended', 1) ON CONFLICT ((sha256(principal_id))) \
            DO UPDATE SET state = 'suspended', state_seq = 1"
        }
        IssuerChange::Delete => {
            "INSERT INTO principal_ledger_states (principal_id, state, state_seq) \
            VALUES ($1, 'deleted', 1) ON CONFLICT ((sha256(principal_id))) \
            DO UPDATE SET state = 'deleted', state_seq = 1"
        }
        IssuerChange::Resume => {
            "UPDATE principal_ledger_states SET state = 'active', state_seq = 2 \
            WHERE principal_id = $1"
        }
        IssuerChange::Demote => {
            "UPDATE principal_roles SET role = 'member' WHERE principal_id = $1"
        }
        IssuerChange::Promote => {
            "INSERT INTO principal_roles (principal_id, role, at_ms) \
            VALUES ($1, 'administrator', 0) \
            ON CONFLICT (principal_id) DO UPDATE SET role = 'administrator'"
        }
        IssuerChange::RemoveRole => "DELETE FROM principal_roles WHERE principal_id = $1",
    };
    sqlx::query(sql).bind(issuer).execute(&mut **tx).await?;
    Ok(())
}

impl InvitationIssuerChange for Store {
    async fn change_issuer(
        &self,
        issuer: &PrincipalId,
        change: IssuerChange,
    ) -> Result<(), StoreError> {
        let failed = |_: sqlx::Error| StoreError::Unknown;
        let mut tx = self.pool.begin().await.map_err(failed)?;
        write_issuer_change(&mut tx, issuer.as_bytes(), change)
            .await
            .map_err(failed)?;
        tx.commit().await.map_err(failed)
    }
}

/// `holder` の取引を何かが待つか、`done` が真になるまで待つ。戻り値は待ちが起きたか。
async fn blocked_by(
    pool: &PgPool,
    holder: i32,
    done: impl Fn() -> bool,
) -> Result<bool, StoreError> {
    for _ in 0..500 {
        let n: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))",
        )
        .bind(holder)
        .fetch_one(pool)
        .await
        .map_err(|_| StoreError::Unknown)?;
        if n > 0 {
            return Ok(true);
        }
        if done() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    Ok(false)
}

/// 変化のトランザクションを開いたまま消費を始め、消費がそのロックを待つことを確かめてから確定する。
impl InvitationInterleavedIssuerChange for Store {
    async fn redeem_invitation_with_interleaved_issuer_change(
        &self,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
        issuer: &PrincipalId,
        change: IssuerChange,
    ) -> Result<InterleavedWrite, StoreError> {
        let failed = |_: sqlx::Error| StoreError::Unknown;
        let mut tx = self.pool.begin().await.map_err(failed)?;
        let holder: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *tx)
            .await
            .map_err(failed)?;
        write_issuer_change(&mut tx, issuer.as_bytes(), change)
            .await
            .map_err(failed)?;
        let inner = PgInvitationStore::new(self.pool.clone());
        let redeeming =
            tokio::spawn(async move { inner.redeem_invitation(redemption, now_ms).await });
        let waiting = blocked_by(&self.pool, holder, || redeeming.is_finished()).await?;
        tx.commit().await.map_err(failed)?;
        Ok(InterleavedWrite {
            revocation_committed_first: waiting,
            outcome: redeeming.await.map_err(|_| StoreError::Unknown)?,
        })
    }

    async fn issue_invitation_with_interleaved_issuer_change(
        &self,
        issuance: Recorded<InvitationIssuance>,
        issuer: &PrincipalId,
        change: IssuerChange,
    ) -> Result<InterleavedWrite, StoreError> {
        let failed = |_: sqlx::Error| StoreError::Unknown;
        let mut tx = self.pool.begin().await.map_err(failed)?;
        let holder: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *tx)
            .await
            .map_err(failed)?;
        write_issuer_change(&mut tx, issuer.as_bytes(), change)
            .await
            .map_err(failed)?;
        let inner = PgInvitationStore::new(self.pool.clone());
        let issuing = tokio::spawn(async move { inner.issue_invitation(issuance).await });
        let waiting = blocked_by(&self.pool, holder, || issuing.is_finished()).await?;
        tx.commit().await.map_err(failed)?;
        Ok(InterleavedWrite {
            revocation_committed_first: waiting,
            outcome: issuing.await.map_err(|_| StoreError::Unknown)?,
        })
    }
}

impl InvitationWithoutIssuerSeed for Store {
    fn seed_invitation_without_issuer(
        &self,
        invitation: &PresentedInvitation,
        contact: &Contact,
        expires_at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner
            .seed_invitation_without_issuer(invitation, contact, expires_at_ms)
    }
}

/// 招待の行を `FOR UPDATE` で押さえた取引を開き、先に勝たせる側、負ける側の順にロックの列へ並べてから放す。
/// 待ちの列は到着の順に解けるので、先に並んだ側が確定し、後の側は確定した行を読み直す。
impl Store {
    async fn race_on_invitation_row(
        &self,
        redemption: Recorded<InvitationRedemption>,
        revocation: Recorded<InvitationRevocation>,
        now_ms: i64,
        revoke_first: bool,
    ) -> Result<InterleavedRevocationRace, StoreError> {
        let failed = |_: sqlx::Error| StoreError::Unknown;
        let mut tx = self.pool.begin().await.map_err(failed)?;
        let holder: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *tx)
            .await
            .map_err(failed)?;
        sqlx::query("SELECT 1 FROM invitations WHERE NOT consumed FOR UPDATE")
            .fetch_all(&mut *tx)
            .await
            .map_err(failed)?;
        let waiters = async |want: i64| -> Result<bool, StoreError> {
            for _ in 0..500 {
                // 直接の待ちと、待っている側の後ろの待ちの両方を数える。
                let n: i64 = sqlx::query_scalar(concat!(
                    "SELECT count(*) FROM pg_stat_activity a WHERE $1 = ANY(pg_blocking_pids(a.pid)) ",
                    "OR EXISTS (SELECT 1 FROM unnest(pg_blocking_pids(a.pid)) b ",
                    "WHERE $1 = ANY(pg_blocking_pids(b)))"
                ))
                .bind(holder)
                .fetch_one(&self.pool)
                .await
                .map_err(failed)?;
                if n >= want {
                    return Ok(true);
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            Ok(false)
        };
        let redeem = {
            let inner = PgInvitationStore::new(self.pool.clone());
            move || tokio::spawn(async move { inner.redeem_invitation(redemption, now_ms).await })
        };
        let revoke = {
            let inner = PgInvitationStore::new(self.pool.clone());
            move || tokio::spawn(async move { inner.revoke_invitation(revocation).await })
        };
        let (redeeming, revoking, both) = if revoke_first {
            let revoking = revoke();
            let one = waiters(1).await?;
            let redeeming = redeem();
            (redeeming, revoking, one && waiters(2).await?)
        } else {
            let redeeming = redeem();
            let one = waiters(1).await?;
            let revoking = revoke();
            (redeeming, revoking, one && waiters(2).await?)
        };
        tx.commit().await.map_err(failed)?;
        Ok(InterleavedRevocationRace {
            injected_committed_first: both,
            redemption: redeeming.await.map_err(|_| StoreError::Unknown)?,
            revocation: revoking.await.map_err(|_| StoreError::Unknown)?,
        })
    }
}

/// 取り消しの確認の後・確定の前に挟む変化。
enum RevokeCut {
    Session,
    Operator(Vec<u8>, IssuerChange),
}

impl Store {
    /// 対象の招待の行を押さえて取り消しを確認の後で止め、その間に変化を流す。変化が待たずに確定すれば
    /// 先に確定したと返し、取り消しを待つなら `false` を返す。
    async fn interrupt_revoke(
        &self,
        revocation: Recorded<InvitationRevocation>,
        cut: Option<(PrincipalId, IssuerChange)>,
    ) -> Result<InterleavedWrite, StoreError> {
        let failed = |_: sqlx::Error| StoreError::Unknown;
        let change = revocation.into_parts().0;
        let acting = change.acting_session();
        let principal = acting.principal().as_bytes().to_vec();
        let at_ms = acting.at_ms();
        let cut = match cut {
            Some((who, change)) => RevokeCut::Operator(who.as_bytes().to_vec(), change),
            None => RevokeCut::Session,
        };
        let handle = change.handle().as_str().to_owned();

        let mut hold = self.pool.begin().await.map_err(failed)?;
        let holder: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *hold)
            .await
            .map_err(failed)?;
        let held = sqlx::query("SELECT 1 FROM invitations WHERE handle = $1 FOR UPDATE")
            .bind(handle)
            .fetch_all(&mut *hold)
            .await
            .map_err(failed)?;
        if held.len() != 1 {
            return Err(StoreError::Unknown);
        }
        let inner = PgInvitationStore::new(self.pool.clone());
        let revocation = Recorded::new(change, ChangeKind::Revocation);
        let revoking = tokio::spawn(async move { inner.revoke_invitation(revocation).await });
        if !blocked_by(&self.pool, holder, || revoking.is_finished()).await? {
            return Err(StoreError::Unknown);
        }
        let pool = self.pool.clone();
        let changing = tokio::spawn(async move {
            let mut tx = pool.begin().await?;
            match cut {
                RevokeCut::Session => {
                    let done = sqlx::query(concat!(
                        "UPDATE auth_sessions s SET revoked_at_ms = $1 FROM session_principals p ",
                        "WHERE p.session_row_id = s.row_id AND p.principal_id = $2"
                    ))
                    .bind(at_ms)
                    .bind(principal)
                    .execute(&mut *tx)
                    .await?;
                    if done.rows_affected() == 0 {
                        return Err(sqlx::Error::RowNotFound);
                    }
                }
                RevokeCut::Operator(who, change) => {
                    write_issuer_change(&mut tx, &who, change).await?;
                }
            }
            tx.commit().await
        });
        // 変化が終わるか、取り消しの後ろで待つ（直接・間接の待ちが 2 件になる）かのどちらかまで見る。
        let mut committed_first = None;
        for _ in 0..500 {
            if changing.is_finished() {
                committed_first = Some(true);
                break;
            }
            let waiting: i64 = sqlx::query_scalar(concat!(
                "SELECT count(*) FROM pg_stat_activity a WHERE $1 = ANY(pg_blocking_pids(a.pid)) ",
                "OR EXISTS (SELECT 1 FROM unnest(pg_blocking_pids(a.pid)) b ",
                "WHERE $1 = ANY(pg_blocking_pids(b)))"
            ))
            .bind(holder)
            .fetch_one(&self.pool)
            .await
            .map_err(failed)?;
            if waiting >= 2 {
                committed_first = Some(false);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        hold.commit().await.map_err(failed)?;
        let outcome = revoking.await.map_err(|_| StoreError::Unknown)?;
        changing
            .await
            .map_err(|_| StoreError::Unknown)?
            .map_err(failed)?;
        Ok(InterleavedWrite {
            revocation_committed_first: committed_first.ok_or(StoreError::Unknown)?,
            outcome,
        })
    }
}

impl InvitationInterleavedInvitationRevocation for Store {
    async fn revoke_invitation_with_interleaved_session_revocation(
        &self,
        revocation: Recorded<InvitationRevocation>,
    ) -> Result<InterleavedWrite, StoreError> {
        self.interrupt_revoke(revocation, None).await
    }
    async fn revoke_invitation_with_interleaved_operator_change(
        &self,
        revocation: Recorded<InvitationRevocation>,
        operator: &PrincipalId,
        change: IssuerChange,
    ) -> Result<InterleavedWrite, StoreError> {
        self.interrupt_revoke(revocation, Some((operator.clone(), change)))
            .await
    }
    fn redeem_invitation_with_interleaved_invitation_revocation(
        &self,
        redemption: Recorded<InvitationRedemption>,
        revocation: Recorded<InvitationRevocation>,
        now_ms: i64,
    ) -> impl Future<Output = Result<InterleavedRevocationRace, StoreError>> + Send {
        self.race_on_invitation_row(redemption, revocation, now_ms, true)
    }
    fn revoke_invitation_with_interleaved_redemption(
        &self,
        revocation: Recorded<InvitationRevocation>,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
    ) -> impl Future<Output = Result<InterleavedRevocationRace, StoreError>> + Send {
        self.race_on_invitation_row(redemption, revocation, now_ms, false)
    }
}

const COUNT_PRINCIPALS: &str = "SELECT count(*) FROM principals WHERE principal_id = ANY($1)";
const COUNT_CREDENTIALS: &str = "SELECT count(*) FROM credentials WHERE principal_id = ANY($1)";
const COUNT_RECORDS: &str = "SELECT count(*) FROM change_records WHERE principal_id = ANY($1)";
const COUNT_CONTACTS: &str = "SELECT count(*) FROM principal_contacts WHERE principal_id = ANY($1)";
const COUNT_ROLES: &str = "SELECT count(*) FROM principal_roles WHERE principal_id = ANY($1)";
const COUNT_ATTEMPTS: &str =
    "SELECT count(*) FROM registration_attempts WHERE principal_id = ANY($1)";

impl InvitationReadBack for Store {
    fn read_redeemed_contact(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<Option<String>, StoreError>> + Send {
        let id = principal.as_bytes().to_vec();
        async move {
            sqlx::query_scalar("SELECT contact FROM principal_contacts WHERE principal_id = $1")
                .bind(id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|_| StoreError::Unknown)
        }
    }

    fn count_redemption_effects(
        &self,
        principals: &[PrincipalId],
    ) -> impl Future<Output = Result<RedemptionEffects, StoreError>> + Send {
        let ids: Vec<Vec<u8>> = principals.iter().map(|p| p.as_bytes().to_vec()).collect();
        async move {
            let mut n = [0usize; 6];
            for (slot, sql) in n.iter_mut().zip([
                COUNT_PRINCIPALS,
                COUNT_CREDENTIALS,
                COUNT_RECORDS,
                COUNT_CONTACTS,
                COUNT_ROLES,
                COUNT_ATTEMPTS,
            ]) {
                let c: i64 = sqlx::query_scalar(sql)
                    .bind(&ids)
                    .fetch_one(&self.pool)
                    .await
                    .map_err(|_| StoreError::Unknown)?;
                *slot = usize::try_from(c).map_err(|_| StoreError::Unknown)?;
            }
            Ok(RedemptionEffects {
                principals: n[0],
                credentials: n[1],
                records: n[2],
                contacts: n[3],
                roles: n[4],
                attempts: n[5],
            })
        }
    }
}

const CONSUME: &str = concat!(
    "UPDATE invitations SET consumed = TRUE ",
    "WHERE secret_sha256 = $1 AND consumed = FALSE AND $2 < expires_at_ms ",
    "AND contact IS NOT NULL RETURNING contact"
);

/// 変異 M6-1: 参照実装と同じ文を、トランザクションなしで 1 文ずつ自動 commit で流す。
/// 変異は試験の中だけに置き、`src/` と `fault-injection` feature は広げない（DPOL-30〜32）。
struct M6Store {
    store: Store,
}

impl M6Store {
    fn new(pool: &PgPool) -> Self {
        Self {
            store: Store::new(pool),
        }
    }

    async fn redeem(
        &self,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
        stop: Option<RedeemInjection>,
    ) -> Result<(), StoreError> {
        let (change, records) = redemption.into_parts();
        let kinds: Option<Vec<&'static str>> = records
            .iter()
            .map(|r| match r.kind() {
                ChangeKind::PrincipalCreation => Some("principal_creation"),
                _ => None,
            })
            .collect();
        let kinds = kinds.ok_or(StoreError::Unknown)?;
        // SECR-4・SECR-16: expose はハッシュ化の直前だけ。
        let hash = ring::digest::digest(
            &ring::digest::SHA256,
            change.invitation().secret().expose().as_bytes(),
        )
        .as_ref()
        .to_vec();
        let pool = &self.store.pool;
        let principal = change.principal().as_bytes();
        let unknown = |_: sqlx::Error| StoreError::Unknown;
        let injected = Err(StoreError::Unknown);
        let consumed: Vec<(String,)> = sqlx::query_as(CONSUME)
            .bind(&hash)
            .bind(now_ms)
            .fetch_all(pool)
            .await
            .map_err(unknown)?;
        let [(contact,)] = consumed.as_slice() else {
            // 未消費で期限切れのときだけ `Expired`（連絡先の有無によらず）。
            let row: Option<(bool, i64)> = sqlx::query_as(
                "SELECT consumed, expires_at_ms FROM invitations WHERE secret_sha256 = $1",
            )
            .bind(&hash)
            .fetch_optional(pool)
            .await
            .map_err(unknown)?;
            return Err(StoreError::Rejected(match row {
                Some((false, exp)) if now_ms >= exp => Rejection::Expired,
                _ => Rejection::AlreadyConsumed,
            }));
        };
        if stop == Some(RedeemInjection::AfterConsume) {
            return injected;
        }
        sqlx::query("INSERT INTO principals (principal_id) VALUES ($1)")
            .bind(principal)
            .execute(pool)
            .await
            .map_err(unknown)?;
        if stop == Some(RedeemInjection::AfterPrincipal) {
            return injected;
        }
        sqlx::query("INSERT INTO credentials (credential_id, principal_id) VALUES ($1, $2)")
            .bind(change.first_credential().credential_id().as_bytes())
            .bind(principal)
            .execute(pool)
            .await
            .map_err(unknown)?;
        if stop == Some(RedeemInjection::AfterCredential) {
            return injected;
        }
        sqlx::query(
            "INSERT INTO principal_contacts (principal_id, contact, at_ms, contact_key) \
            VALUES ($1, $2, $3, lower($2))",
        )
        .bind(principal)
        .bind(contact)
        .bind(now_ms)
        .execute(pool)
        .await
        .map_err(unknown)?;
        if stop == Some(RedeemInjection::AfterContact) {
            return injected;
        }
        sqlx::query(
            "INSERT INTO principal_roles (principal_id, role, at_ms) VALUES ($1, 'member', $2)",
        )
        .bind(principal)
        .bind(now_ms)
        .execute(pool)
        .await
        .map_err(unknown)?;
        if stop == Some(RedeemInjection::AfterRole) {
            return injected;
        }
        sqlx::query(concat!(
            "INSERT INTO registration_attempts ",
            "(state_id, invitation_sha256, principal_id, credential_id, binding_sha256, at_ms) ",
            "VALUES ($1, $2, $3, $4, $5, $6)"
        ))
        .bind(change.state().as_bytes())
        .bind(&hash)
        .bind(principal)
        .bind(change.first_credential().credential_id().as_bytes())
        .bind(sha256(change.binding().secret()))
        .bind(now_ms)
        .execute(pool)
        .await
        .map_err(unknown)?;
        if stop == Some(RedeemInjection::AfterAttempt) {
            return injected;
        }
        for kind in kinds {
            sqlx::query("INSERT INTO change_records (principal_id, kind) VALUES ($1, $2)")
                .bind(principal)
                .bind(kind)
                .execute(pool)
                .await
                .map_err(unknown)?;
        }
        if stop == Some(RedeemInjection::BeforeCommit) {
            return injected;
        }
        Ok(())
    }
}

impl InvitationStore for M6Store {
    fn find_invitation(
        &self,
        invitation: &fandhe_auth_core::db_contract::PresentedInvitation,
    ) -> impl std::future::Future<
        Output = Result<
            fandhe_auth_core::invitation::InviteRecord,
            fandhe_auth_core::db_contract::StoreError,
        >,
    > + Send {
        self.store.inner.find_invitation(invitation)
    }
    fn record_registration_attempt(
        &self,
        attempt: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::RegistrationAttempt,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        self.store.inner.record_registration_attempt(attempt)
    }
    fn match_registration_attempt(
        &self,
        replay: &fandhe_auth_core::db_contract::RegistrationReplay,
    ) -> impl std::future::Future<
        Output = Result<
            Option<fandhe_auth_core::db_contract::PrincipalId>,
            fandhe_auth_core::db_contract::StoreError,
        >,
    > + Send {
        self.store.inner.match_registration_attempt(replay)
    }
    fn redeem_reinvitation(
        &self,
        redemption: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::ReinvitationRedemption,
        >,
        now_ms: i64,
    ) -> impl std::future::Future<
        Output = Result<fandhe_auth_core::db_contract::PrincipalId, StoreError>,
    > + Send {
        self.store.inner.redeem_reinvitation(redemption, now_ms)
    }
    fn redeem_invitation(
        &self,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.redeem(redemption, now_ms, None)
    }
}

impl InvitationSeed for M6Store {
    fn seed_invitation(
        &self,
        invitation: &PresentedInvitation,
        expires_at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.store.seed_invitation(invitation, expires_at_ms)
    }
}

impl InvitationContactSeed for M6Store {
    fn seed_invitation_with_contact(
        &self,
        invitation: &PresentedInvitation,
        contact: &Contact,
        expires_at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.store
            .seed_invitation_with_contact(invitation, contact, expires_at_ms)
    }
}

impl InvitationInterruptedRedeem for M6Store {
    fn redeem_invitation_interrupted(
        &self,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
        at: RedeemInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.redeem(redemption, now_ms, Some(at))
    }
}

impl InvitationReadBack for M6Store {
    fn read_redeemed_contact(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<Option<String>, StoreError>> + Send {
        self.store.read_redeemed_contact(principal)
    }

    fn count_redemption_effects(
        &self,
        principals: &[PrincipalId],
    ) -> impl Future<Output = Result<RedemptionEffects, StoreError>> + Send {
        self.store.count_redemption_effects(principals)
    }
}

fn sha256(secret: &SecretString) -> Vec<u8> {
    // SECR-16: expose はハッシュ化の直前だけ。
    ring::digest::digest(&ring::digest::SHA256, secret.expose().as_bytes())
        .as_ref()
        .to_vec()
}

/// 準備専用の招待の発行者（`seed_invitation`）の行を除いて数える。
macro_rules! count_principals {
    () => {
        "SELECT count(*) FROM principals WHERE principal_id <> convert_to('seed-invitation-issuer', 'UTF8')"
    };
}
macro_rules! count_principal_roles {
    () => {
        "SELECT count(*) FROM principal_roles WHERE principal_id <> convert_to('seed-invitation-issuer', 'UTF8')"
    };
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
    // 64 本が別の接続から同時に出るよう、接続数を並列数に合わせる。
    let pool = PgPoolOptions::new()
        .max_connections(64)
        .connect_with(opts)
        .await
        .expect("connect");
    install_session_schema(&pool).await.expect("session schema");
    install_invitation_schema(&pool).await.expect("schema");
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
async fn injection_and_concurrent_cases_pass_on_postgres() {
    let (running, pool) = start().await;

    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &contract::invitation::cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (7, 0));

    // 注入 300 + 同時 100 + 再試行 700 + 連絡先つきの同時 100 + IDLK-26 の連絡先なし 100・連絡先つきの対照 100。
    // AUDB-15 の重複は試行 10 × 4 種で、招待 80（未消費で残るのは連絡先の重複の 10）・本人 70。
    // 大文字小文字の変種は試行 10 で、招待 40（未消費で残るのは変種の 20）・本人 20（元の値と電話番号）。
    // 同時の受諾は試行 10 × 64 件で、招待 640（未消費で残るのは負けた 630）・本人 10。
    // 未消費で残るのは連絡先なしの 100 と上の 10・20・630 だけ。本人・credential・記録・role・冪等の記録・連絡先は 1 件ずつ。
    assert_eq!(
        count(&pool, "SELECT count(*) FROM invitations").await,
        2_160
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM invitations WHERE consumed = FALSE"
        )
        .await,
        760
    );
    for sql in [
        count_principals!(),
        "SELECT count(*) FROM credentials",
        "SELECT count(*) FROM change_records",
        count_principal_roles!(),
        "SELECT count(*) FROM registration_attempts",
    ] {
        assert_eq!(count(&pool, sql).await, 1_400);
    }
    assert_eq!(
        count(&pool, "SELECT count(*) FROM principal_contacts").await,
        1_400
    );

    pool.close().await;
    running.stop().expect("stops");
}

/// 発行の契約ケース（LIFE-7・SESS-38）を流し、招待の表の文字列・JSON の列が連絡先だけであることを確かめる（SECR-1）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn issue_cases_pass_on_reference_impl() {
    let (running, pool) = start().await;

    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &contract::invitation::issue::issue_cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (12, 0));

    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &contract::invitation::issue::issue_contact_cases(),
    )
    .await;
    assert_eq!((report.executed(), report.failed()), (4, 0));

    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &contract::invitation::issue::issue_role_cases(),
    )
    .await;
    assert_eq!((report.executed(), report.failed()), (4, 0));

    let text_columns: Vec<String> = sqlx::query_scalar(concat!(
        "SELECT column_name::text FROM information_schema.columns ",
        "WHERE table_schema = 'public' AND table_name = 'invitations' ",
        "AND data_type IN ('text', 'character varying', 'json', 'jsonb') ",
        "ORDER BY column_name"
    ))
    .fetch_all(&pool)
    .await
    .expect("columns");
    assert_eq!(text_columns, ["contact", "handle", "role"]);

    pool.close().await;
    running.stop().expect("stops");
}

/// 発行した本人の失格と、取り消し・一覧の契約ケース（`LIFE-10`・`HOST-11`・`HOST-14`。#8169）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn issuer_and_revoke_cases_pass_on_reference_impl() {
    let (running, pool) = start().await;

    let report = run_cases("adapter-pg", || Store::new(&pool), &issuer_cases()).await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!(report.executed(), 4);
    let failed: Vec<_> = report
        .outcomes()
        .iter()
        .filter_map(|o| Some((o.id(), o.failure()?)))
        .collect();
    assert!(failed.is_empty(), "{failed:?}");

    // 陰性対照: 発行者を確かめない消費は、失格と発行者なしのケースで落ちる。
    let without_check = || {
        let mut store = Store::new(&pool);
        store.consume_as_m6 = true;
        store
    };
    let report = run_cases("adapter-pg-mutant", without_check, &issuer_cases()).await;
    let failed: Vec<_> = report
        .outcomes()
        .iter()
        .filter(|o| o.failure().is_some())
        .map(|o| o.id())
        .collect();
    for id in [
        "LIFE-10/redeem-issuer-disqualified",
        "LIFE-10/redeem-without-issuer",
    ] {
        assert!(failed.contains(&id), "{failed:?}");
    }

    let report = run_cases("adapter-pg", || Store::new(&pool), &revoke_cases()).await;
    assert_eq!(report.executed(), 14);
    let failed: Vec<_> = report
        .outcomes()
        .iter()
        .filter_map(|o| Some((o.id(), o.failure()?)))
        .collect();
    assert!(failed.is_empty(), "{failed:?}");

    pool.close().await;
    running.stop().expect("stops");
}

/// 拒否した発行は、発行者の状態の行も残さない（`HOST-11`。#8169）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn refused_issue_leaves_no_issuer_state_row() {
    use fandhe_auth_core::db_contract::{
        ActingSessionCondition, AuthenticatedSession, Contact, InvitationHandle,
        InvitationIssuance, InvitationStore, PresentedInvitation, SessionId,
    };
    let (running, pool) = start().await;

    let who = PrincipalId::new(b"refused-issuer".to_vec()).expect("principal");
    let session = SessionId::new(common::rand_secret()).expect("session");
    let issuance = InvitationIssuance::new(
        ActingSessionCondition::new(AuthenticatedSession::new(session, who), 1_000),
        PresentedInvitation::new(SecretString::new(common::rand_secret())).expect("invitation"),
        Contact::new("refused@example.com".to_owned()).expect("contact"),
        2_000,
    )
    .expect("issuance")
    .with_handle(InvitationHandle::new("A".repeat(22)).expect("handle"));
    assert_eq!(
        PgInvitationStore::new(pool.clone())
            .issue_invitation(Recorded::new(issuance, ChangeKind::Issuance))
            .await,
        Err(StoreError::Rejected(Rejection::AlreadyConsumed))
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM principal_ledger_states").await,
        0
    );

    pool.close().await;
    running.stop().expect("stops");
}

/// 招待の行の role が知らない値のとき、消費は拒否され、招待は未消費のままで本人も作られない（LIFE-10・AUDB-28）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn redeeming_a_broken_role_changes_nothing() {
    let (running, pool) = start().await;
    let store = PgInvitationStore::new(pool.clone());
    let secret = common::rand_secret();
    let invitation =
        || PresentedInvitation::new(SecretString::new(secret.clone())).expect("non-empty");
    let redemption = || {
        Recorded::new(
            InvitationRedemption::new(
                invitation(),
                PrincipalId::new(vec![0xD1]).expect("principal"),
                CredentialId::new(vec![0xD2]).expect("credential"),
                WebauthnStateId::new(vec![0xD3]).expect("state"),
                RegistrationBinding::new(SecretString::new(common::rand_secret()))
                    .expect("binding"),
            ),
            ChangeKind::PrincipalCreation,
        )
    };
    let contact =
        Contact::new(format!("u{}@example.invalid", common::rand_secret())).expect("contact");
    store
        .seed_invitation_with_contact(&invitation(), &contact, 1_000_000)
        .await
        .expect("seed");
    // 列の CHECK を外して、知らない値の行を作る。
    sqlx::query("ALTER TABLE invitations DROP CONSTRAINT invitations_role_value")
        .execute(&pool)
        .await
        .expect("drop constraint");
    sqlx::query("UPDATE invitations SET role = 'unknown'")
        .execute(&pool)
        .await
        .expect("break the role");

    assert_eq!(
        store.redeem_invitation(redemption(), 1_000).await,
        Err(StoreError::Unknown)
    );
    for sql in [
        count_principals!(),
        "SELECT count(*) FROM credentials",
        "SELECT count(*) FROM change_records",
        "SELECT count(*) FROM principal_contacts",
        count_principal_roles!(),
        "SELECT count(*) FROM registration_attempts",
    ] {
        assert_eq!(count(&pool, sql).await, 0, "{sql}");
    }
    let unconsumed = "SELECT count(*) FROM invitations WHERE consumed = FALSE";
    assert_eq!(count(&pool, unconsumed).await, 1);

    // 陽性対照: 値を戻せば同じ招待を消費できる。
    sqlx::query("UPDATE invitations SET role = 'member'")
        .execute(&pool)
        .await
        .expect("restore the role");
    assert_eq!(store.redeem_invitation(redemption(), 1_000).await, Ok(()));
    assert_eq!(count(&pool, unconsumed).await, 0);

    pool.close().await;
    running.stop().expect("stops");
}

/// 再招待の契約ケース（AUDB-49）を流す。再招待は本人を作らないので、表の本人の行数は消費した招待の数と一致する。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn reinvitation_cases_pass_on_reference_impl() {
    let (running, pool) = start().await;

    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &contract::invitation::reinvitation_cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (3, 0));

    // 本人は招待の消費だけが作る。流れ 10・拒否 10 × 2・同時 100 の計 130 人（P2 を含む）。
    assert_eq!(count(&pool, count_principals!()).await, 130);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM invitations WHERE consumed = FALSE"
        )
        .await,
        0
    );

    pool.close().await;
    running.stop().expect("stops");
}

/// 登録の再送の照合の契約ケース（LIFE-11・THRT-25）を流す。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn replay_cases_pass_on_reference_impl() {
    let (running, pool) = start().await;

    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &contract::invitation::replay::replay_cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (4, 0));

    // 1 回につき本人は一致 1・混ぜ合わせ 2・期限 1・記録 2。冪等の記録と変更記録は単独の記録の分が 1 増える。
    assert_eq!(count(&pool, count_principals!()).await, 60);
    for sql in [
        "SELECT count(*) FROM registration_attempts",
        "SELECT count(*) FROM change_records",
    ] {
        assert_eq!(count(&pool, sql).await, 70);
    }
    // 期限切れで拒んだ招待だけが未消費で残る。
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM invitations WHERE consumed = FALSE"
        )
        .await,
        10
    );

    pool.close().await;
    running.stop().expect("stops");
}

/// 注入点ごとに 100 回、注入つきの消費の直後に表の件数が変わらず、招待が未消費のままであること（AUDB-14）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn injection_leaves_no_partial_rows_on_postgres() {
    let (running, pool) = start().await;
    let store = PgInvitationStore::new(pool.clone());

    for (n, at) in [
        InvitationFault::AfterConsume,
        InvitationFault::AfterPrincipal,
        InvitationFault::AfterCredential,
        InvitationFault::AfterContact,
        InvitationFault::AfterRole,
        InvitationFault::AfterAttempt,
        InvitationFault::BeforeCommit,
    ]
    .into_iter()
    .enumerate()
    {
        for attempt in 0..100u32 {
            // SECR-23: 招待の値は実行ごとに変わる値から作る。
            let r = std::collections::hash_map::RandomState::new()
                .build_hasher()
                .finish();
            let secret = SecretString::new(format!("{n}{attempt}{r:016x}"));
            let inv = |s: &SecretString| {
                PresentedInvitation::new(SecretString::new(s.expose().to_owned()))
                    .expect("non-empty")
            };
            let mut p = vec![0xC1, n as u8];
            p.extend_from_slice(&attempt.to_be_bytes());
            let mut c = p.clone();
            c[0] = 0xC2;
            let mut st = p.clone();
            st[0] = 0xC3;
            let redemption = Recorded::new(
                InvitationRedemption::new(
                    inv(&secret),
                    PrincipalId::new(p).expect("principal"),
                    CredentialId::new(c).expect("credential"),
                    WebauthnStateId::new(st).expect("state"),
                    RegistrationBinding::new(SecretString::new(format!("b{}", secret.expose())))
                        .expect("binding"),
                ),
                ChangeKind::PrincipalCreation,
            );
            // 連絡先は実行時に作り、予約済みの無効なドメインを使う（SECR-23）。
            let contact = Contact::new(format!("u{r:016x}@example.invalid")).expect("contact");
            store
                .seed_invitation_with_contact(&inv(&secret), &contact, 1_000_000)
                .await
                .expect("seed");

            let before = [
                count(&pool, count_principals!()).await,
                count(&pool, "SELECT count(*) FROM credentials").await,
                count(&pool, "SELECT count(*) FROM change_records").await,
                count(&pool, "SELECT count(*) FROM principal_contacts").await,
                count(&pool, count_principal_roles!()).await,
                count(&pool, "SELECT count(*) FROM registration_attempts").await,
                count(
                    &pool,
                    "SELECT count(*) FROM invitations WHERE consumed = FALSE",
                )
                .await,
            ];
            let r = store
                .redeem_invitation_interrupted(redemption, 1_000, at)
                .await;
            assert_eq!(r, Err(StoreError::Unknown));
            let after = [
                count(&pool, count_principals!()).await,
                count(&pool, "SELECT count(*) FROM credentials").await,
                count(&pool, "SELECT count(*) FROM change_records").await,
                count(&pool, "SELECT count(*) FROM principal_contacts").await,
                count(&pool, count_principal_roles!()).await,
                count(&pool, "SELECT count(*) FROM registration_attempts").await,
                count(
                    &pool,
                    "SELECT count(*) FROM invitations WHERE consumed = FALSE",
                )
                .await,
            ];
            assert_eq!(before, after, "partial rows at {at:?} attempt {attempt}");
        }
    }

    pool.close().await;
    running.stop().expect("stops");
}

/// 変異 M6-1 を PostgreSQL で流すと、注入のケースと再試行のケースだけが不合格になること（ADB-6・AUDB-53）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn m6_1_is_caught_by_the_injection_case() {
    let (running, pool) = start().await;

    let report = run_cases(
        "adapter-pg-m6-1",
        || M6Store::new(&pool),
        &contract::invitation::cases(),
    )
    .await;
    let failed: Vec<usize> = (0..report.executed())
        .filter(|i| report.outcomes()[*i].failure().is_some())
        .collect();
    assert_eq!(report.executed(), 7);
    assert_eq!(failed, vec![0, 2, 5, 6]);

    pool.close().await;
    running.stop().expect("stops");
}

/// 招待の照会の契約ケース（#7982。LIFE-4・IDLK-26・AUDB-16）を流す。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn lookup_cases_pass_on_reference_impl() {
    let (running, pool) = start().await;

    let report = run_cases(
        "adapter-pg",
        || Store::new(&pool),
        &contract::invitation::lookup::lookup_cases(),
    )
    .await;
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((report.executed(), report.failed()), (5, 0));

    pool.close().await;
    running.stop().expect("stops");
}

/// 台帳の再適用を通した停止・再開・削除と、その前後の招待（`LIFE-10`・`ORST-5`。#8169）。
mod ledger_reapply {
    use super::*;
    use fandhe_auth_adapter_pg::{
        PgLedgerApplicationStore, PgTombstoneLedger, install_ledger_application_schema,
        install_tombstone_ledger_schema,
    };
    use fandhe_auth_core::db_contract::{
        AuthenticatedSession, ChangeKind, PrincipalResumption, PrincipalStateSnapshot,
        PrincipalStateStore, PrincipalSuspension, SessionId,
    };
    use fandhe_auth_core::db_contract::{
        LedgerActor, LedgerApplicationStore, LedgerApplyError, LedgerChange, LedgerGaps, LedgerId,
        LedgerIdRegistration, LedgerReapplyBatch, LedgerReapplyReport, LedgerRecord, LedgerSeq,
        LedgerSeqMatch, LedgerTip, LedgerWriterId, NewLedgerEntry, RegistrationAttempt,
        RegistrationReplay, ReinvitationRedemption, TombstoneLedger,
    };
    use fandhe_auth_core::invitation::InviteRecord;
    use fandhe_auth_db_tests::contract::ledger_invitations::LedgerInvitationSeed;
    use fandhe_auth_db_tests::contract::principal_state::PrincipalStateSeed;
    use fandhe_auth_db_tests::suite;
    use std::num::NonZeroU32;

    /// 台帳・再適用・招待の参照実装を 1 つにまとめた包み。
    struct LedgerInvitations {
        ledger: PgTombstoneLedger,
        application: PgLedgerApplicationStore,
        invitations: PgInvitationStore,
        pool: PgPool,
    }

    impl TombstoneLedger for LedgerInvitations {
        async fn append_ledger_entry(
            &self,
            entry: &NewLedgerEntry,
        ) -> Result<LedgerReceipt, StoreError> {
            self.ledger.append_ledger_entry(entry).await
        }

        async fn ledger_head(&self) -> Result<LedgerHead, StoreError> {
            self.ledger.ledger_head().await
        }

        async fn read_ledger_records_after(
            &self,
            after: Option<LedgerSeq>,
            limit: NonZeroU32,
        ) -> Result<LedgerPage, StoreError> {
            self.ledger.read_ledger_records_after(after, limit).await
        }
    }

    impl LedgerApplicationStore for LedgerInvitations {
        async fn register_ledger_id(
            &self,
            id: LedgerId,
        ) -> Result<LedgerIdRegistration, StoreError> {
            self.application.register_ledger_id(id).await
        }

        async fn registered_ledger_id(&self) -> Result<Option<LedgerId>, StoreError> {
            self.application.registered_ledger_id().await
        }

        async fn applied_ledger_seq(&self) -> Result<Option<LedgerSeq>, StoreError> {
            self.application.applied_ledger_seq().await
        }

        async fn reapply_ledger_records(
            &self,
            batch: &LedgerReapplyBatch,
        ) -> Result<LedgerReapplyReport, LedgerApplyError> {
            self.application.reapply_ledger_records(batch).await
        }

        async fn apply_ledger_mark(&self, mark: &LedgerRecord) -> Result<(), LedgerApplyError> {
            self.application.apply_ledger_mark(mark).await
        }

        async fn settle_ledger_gaps(&self, gaps: &LedgerGaps) -> Result<(), LedgerApplyError> {
            self.application.settle_ledger_gaps(gaps).await
        }

        async fn confirmed_ledger_seq(&self) -> Result<Option<LedgerSeq>, StoreError> {
            self.application.confirmed_ledger_seq().await
        }

        async fn advance_confirmed_ledger_seq(
            &self,
            tip: LedgerTip,
        ) -> Result<LedgerSeqMatch, StoreError> {
            self.application.advance_confirmed_ledger_seq(tip).await
        }
    }

    impl InvitationStore for LedgerInvitations {
        async fn redeem_invitation(
            &self,
            redemption: Recorded<InvitationRedemption>,
            now_ms: i64,
        ) -> Result<(), StoreError> {
            self.invitations.redeem_invitation(redemption, now_ms).await
        }

        async fn redeem_reinvitation(
            &self,
            redemption: Recorded<ReinvitationRedemption>,
            now_ms: i64,
        ) -> Result<PrincipalId, StoreError> {
            self.invitations
                .redeem_reinvitation(redemption, now_ms)
                .await
        }

        async fn record_registration_attempt(
            &self,
            attempt: Recorded<RegistrationAttempt>,
        ) -> Result<(), StoreError> {
            self.invitations.record_registration_attempt(attempt).await
        }

        async fn match_registration_attempt(
            &self,
            replay: &RegistrationReplay,
        ) -> Result<Option<PrincipalId>, StoreError> {
            self.invitations.match_registration_attempt(replay).await
        }

        async fn find_invitation(
            &self,
            invitation: &PresentedInvitation,
        ) -> Result<InviteRecord, StoreError> {
            self.invitations.find_invitation(invitation).await
        }
    }

    impl LedgerInvitationSeed for LedgerInvitations {
        async fn seed_ledger_invitation(
            &self,
            issuer: &PrincipalId,
            invitation: &PresentedInvitation,
            contact: &Contact,
            expires_at_ms: i64,
        ) -> Result<(), StoreError> {
            self.invitations.seed_issuer(issuer).await?;
            sqlx::query(concat!(
                "INSERT INTO invitations (secret_sha256, expires_at_ms, contact, issuer_principal_id) ",
                "VALUES ($1, $2, $3, $4)"
            ))
            .bind(sha256(invitation.secret()))
            .bind(expires_at_ms)
            .bind(contact.as_str())
            .bind(issuer.as_bytes())
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(|_| StoreError::Unknown)
        }
    }

    impl PrincipalStateStore for LedgerInvitations {
        async fn principal_state(
            &self,
            principal: &PrincipalId,
        ) -> Result<Option<PrincipalStateSnapshot>, StoreError> {
            PgPrincipalStateStore::new(self.pool.clone())
                .principal_state(principal)
                .await
        }

        async fn suspend_principal(
            &self,
            change: Recorded<PrincipalSuspension>,
        ) -> Result<(), StoreError> {
            PgPrincipalStateStore::new(self.pool.clone())
                .suspend_principal(change)
                .await
        }

        async fn resume_principal(
            &self,
            change: Recorded<PrincipalResumption>,
        ) -> Result<(), StoreError> {
            PgPrincipalStateStore::new(self.pool.clone())
                .resume_principal(change)
                .await
        }
    }

    impl PrincipalStateSeed for LedgerInvitations {
        async fn seed_state_principal(&self, principal: &PrincipalId) -> Result<(), StoreError> {
            sqlx::query("INSERT INTO principals (principal_id) VALUES ($1)")
                .bind(principal.as_bytes())
                .execute(&self.pool)
                .await
                .map(|_| ())
                .map_err(|_| StoreError::Unknown)
        }

        async fn seed_state_suspension(&self, principal: &PrincipalId) -> Result<(), StoreError> {
            let changed = sqlx::query(concat!(
                "INSERT INTO public.principal_ledger_states (principal_id, state) ",
                "VALUES ($1, 'suspended') ON CONFLICT ((sha256(principal_id))) ",
                "DO UPDATE SET state = 'suspended', state_seq = NULL"
            ))
            .bind(principal.as_bytes())
            .execute(&self.pool)
            .await
            .map_err(|_| StoreError::Unknown)?;
            match changed.rows_affected() {
                1 => Ok(()),
                _ => Err(StoreError::Unknown),
            }
        }

        async fn seed_state_session(
            &self,
            principal: &PrincipalId,
            expires_at_ms: i64,
        ) -> Result<AuthenticatedSession, StoreError> {
            let value = common::rand_secret();
            let id = SessionId::new(value.clone()).ok_or(StoreError::Unknown)?;
            PgSessionStore::new(self.pool.clone())
                .seed_standard_session(&id, NOW, NOW, expires_at_ms)
                .await?;
            sqlx::query(concat!(
                "INSERT INTO session_principals (session_row_id, principal_id) ",
                "SELECT row_id, $2 FROM auth_sessions WHERE session_id_sha256 = $1"
            ))
            .bind(sha256(&SecretString::new(value)))
            .bind(principal.as_bytes())
            .execute(&self.pool)
            .await
            .map_err(|_| StoreError::Unknown)?;
            Ok(AuthenticatedSession::new(id, principal.clone()))
        }

        async fn read_state_key_revocation(
            &self,
            principal: &PrincipalId,
        ) -> Result<Option<LedgerSeq>, StoreError> {
            let seq: Option<Option<i64>> = sqlx::query_scalar(concat!(
                "SELECT api_keys_revoked_seq FROM public.principal_ledger_states ",
                "WHERE principal_id = $1"
            ))
            .bind(principal.as_bytes())
            .fetch_optional(&self.pool)
            .await
            .map_err(|_| StoreError::Unknown)?;
            seq.flatten()
                .map(|seq| LedgerSeq::new(seq).ok_or(StoreError::Unknown))
                .transpose()
        }

        async fn read_state_records(
            &self,
            principal: &PrincipalId,
        ) -> Result<Vec<ChangeKind>, StoreError> {
            let kinds: Vec<String> =
                sqlx::query_scalar("SELECT kind FROM change_records WHERE principal_id = $1")
                    .bind(principal.as_bytes())
                    .fetch_all(&self.pool)
                    .await
                    .map_err(|_| StoreError::Unknown)?;
            kinds
                .iter()
                .map(|kind| match kind.as_str() {
                    "suspension" => Ok(ChangeKind::Suspension),
                    "resumption" => Ok(ChangeKind::Resumption),
                    "revocation" => Ok(ChangeKind::Revocation),
                    _ => Err(StoreError::Unknown),
                })
                .collect()
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "requires docker (dev/postgres); run via make it-db"]
    async fn principal_state_contract_table_passes() {
        let (running, pool) = prepare().await;
        install_tombstone_ledger_schema(&pool)
            .await
            .expect("tombstone ledger schema");
        // 台帳の ID の登録はケースごとに新しい保存先が要るので、ケースごとにデータベースを作り直す。
        let mut pools = Vec::new();
        for (name, create) in STATE_DATABASES {
            pools.push(fresh_database(&pool, name, create).await);
        }
        let next = std::sync::atomic::AtomicUsize::new(0);
        let report = suite::principal_state_report("adapter-pg", || {
            let pool = pools[next.fetch_add(1, std::sync::atomic::Ordering::SeqCst)].clone();
            LedgerInvitations {
                ledger: PgTombstoneLedger::new(pool.clone()),
                application: PgLedgerApplicationStore::new(pool.clone()),
                invitations: PgInvitationStore::new(pool.clone()),
                pool,
            }
        })
        .await;
        report.assert_clean();
        assert_eq!((report.executed(), report.failed()), (24, 0));
        for pool in pools {
            pool.close().await;
        }
        pool.close().await;
        running.stop().expect("stops");
    }

    /// ケース 1 件ずつのデータベース名と作成の文（文は固定の文字列。AUDB-44）。
    macro_rules! state_databases {
        ($($n:literal)*) => {
            [$((
                concat!("principal_state_", $n),
                concat!("CREATE DATABASE principal_state_", $n),
            )),*]
        };
    }
    const STATE_DATABASES: [(&str, &str); 24] =
        state_databases!(0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23);

    /// 同じインスタンスに、表を置いた空のデータベースを作る。
    async fn fresh_database(admin: &PgPool, name: &str, create: &'static str) -> PgPool {
        sqlx::query(create)
            .execute(admin)
            .await
            .expect("create database");
        let opts = (*admin.connect_options()).clone().database(name);
        let pool = PgPoolOptions::new()
            .max_connections(4)
            .connect_with(opts)
            .await
            .expect("connect");
        install_session_schema(&pool).await.expect("session schema");
        install_invitation_schema(&pool).await.expect("schema");
        install_ledger_application_schema(&pool)
            .await
            .expect("ledger schema");
        install_tombstone_ledger_schema(&pool)
            .await
            .expect("tombstone ledger schema");
        pool
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "requires docker (dev/postgres); run via make it-db"]
    async fn ledger_invitation_contract_table_passes() {
        let (running, pool) = prepare().await;
        install_tombstone_ledger_schema(&pool)
            .await
            .expect("tombstone ledger schema");
        let report = suite::ledger_invitations_report("adapter-pg", || LedgerInvitations {
            ledger: PgTombstoneLedger::new(pool.clone()),
            application: PgLedgerApplicationStore::new(pool.clone()),
            invitations: PgInvitationStore::new(pool.clone()),
            pool: pool.clone(),
        })
        .await;
        report.assert_clean();
        assert_eq!((report.executed(), report.failed()), (5, 0));
        pool.close().await;
        running.stop().expect("stops");
    }

    const NOW: i64 = 1_000;
    const EXPIRES: i64 = 1_000_000;

    fn issuer() -> PrincipalId {
        PrincipalId::new(vec![0xE1]).expect("principal")
    }

    fn record(seq: i64, change: LedgerChange) -> LedgerRecord {
        LedgerRecord::new(
            crate::ledger_rows::ROWS_LEDGER,
            LedgerSeq::new(seq).expect("seq"),
            change,
            Some(LedgerActor::Principal(issuer())),
            seq,
            Some(LedgerWriterId::new([7; 16])),
        )
    }

    async fn reapply(pool: &PgPool, records: Vec<LedgerRecord>) {
        let batch = crate::ledger_rows::batch_of(None, records);
        let registered = PgLedgerApplicationStore::new(pool.clone())
            .register_ledger_id(crate::ledger_rows::ROWS_LEDGER)
            .await
            .expect("register");
        assert_eq!(registered, LedgerIdRegistration::Registered);
        let report = PgLedgerApplicationStore::new(pool.clone())
            .reapply_ledger_records(&batch)
            .await
            .expect("reapply");
        assert_eq!(report.halted_at_skipped(), None);
    }

    /// 発行者が `issuer()` の未消費の招待を 1 件置く。返すのは招待の値。
    async fn invite(pool: &PgPool) -> String {
        PgInvitationStore::new(pool.clone())
            .seed_issuer(&issuer())
            .await
            .expect("issuer");
        let value = common::rand_secret();
        sqlx::query(concat!(
            "INSERT INTO invitations (secret_sha256, expires_at_ms, contact, issuer_principal_id) ",
            "VALUES ($1, $2, $3, $4)"
        ))
        .bind(sha256(&SecretString::new(value.clone())))
        .bind(EXPIRES)
        .bind(format!("u{}@example.invalid", common::rand_secret()))
        .bind(issuer().as_bytes().to_vec())
        .execute(pool)
        .await
        .expect("seed");
        value
    }

    async fn redeem(pool: &PgPool, n: u8, value: &str) -> Result<(), StoreError> {
        let redemption = InvitationRedemption::new(
            PresentedInvitation::new(SecretString::new(value.to_owned())).expect("invitation"),
            PrincipalId::new(vec![0xD1, n]).expect("principal"),
            CredentialId::new(vec![0xD2, n]).expect("credential"),
            WebauthnStateId::new(vec![0xD3, n]).expect("state"),
            RegistrationBinding::new(SecretString::new(common::rand_secret())).expect("binding"),
        );
        PgInvitationStore::new(pool.clone())
            .redeem_invitation(
                Recorded::new(redemption, ChangeKind::PrincipalCreation),
                NOW,
            )
            .await
    }

    async fn refused_and_nothing_created(pool: &PgPool, value: &str) {
        assert_eq!(
            redeem(pool, 1, value).await,
            Err(StoreError::Rejected(Rejection::AlreadyConsumed))
        );
        assert_eq!(count(pool, count_principals!()).await, 1, "issuer only");
    }

    async fn prepare() -> (fandhe_auth_it_harness::RunningHarness, PgPool) {
        let (running, pool) = start().await;
        install_ledger_application_schema(&pool)
            .await
            .expect("ledger schema");
        (running, pool)
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "requires docker (dev/postgres); run via make it-db"]
    async fn suspension_and_reactivation_in_one_batch_revoke_earlier_invitations() {
        let (running, pool) = prepare().await;
        let old = invite(&pool).await;
        reapply(
            &pool,
            vec![
                record(1, LedgerChange::principal_suspension(issuer())),
                record(2, LedgerChange::principal_reactivation(issuer())),
            ],
        )
        .await;
        refused_and_nothing_created(&pool, &old).await;
        pool.close().await;
        running.stop().expect("stops");
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "requires docker (dev/postgres); run via make it-db"]
    async fn an_older_suspension_arriving_after_reactivation_revokes_invitations() {
        let (running, pool) = prepare().await;
        let old = invite(&pool).await;
        reapply(
            &pool,
            vec![record(5, LedgerChange::principal_reactivation(issuer()))],
        )
        .await;
        reapply(
            &pool,
            vec![record(4, LedgerChange::principal_suspension(issuer()))],
        )
        .await;
        let state: String = sqlx::query_scalar("SELECT state FROM principal_ledger_states")
            .fetch_one(&pool)
            .await
            .expect("state");
        assert_eq!(
            state, "active",
            "the older record must not change the state"
        );
        refused_and_nothing_created(&pool, &old).await;
        pool.close().await;
        running.stop().expect("stops");
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "requires docker (dev/postgres); run via make it-db"]
    async fn a_deletion_revokes_invitations() {
        let (running, pool) = prepare().await;
        let old = invite(&pool).await;
        reapply(
            &pool,
            vec![record(1, LedgerChange::principal_deletion(issuer()))],
        )
        .await;
        refused_and_nothing_created(&pool, &old).await;
        pool.close().await;
        running.stop().expect("stops");
    }

    /// 適用済みの記録の渡し直しは、復帰の後に出した招待を変えない。
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "requires docker (dev/postgres); run via make it-db"]
    async fn replaying_applied_records_keeps_later_invitations() {
        let (running, pool) = prepare().await;
        let records = || {
            vec![
                record(1, LedgerChange::principal_suspension(issuer())),
                record(2, LedgerChange::principal_reactivation(issuer())),
            ]
        };
        reapply(&pool, records()).await;
        let fresh = invite(&pool).await;
        reapply(&pool, records()).await;
        assert_eq!(redeem(&pool, 2, &fresh).await, Ok(()));
        pool.close().await;
        running.stop().expect("stops");
    }
}

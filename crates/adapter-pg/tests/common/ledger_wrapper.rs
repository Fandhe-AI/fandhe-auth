//! 招待の照会と、台帳・再適用つきの招待の試験が共有する補助（試験専用）。DB の起動と、参照実装の包み。

use fandhe_auth_adapter_pg::{
    PgInvitationStore, PgLedgerApplicationStore, PgTombstoneLedger, install_invitation_schema,
    install_session_schema,
};
use fandhe_auth_core::db_contract::{
    Contact, InvitationRedemption, InvitationStore, LedgerApplicationStore, LedgerApplyError,
    LedgerGapSettlement, LedgerHead, LedgerId, LedgerIdRegistration, LedgerPage,
    LedgerReapplyBatch, LedgerReapplyReport, LedgerReceipt, LedgerRecord, LedgerSeq,
    LedgerSeqMatch, LedgerTip, NewLedgerEntry, PresentedInvitation, PrincipalId, Recorded,
    RegistrationAttempt, RegistrationReplay, ReinvitationRedemption, StoreError, TombstoneLedger,
};
use fandhe_auth_core::invitation::InviteRecord;
use fandhe_auth_db_tests::contract::ledger_invitations::LedgerInvitationSeed;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use std::num::NonZeroU32;

pub fn sha256(secret: &SecretString) -> Vec<u8> {
    // SECR-16: expose はハッシュ化の直前だけ。
    ring::digest::digest(&ring::digest::SHA256, secret.expose().as_bytes())
        .as_ref()
        .to_vec()
}

pub async fn start() -> (fandhe_auth_it_harness::RunningHarness, PgPool) {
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

/// 台帳・再適用・招待の参照実装を 1 つにまとめた包み。
pub struct LedgerInvitations {
    pub ledger: PgTombstoneLedger,
    pub application: PgLedgerApplicationStore,
    pub invitations: PgInvitationStore,
    pub pool: PgPool,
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
    async fn register_ledger_id(&self, id: LedgerId) -> Result<LedgerIdRegistration, StoreError> {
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

    async fn settle_ledger_gaps(
        &self,
        settlement: &LedgerGapSettlement,
    ) -> Result<(), LedgerApplyError> {
        self.application.settle_ledger_gaps(settlement).await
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

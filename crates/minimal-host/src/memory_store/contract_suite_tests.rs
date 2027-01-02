//! 契約ごとの全部流す入口（`fandhe_auth_db_tests::suite`）をメモリ実装に流す（`LIB-6`・`LIB-11`）。
//!
//! ここに無い契約のうち `session` は `contract_session_suite_tests.rs` が入口で流し、失効は `contract_revocation_tests.rs`。残りは入口で流していない。
//! 同じプロセスの中の〔モック〕の結果で、確定に数えない（`ACPT-7`）。

use std::future::poll_fn;
use std::task::Poll;
use std::time::{Duration, Instant};

use fandhe_auth_core::db_contract::{
    AuthCodeBinding, AuthCodeGrant, AuthCodeValue, Contact, CredentialId, InvitationIssuance,
    InvitationRedemption, InvitationRevocation, InvitationStore, IssuedTokenSet,
    PresentedInvitation, PresentedRecoveryCode, PresentedReinvitation, PrincipalId, PrincipalRole,
    Recorded, RecoveryCodeStore, ReinvitationIssuance, ReinvitationRedemption, Rejection,
    StoreError,
};
use fandhe_auth_core::db_contract::{ChangeKind, SessionRevocation, SessionStore};
use fandhe_auth_core::db_contract::{
    CredentialAddition, CredentialRevocation, CredentialStore, OwnSessionRevocation,
    OwnSessionRevoked, RecoveryCodeReissue, RevocationStore,
};
use fandhe_auth_db_tests::contract::acting_change::{InterleavedOperation, InterleavedOutcome};
use fandhe_auth_db_tests::contract::auth_code::injection::{
    self, AuthCodeInterruptedExchange, AuthCodeRecordReadBack,
};
use fandhe_auth_db_tests::contract::credential::additional::CredentialInterleavedAddition;
use fandhe_auth_db_tests::contract::credential::delete_condition::CredentialInterleavedRevocation;
use fandhe_auth_db_tests::contract::invitation::issue::{
    InterleavedWrite, InvitationInterleavedRevocation, InvitationInterruptedIssue,
    InvitationIssueReadBack,
};
use fandhe_auth_db_tests::contract::invitation::issuer::{
    InvitationInterleavedIssuerChange, InvitationIssuerChange, InvitationIssuerSeed,
    InvitationWithoutIssuerSeed, IssuerChange,
};
use fandhe_auth_db_tests::contract::invitation::reinvite::{
    ReinvitationInterleaved, ReinvitationInterruptedIssue, ReinvitationIssueReadBack,
    ReinvitationWithoutIssuerSeed,
};
use fandhe_auth_db_tests::contract::invitation::revoke::{
    InterleavedRevocationRace, InvitationInterleavedInvitationRevocation,
    InvitationInterruptedInvitationRevocation,
};
use fandhe_auth_db_tests::contract::invitation::{
    self, InvitationContactSeed, InvitationInterruptedRedeem, InvitationReadBack, InvitationSeed,
    ReinvitationSeed,
};
use fandhe_auth_db_tests::contract::issuance::IssuanceStopSeed;
use fandhe_auth_db_tests::contract::recovery_code::{
    RecoveryCodeDelayedConsume, RecoveryCodeInterleavedReissue, RecoveryCodeRecordCounts,
    RecoveryCodeRecordReadBack, RecoveryCodeSeed,
};
use fandhe_auth_db_tests::contract::session::OwnRevocationInterleavedChange;
use fandhe_auth_db_tests::suite;

use super::auth_code::ExchangeInjection;
use super::contract_identity_tests::seed_enrolled;
use super::contract_tests::block_on;
use super::digest::sha256;
use super::records::Target;
use super::redemption::RedeemInjection;
use super::{MemoryStore, rejected};

impl IssuanceStopSeed for MemoryStore {
    async fn seed_stop_principal(&self, principal: &PrincipalId) -> Result<(), StoreError> {
        let credential =
            CredentialId::new(principal.as_bytes().to_vec()).ok_or(StoreError::Unknown)?;
        self.atomically(|s| seed_enrolled(s, principal, &credential))
    }
}

impl AuthCodeInterruptedExchange for MemoryStore {
    async fn exchange_auth_code_interrupted(
        &self,
        code: &AuthCodeValue,
        presented: &AuthCodeBinding,
        now_ms: i64,
        issued: Recorded<&IssuedTokenSet>,
        at: injection::ExchangeInjection,
    ) -> Result<AuthCodeGrant, StoreError> {
        use ExchangeInjection as E;
        use injection::ExchangeInjection as P;
        let at = match at {
            P::AfterConsume => E::AfterConsume,
            P::AfterLineageStart => E::AfterLineageStart,
            P::AfterIssue => E::AfterIssue,
            P::AfterIssueRecord => E::AfterIssueRecord,
            P::AfterRevoke => E::AfterRevoke,
            P::AfterLineageRevoke => E::AfterLineageRevoke,
            P::AfterRevocationRecord => E::AfterRevocationRecord,
        };
        MemoryStore::exchange_auth_code_interrupted(self, code, presented, now_ms, issued, at).await
    }
}

impl AuthCodeRecordReadBack for MemoryStore {
    async fn count_records(
        &self,
        code: &AuthCodeValue,
    ) -> Result<injection::RecordCounts, StoreError> {
        let counts = MemoryStore::count_records(self, code).await?;
        Ok(injection::RecordCounts {
            issuance: counts.issuance,
            revocation: counts.revocation,
        })
    }
}

impl RecoveryCodeSeed for MemoryStore {
    async fn seed_recovery_code(&self, code: &PresentedRecoveryCode) -> Result<(), StoreError> {
        self.put_recovery_code(code)
    }
}

impl RecoveryCodeRecordReadBack for MemoryStore {
    async fn recovery_code_record_counts(
        &self,
        principal: &PrincipalId,
    ) -> Result<RecoveryCodeRecordCounts, StoreError> {
        let counts = self.count_recovery_records(principal).await?;
        Ok(RecoveryCodeRecordCounts {
            issuance: counts.issuance,
            revocation: counts.revocation,
        })
    }
}

impl RecoveryCodeDelayedConsume for MemoryStore {
    /// 照合・待ち・条件付きの更新の順で、照合と更新を 1 つのロックで包まない。
    async fn consume_recovery_code_after_delay(
        &self,
        code: &PresentedRecoveryCode,
        delay: Duration,
    ) -> Result<(), StoreError> {
        let owner = self
            .find_recovery_code_owner(code.id(), code.secret())
            .await?;
        if owner.as_ref() != Some(code.principal()) {
            return Err(rejected(Rejection::AlreadyConsumed));
        }
        // 待つ間は `Pending` を返し、同時の消費が照合の後に重なるようにする。混雑で期限を過ぎていても
        // 1 回は返す（返さないと、ほかの消費が照合する前に使い切り、遅延なしの拒否になる）。
        let deadline = Instant::now() + delay;
        let mut yielded = false;
        poll_fn(|cx| {
            if std::mem::replace(&mut yielded, true) && Instant::now() >= deadline {
                Poll::Ready(())
            } else {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        })
        .await;
        self.spend_recovery_code(code)
    }
}

impl InvitationSeed for MemoryStore {
    async fn seed_invitation(
        &self,
        invitation: &PresentedInvitation,
        expires_at_ms: i64,
    ) -> Result<(), StoreError> {
        MemoryStore::seed_invitation(self, invitation, expires_at_ms).await
    }
}

impl InvitationContactSeed for MemoryStore {
    async fn seed_invitation_with_contact(
        &self,
        invitation: &PresentedInvitation,
        contact: &Contact,
        expires_at_ms: i64,
    ) -> Result<(), StoreError> {
        MemoryStore::seed_invitation_with_contact(self, invitation, contact, expires_at_ms).await
    }
}

impl InvitationInterruptedRedeem for MemoryStore {
    async fn redeem_invitation_interrupted(
        &self,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
        at: invitation::RedeemInjection,
    ) -> Result<(), StoreError> {
        use RedeemInjection as R;
        use invitation::RedeemInjection as P;
        let at = match at {
            P::AfterConsume => R::AfterConsume,
            P::AfterPrincipal => R::AfterPrincipal,
            P::AfterCredential => R::AfterCredential,
            P::AfterContact => R::AfterContact,
            P::AfterRole => R::AfterRole,
            P::AfterAttempt => R::AfterAttempt,
            P::BeforeCommit => R::BeforeCommit,
        };
        MemoryStore::redeem_invitation_interrupted(self, redemption, now_ms, at).await
    }
}

impl InvitationReadBack for MemoryStore {
    async fn read_redeemed_contact(
        &self,
        principal: &PrincipalId,
    ) -> Result<Option<String>, StoreError> {
        fandhe_auth_db_tests::contract::principal::PrincipalContactProbe::stored_contact(
            self, principal,
        )
        .await
    }

    async fn count_redemption_effects(
        &self,
        principals: &[PrincipalId],
    ) -> Result<invitation::RedemptionEffects, StoreError> {
        let e = MemoryStore::count_redemption_effects(self, principals).await?;
        Ok(invitation::RedemptionEffects {
            principals: e.principals,
            credentials: e.credentials,
            records: e.records,
            contacts: e.contacts,
            roles: e.roles,
            attempts: e.attempts,
        })
    }
}

impl InvitationIssueReadBack for MemoryStore {
    async fn count_issuer_records(&self, issuer: &PrincipalId) -> Result<usize, StoreError> {
        Ok(self
            .lock()?
            .changes
            .iter()
            .filter(|c| matches!(&c.target, Target::Principal(p) if p == issuer))
            .count())
    }

    async fn count_invitation_rows(
        &self,
        invitation: &PresentedInvitation,
    ) -> Result<usize, StoreError> {
        let key = sha256(invitation.secret());
        Ok(usize::from(self.lock()?.invitations.contains_key(&key)))
    }
}

impl InvitationInterruptedIssue for MemoryStore {
    async fn issue_invitation_interrupted(
        &self,
        issuance: Recorded<InvitationIssuance>,
    ) -> Result<(), StoreError> {
        self.issue(issuance, true)
    }
}

impl InvitationInterleavedRevocation for MemoryStore {
    /// 1 回のロックで確かめて書くので、失効は書き込みの前に並べる。
    async fn issue_invitation_with_interleaved_revocation(
        &self,
        issuance: Recorded<InvitationIssuance>,
    ) -> Result<InterleavedWrite, StoreError> {
        let (change, records) = issuance.into_parts();
        let acting = change.acting_session();
        let revocation = SessionRevocation::new(acting.session().clone(), acting.at_ms());
        self.revoke_session(Recorded::new(revocation, ChangeKind::Revocation))
            .await?;
        let mut kinds = records.iter().map(|r| r.kind());
        let first = kinds.next().ok_or(StoreError::Unknown)?;
        let recorded = kinds.fold(Recorded::new(change, first), Recorded::with_kind);
        Ok(InterleavedWrite {
            revocation_committed_first: true,
            outcome: self.issue(recorded, false),
        })
    }
}

// 1 回のロックで確かめて書くので、割り込ませる操作は書き込みの前に終える。
impl RecoveryCodeInterleavedReissue for MemoryStore {
    async fn reissue_recovery_codes_with_interleaved_change<'a>(
        &'a self,
        reissue: Recorded<RecoveryCodeReissue>,
        change: InterleavedOperation<'a>,
    ) -> Result<InterleavedOutcome<()>, StoreError> {
        change.await?;
        Ok(InterleavedOutcome {
            change_committed_first: true,
            outcome: self.reissue_recovery_codes(reissue).await,
        })
    }
}

impl CredentialInterleavedAddition for MemoryStore {
    async fn register_additional_credential_with_interleaved_change<'a>(
        &'a self,
        addition: &'a CredentialAddition,
        change: InterleavedOperation<'a>,
    ) -> Result<InterleavedOutcome<()>, StoreError> {
        change.await?;
        Ok(InterleavedOutcome {
            change_committed_first: true,
            outcome: self.register_additional_credential(addition).await,
        })
    }
}

impl CredentialInterleavedRevocation for MemoryStore {
    async fn revoke_credential_with_interleaved_change<'a>(
        &'a self,
        revocation: Recorded<CredentialRevocation>,
        change: InterleavedOperation<'a>,
    ) -> Result<InterleavedOutcome<()>, StoreError> {
        change.await?;
        Ok(InterleavedOutcome {
            change_committed_first: true,
            outcome: self.revoke_credential_with_notice(revocation).await,
        })
    }
}

impl OwnRevocationInterleavedChange for MemoryStore {
    async fn revoke_own_session_with_interleaved_change<'a>(
        &'a self,
        revocation: Recorded<OwnSessionRevocation>,
        change: InterleavedOperation<'a>,
    ) -> Result<InterleavedOutcome<OwnSessionRevoked>, StoreError> {
        change.await?;
        Ok(InterleavedOutcome {
            change_committed_first: true,
            outcome: RevocationStore::revoke_own_session_with_notice(self, revocation).await,
        })
    }
}

impl InvitationIssuerSeed for MemoryStore {
    async fn seed_issuer(&self, issuer: &PrincipalId) -> Result<(), StoreError> {
        self.seed_invitation_issuer(issuer).await
    }
}

impl InvitationIssuerChange for MemoryStore {
    async fn change_issuer(
        &self,
        issuer: &PrincipalId,
        change: IssuerChange,
    ) -> Result<(), StoreError> {
        let admin = Some(PrincipalRole::Administrator);
        let (active, role) = match change {
            IssuerChange::Suspend | IssuerChange::Delete => (false, admin),
            IssuerChange::Resume | IssuerChange::Promote => (true, admin),
            IssuerChange::Demote => (true, Some(PrincipalRole::Member)),
            IssuerChange::RemoveRole => (true, None),
        };
        self.change_invitation_issuer(issuer, active, role)
    }
}

impl InvitationInterleavedIssuerChange for MemoryStore {
    /// 1 回のロックで確かめて書くので、変化は消費の前に並べる。
    async fn redeem_invitation_with_interleaved_issuer_change(
        &self,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
        issuer: &PrincipalId,
        change: IssuerChange,
    ) -> Result<InterleavedWrite, StoreError> {
        self.change_issuer(issuer, change).await?;
        Ok(InterleavedWrite {
            revocation_committed_first: true,
            outcome: self.redeem_invitation(redemption, now_ms).await,
        })
    }

    async fn issue_invitation_with_interleaved_issuer_change(
        &self,
        issuance: Recorded<InvitationIssuance>,
        issuer: &PrincipalId,
        change: IssuerChange,
    ) -> Result<InterleavedWrite, StoreError> {
        self.change_issuer(issuer, change).await?;
        Ok(InterleavedWrite {
            revocation_committed_first: true,
            outcome: self.issue_invitation(issuance).await,
        })
    }
}

impl InvitationWithoutIssuerSeed for MemoryStore {
    async fn seed_invitation_without_issuer(
        &self,
        invitation: &PresentedInvitation,
        contact: &Contact,
        expires_at_ms: i64,
    ) -> Result<(), StoreError> {
        MemoryStore::seed_invitation_without_issuer(self, invitation, contact, expires_at_ms).await
    }
}

impl InvitationInterruptedInvitationRevocation for MemoryStore {
    async fn revoke_invitation_interrupted(
        &self,
        revocation: Recorded<InvitationRevocation>,
    ) -> Result<(), StoreError> {
        self.revoke_open_invitation(revocation, true)
    }
}

/// 1 回のロックで確かめて書くので、割り込む側は先に始めた側の確定より前に並べる。
impl InvitationInterleavedInvitationRevocation for MemoryStore {
    async fn revoke_invitation_with_interleaved_session_revocation(
        &self,
        revocation: Recorded<InvitationRevocation>,
    ) -> Result<InterleavedWrite, StoreError> {
        let change = revocation.into_parts().0;
        let acting = change.acting_session();
        let session = SessionRevocation::new(acting.session().clone(), acting.at_ms());
        self.revoke_session(Recorded::new(session, ChangeKind::Revocation))
            .await?;
        let revocation = Recorded::new(change, ChangeKind::Revocation);
        Ok(InterleavedWrite {
            revocation_committed_first: true,
            outcome: self.revoke_invitation(revocation).await,
        })
    }

    async fn revoke_invitation_with_interleaved_operator_change(
        &self,
        revocation: Recorded<InvitationRevocation>,
        operator: &PrincipalId,
        change: IssuerChange,
    ) -> Result<InterleavedWrite, StoreError> {
        self.change_issuer(operator, change).await?;
        Ok(InterleavedWrite {
            revocation_committed_first: true,
            outcome: self.revoke_invitation(revocation).await,
        })
    }

    async fn redeem_invitation_with_interleaved_invitation_revocation(
        &self,
        redemption: Recorded<InvitationRedemption>,
        revocation: Recorded<InvitationRevocation>,
        now_ms: i64,
    ) -> Result<InterleavedRevocationRace, StoreError> {
        let revocation = self.revoke_invitation(revocation).await;
        Ok(InterleavedRevocationRace {
            injected_committed_first: true,
            redemption: self.redeem_invitation(redemption, now_ms).await,
            revocation,
        })
    }

    async fn revoke_invitation_with_interleaved_redemption(
        &self,
        revocation: Recorded<InvitationRevocation>,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
    ) -> Result<InterleavedRevocationRace, StoreError> {
        let redemption = self.redeem_invitation(redemption, now_ms).await;
        Ok(InterleavedRevocationRace {
            injected_committed_first: true,
            redemption,
            revocation: self.revoke_invitation(revocation).await,
        })
    }
}

impl ReinvitationSeed for MemoryStore {
    async fn seed_reinvitation(
        &self,
        reinvitation: &PresentedReinvitation,
        principal: &PrincipalId,
        expires_at_ms: i64,
    ) -> Result<(), StoreError> {
        MemoryStore::seed_reinvitation(self, reinvitation, principal, expires_at_ms).await
    }
}

impl ReinvitationIssueReadBack for MemoryStore {
    async fn count_reinvitation_rows(
        &self,
        reinvitation: &PresentedReinvitation,
    ) -> Result<usize, StoreError> {
        MemoryStore::count_reinvitation_rows(self, reinvitation).await
    }
}

impl ReinvitationInterruptedIssue for MemoryStore {
    async fn issue_reinvitation_interrupted(
        &self,
        issuance: Recorded<ReinvitationIssuance>,
    ) -> Result<(), StoreError> {
        self.issue_again(issuance, true)
    }
}

/// 1 回のロックで確かめて書くので、割り込む操作は書き込みの前に並べる。
impl ReinvitationInterleaved for MemoryStore {
    async fn issue_reinvitation_with_interleaved_change<'a>(
        &'a self,
        issuance: Recorded<ReinvitationIssuance>,
        change: InterleavedOperation<'a>,
    ) -> Result<InterleavedOutcome<()>, StoreError> {
        change.await?;
        Ok(InterleavedOutcome {
            change_committed_first: true,
            outcome: self.issue_reinvitation(issuance).await,
        })
    }

    async fn redeem_reinvitation_with_interleaved_change<'a>(
        &'a self,
        redemption: Recorded<ReinvitationRedemption>,
        now_ms: i64,
        change: InterleavedOperation<'a>,
    ) -> Result<InterleavedOutcome<PrincipalId>, StoreError> {
        change.await?;
        Ok(InterleavedOutcome {
            change_committed_first: true,
            outcome: self.redeem_reinvitation(redemption, now_ms).await,
        })
    }
}

impl ReinvitationWithoutIssuerSeed for MemoryStore {
    async fn seed_reinvitation_without_issuer(
        &self,
        reinvitation: &PresentedReinvitation,
        principal: &PrincipalId,
        expires_at_ms: i64,
    ) -> Result<(), StoreError> {
        MemoryStore::seed_reinvitation_without_issuer(self, reinvitation, principal, expires_at_ms)
            .await
    }
}

macro_rules! entry_passes {
    ($($name:ident),+ $(,)?) => {
        $(
            #[test]
            fn $name() {
                block_on(suite::$name("memory", MemoryStore::new));
            }
        )+
    };
}

entry_passes!(
    auth_code,
    device_request,
    external,
    invitation,
    issuance,
    pending_authz,
    recovery_code,
    signing_key,
    token,
    webauthn_state,
);

#[test]
fn principal_entry_passes() {
    block_on(suite::principal("memory", MemoryStore::new));
}

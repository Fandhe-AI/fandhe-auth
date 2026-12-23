//! 本人・資格情報・登録・連結・pairwise ID・招待の領域。中身があるのは登録状態の読み取りと招待の消費だけで、
//! ほかの必須の操作は `Err(StoreError::Unknown)`。

use fandhe_auth_core::db_contract::{
    ContactRegistration, CredentialEnrollment, CredentialId, CredentialName, CredentialStore,
    EnrollmentStore, ExternalIdentityKey, ExternalIdentityLink, IdentityLinkOutcome,
    IdentityLinkStore, InvitationRedemption, InvitationStore, NewCredential, ObtainedSid,
    ObtainedSub, PairwiseIdStore, PairwiseSid, PairwiseSidKey, PairwiseSub, PairwiseSubKey,
    PrincipalHandle, PrincipalId, PrincipalStore, Recorded, RegistrationAttempt,
    RegistrationReplay, ReinvitationRedemption, RoleAssignment, StoreError, StoredCredential,
};

use super::MemoryStore;

// TODO(#5201): 単純な登録・参照、再招待の消費、登録の冪等の記録の単独の口と照合を入れる。
impl PrincipalStore for MemoryStore {
    async fn register_principal_contact(
        &self,
        _: Recorded<ContactRegistration>,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }

    async fn assign_principal_role(&self, _: Recorded<RoleAssignment>) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }
}

impl CredentialStore for MemoryStore {
    async fn register_credential(&self, _: &NewCredential) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }

    async fn list_credentials(&self, _: &PrincipalId) -> Result<Vec<StoredCredential>, StoreError> {
        Err(StoreError::Unknown)
    }

    async fn update_sign_count(
        &self,
        _: &PrincipalId,
        _: &CredentialId,
        _: u32,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }

    async fn find_principal_by_handle(
        &self,
        _: &PrincipalHandle,
    ) -> Result<Option<PrincipalId>, StoreError> {
        Err(StoreError::Unknown)
    }

    async fn rename_credential(
        &self,
        _: &PrincipalId,
        _: &CredentialId,
        _: &CredentialName,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }
}

impl EnrollmentStore for MemoryStore {
    async fn credential_enrollment(
        &self,
        principal: &PrincipalId,
    ) -> Result<Option<CredentialEnrollment>, StoreError> {
        Ok(self.lock()?.principals.get(principal).map(|p| p.enrollment))
    }
}

impl IdentityLinkStore for MemoryStore {
    async fn link_external_identity(
        &self,
        _: Recorded<ExternalIdentityLink>,
    ) -> Result<IdentityLinkOutcome, StoreError> {
        Err(StoreError::Unknown)
    }

    async fn find_linked_principal(
        &self,
        _: &ExternalIdentityKey,
    ) -> Result<Option<PrincipalId>, StoreError> {
        Err(StoreError::Unknown)
    }

    async fn list_external_identities(
        &self,
        _: &PrincipalId,
    ) -> Result<Vec<ExternalIdentityKey>, StoreError> {
        Err(StoreError::Unknown)
    }
}

impl PairwiseIdStore for MemoryStore {
    async fn obtain_pairwise_sub(
        &self,
        _: &PairwiseSubKey,
        _: &PairwiseSub,
        _: i64,
    ) -> Result<ObtainedSub, StoreError> {
        Err(StoreError::Unknown)
    }

    async fn find_pairwise_sub(
        &self,
        _: &PairwiseSubKey,
    ) -> Result<Option<PairwiseSub>, StoreError> {
        Err(StoreError::Unknown)
    }

    async fn obtain_pairwise_sid(
        &self,
        _: &PairwiseSidKey,
        _: &PairwiseSid,
        _: i64,
    ) -> Result<ObtainedSid, StoreError> {
        Err(StoreError::Unknown)
    }

    async fn find_pairwise_sid(
        &self,
        _: &PairwiseSidKey,
    ) -> Result<Option<PairwiseSid>, StoreError> {
        Err(StoreError::Unknown)
    }
}

impl InvitationStore for MemoryStore {
    async fn redeem_invitation(
        &self,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        self.redeem(redemption, now_ms, None)
    }

    async fn redeem_reinvitation(
        &self,
        _: Recorded<ReinvitationRedemption>,
        _: i64,
    ) -> Result<PrincipalId, StoreError> {
        Err(StoreError::Unknown)
    }

    async fn record_registration_attempt(
        &self,
        _: Recorded<RegistrationAttempt>,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }

    async fn match_registration_attempt(
        &self,
        _: &RegistrationReplay,
    ) -> Result<Option<PrincipalId>, StoreError> {
        Err(StoreError::Unknown)
    }
}

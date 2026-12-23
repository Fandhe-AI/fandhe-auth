//! WebAuthn state・認可コード・認可の保留・デバイス認可・復旧の領域。全ての操作が `Err(StoreError::Unknown)`。

use fandhe_auth_core::db_contract::{
    AuthCodeBinding, AuthCodeGrant, AuthCodeStore, AuthCodeValue, DeviceRequestId,
    DeviceRequestState, DeviceRequestStore, HeldPendingAuthz, IssuedTokenSet, NewAuthCode,
    NewDeviceRequest, NewPendingAuthz, PendingAuthzCapacity, PendingAuthzKey, PendingAuthzStore,
    PresentedRecoveryCode, PrincipalId, Recorded, RecoveryCodeId, RecoveryCodeReissue,
    RecoveryCodeRevocation, RecoveryCodeStore, RecoveryCompletion, RecoveryFlowStore,
    RecoveryStart, StoreError, UserCodeHmac, WebauthnState, WebauthnStateId, WebauthnStateStore,
};
use fandhe_auth_secret::SecretString;

use super::MemoryStore;

// TODO(#5206): 一度だけの消費と、状態と記録の同じ単位の書き込みを入れる。
impl WebauthnStateStore for MemoryStore {
    async fn issue_webauthn_state(&self, _: &WebauthnState) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }

    async fn consume_webauthn_state(
        &self,
        _: &WebauthnStateId,
        _: i64,
    ) -> Result<Option<WebauthnState>, StoreError> {
        Err(StoreError::Unknown)
    }
}

impl AuthCodeStore for MemoryStore {
    async fn issue_auth_code(&self, _: &NewAuthCode) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }

    async fn exchange_auth_code(
        &self,
        _: &AuthCodeValue,
        _: &AuthCodeBinding,
        _: i64,
        _: Recorded<&IssuedTokenSet>,
    ) -> Result<AuthCodeGrant, StoreError> {
        Err(StoreError::Unknown)
    }
}

impl PendingAuthzStore for MemoryStore {
    async fn hold_pending_authz(
        &self,
        _: &NewPendingAuthz,
        _: PendingAuthzCapacity,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }

    async fn find_pending_authz(
        &self,
        _: &PendingAuthzKey,
        _: i64,
    ) -> Result<Option<HeldPendingAuthz>, StoreError> {
        Err(StoreError::Unknown)
    }

    async fn resume_pending_authz(
        &self,
        _: &PendingAuthzKey,
        _: i64,
    ) -> Result<Option<HeldPendingAuthz>, StoreError> {
        Err(StoreError::Unknown)
    }

    async fn purge_expired_pending_authz(&self, _: i64) -> Result<u64, StoreError> {
        Err(StoreError::Unknown)
    }
}

impl DeviceRequestStore for MemoryStore {
    async fn start_device_request(&self, _: &NewDeviceRequest) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }

    async fn insert_unique_user_code(
        &self,
        _: &NewDeviceRequest,
        _: &UserCodeHmac,
        _: i64,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }

    async fn approve_device_request(&self, _: &DeviceRequestId, _: i64) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }

    async fn deny_device_request(&self, _: &DeviceRequestId, _: i64) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }

    async fn exchange_device_request(&self, _: &DeviceRequestId, _: i64) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }

    async fn device_request_state(
        &self,
        _: &DeviceRequestId,
        _: i64,
    ) -> Result<Option<DeviceRequestState>, StoreError> {
        Err(StoreError::Unknown)
    }
}

impl RecoveryCodeStore for MemoryStore {
    async fn consume_recovery_code(&self, _: &PresentedRecoveryCode) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }

    async fn find_recovery_code_owner(
        &self,
        _: &RecoveryCodeId,
        _: &SecretString,
    ) -> Result<Option<PrincipalId>, StoreError> {
        Err(StoreError::Unknown)
    }

    async fn revoke_unused_recovery_codes(
        &self,
        _: Recorded<RecoveryCodeRevocation>,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }

    async fn reissue_recovery_codes(
        &self,
        _: Recorded<RecoveryCodeReissue>,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }
}

impl RecoveryFlowStore for MemoryStore {
    async fn start_recovery(&self, _: Recorded<RecoveryStart>) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }

    async fn complete_recovery(&self, _: Recorded<RecoveryCompletion>) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }
}

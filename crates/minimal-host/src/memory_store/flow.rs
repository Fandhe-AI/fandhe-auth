//! WebAuthn state・認可コード・認可の保留・デバイス認可・復旧の領域の trait の実装。
//! 中身は領域ごとの module にある。復旧の完了は `Err(StoreError::Unknown)`。

use fandhe_auth_core::db_contract::{
    AuthCodeBinding, AuthCodeGrant, AuthCodeStore, AuthCodeValue, DeviceRequestId,
    DeviceRequestState, DeviceRequestStep, DeviceRequestStore, HeldPendingAuthz, IssuedTokenSet,
    NewAuthCode, NewDeviceRequest, NewPendingAuthz, PendingAuthzCapacity, PendingAuthzKey,
    PendingAuthzStore, PresentedRecoveryCode, PrincipalId, Recorded, RecoveryCodeId,
    RecoveryCodeReissue, RecoveryCodeRevocation, RecoveryCodeStore, RecoveryCompletion,
    RecoveryFlowStore, RecoveryStart, StoreError, UserCodeHmac, WebauthnState, WebauthnStateId,
    WebauthnStateStore,
};
use fandhe_auth_secret::SecretString;

use super::MemoryStore;

impl WebauthnStateStore for MemoryStore {
    async fn issue_webauthn_state(&self, state: &WebauthnState) -> Result<(), StoreError> {
        self.put_webauthn(state)
    }

    async fn consume_webauthn_state(
        &self,
        id: &WebauthnStateId,
        now_ms: i64,
    ) -> Result<Option<WebauthnState>, StoreError> {
        self.take_webauthn(id, now_ms)
    }
}

impl AuthCodeStore for MemoryStore {
    async fn issue_auth_code(&self, code: &NewAuthCode) -> Result<(), StoreError> {
        self.put_auth_code(code)
    }

    async fn exchange_auth_code(
        &self,
        code: &AuthCodeValue,
        presented: &AuthCodeBinding,
        now_ms: i64,
        issued: Recorded<&IssuedTokenSet>,
    ) -> Result<AuthCodeGrant, StoreError> {
        self.redeem_auth_code(code, presented, now_ms, issued, None)
    }
}

impl PendingAuthzStore for MemoryStore {
    async fn hold_pending_authz(
        &self,
        pending: &NewPendingAuthz,
        capacity: PendingAuthzCapacity,
    ) -> Result<(), StoreError> {
        self.put_pending(pending, capacity)
    }

    async fn find_pending_authz(
        &self,
        key: &PendingAuthzKey,
        now_ms: i64,
    ) -> Result<Option<HeldPendingAuthz>, StoreError> {
        self.read_pending(key, now_ms)
    }

    async fn resume_pending_authz(
        &self,
        key: &PendingAuthzKey,
        now_ms: i64,
    ) -> Result<Option<HeldPendingAuthz>, StoreError> {
        self.take_pending(key, now_ms)
    }

    async fn purge_expired_pending_authz(&self, now_ms: i64) -> Result<u64, StoreError> {
        self.drop_expired_pending(now_ms)
    }
}

impl DeviceRequestStore for MemoryStore {
    async fn start_device_request(&self, request: &NewDeviceRequest) -> Result<(), StoreError> {
        self.put_device(request, None)
    }

    async fn insert_unique_user_code(
        &self,
        request: &NewDeviceRequest,
        user_code: &UserCodeHmac,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        self.put_device(request, Some((user_code, now_ms)))
    }

    async fn approve_device_request(
        &self,
        id: &DeviceRequestId,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        self.step_device(id, now_ms, DeviceRequestStep::Approve)
    }

    async fn deny_device_request(
        &self,
        id: &DeviceRequestId,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        self.step_device(id, now_ms, DeviceRequestStep::Deny)
    }

    async fn exchange_device_request(
        &self,
        id: &DeviceRequestId,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        self.step_device(id, now_ms, DeviceRequestStep::Exchange)
    }

    async fn device_request_state(
        &self,
        id: &DeviceRequestId,
        now_ms: i64,
    ) -> Result<Option<DeviceRequestState>, StoreError> {
        self.read_device(id, now_ms)
    }
}

impl RecoveryCodeStore for MemoryStore {
    async fn consume_recovery_code(&self, code: &PresentedRecoveryCode) -> Result<(), StoreError> {
        self.spend_recovery_code(code)
    }

    async fn find_recovery_code_owner(
        &self,
        id: &RecoveryCodeId,
        secret: &SecretString,
    ) -> Result<Option<PrincipalId>, StoreError> {
        self.owner_of_recovery_code(id, secret)
    }

    async fn revoke_unused_recovery_codes(
        &self,
        revocation: Recorded<RecoveryCodeRevocation>,
    ) -> Result<(), StoreError> {
        self.retire_recovery_codes(revocation)
    }

    async fn reissue_recovery_codes(
        &self,
        reissue: Recorded<RecoveryCodeReissue>,
    ) -> Result<(), StoreError> {
        self.replace_recovery_codes(reissue, None)
    }
}

// TODO(#5201): 復旧の完了を入れる（旧いセッション等の失効と通知が同じ単位に要る）。担当の段は未定。
impl RecoveryFlowStore for MemoryStore {
    async fn start_recovery(&self, start: Recorded<RecoveryStart>) -> Result<(), StoreError> {
        self.begin_recovery(start, None)
    }

    async fn complete_recovery(&self, _: Recorded<RecoveryCompletion>) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }
}

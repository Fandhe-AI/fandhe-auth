//! 同居の側。`MemoryStore` をそのまま呼ぶ包みと、準備用の操作の口（実装はここに 1 つだけ）。
//!
//! [`Traced`] は 2 つの形で同じ型で、操作の結果の種別と件数を 1 か所で記録する。

use std::future::Future;
use std::sync::Arc;

use fandhe_auth_core::db_contract::*;
use fandhe_auth_core::signing_alg::SigningAlg;
use fandhe_auth_db_tests::contract::{auth_code, session, token};
use fandhe_auth_minimal_host::MemoryStore;
use fandhe_auth_secret::SecretString;

use super::CaseLog;
use super::codec::{device_state_name, error_name};

/// 件数 3 つ（値・ID は持たない）。
pub type Counts = [usize; 3];

/// 契約テストの準備と読み返しの操作（契約の操作ではない）。
pub trait Prep: Send + Sync {
    fn seed_session(
        &self,
        id: &SessionId,
        created_at_ms: i64,
        auth_time_ms: i64,
        expires_at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// 保存・有効な refresh・有効な jti の件数。
    fn issued_counts(
        &self,
        code: &AuthCodeValue,
    ) -> impl Future<Output = Result<Counts, StoreError>> + Send;

    fn seed_first_refresh(
        &self,
        first: &NewRefresh,
        client: &AuthCodeClientId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// 保存・有効・失効の記録の件数。
    fn refresh_counts(
        &self,
        jtis: &[RefreshJti],
        now_ms: i64,
    ) -> impl Future<Output = Result<Counts, StoreError>> + Send;
}

impl Prep for MemoryStore {
    async fn seed_session(
        &self,
        id: &SessionId,
        created_at_ms: i64,
        auth_time_ms: i64,
        expires_at_ms: i64,
    ) -> Result<(), StoreError> {
        self.seed_session_with_expiry(id, created_at_ms, auth_time_ms, expires_at_ms)
            .await
    }

    async fn issued_counts(&self, code: &AuthCodeValue) -> Result<Counts, StoreError> {
        let c = self.count_issued(code).await?;
        Ok([c.stored, c.live_refresh, c.live_access_jti])
    }

    async fn seed_first_refresh(
        &self,
        first: &NewRefresh,
        client: &AuthCodeClientId,
    ) -> Result<(), StoreError> {
        self.seed_refresh(first, client).await
    }

    async fn refresh_counts(&self, jtis: &[RefreshJti], now_ms: i64) -> Result<Counts, StoreError> {
        let c = self.count_refresh_effects(jtis, now_ms).await?;
        Ok([c.stored, c.active, c.revoked_records])
    }
}

/// 操作を記録する包み。
pub struct Traced<S> {
    inner: S,
    log: Arc<CaseLog>,
}

// SECR-11・SECR-13: 中の値を出さない固定の文字列にする。
impl<S> std::fmt::Debug for Traced<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Traced").finish_non_exhaustive()
    }
}

impl<S> Traced<S> {
    pub fn new(inner: S, log: Arc<CaseLog>) -> Self {
        Self { inner, log }
    }

    fn note<T>(
        &self,
        op: &str,
        result: Result<T, StoreError>,
        ok: impl FnOnce(&T) -> String,
    ) -> Result<T, StoreError> {
        let kind = match &result {
            Ok(v) => ok(v),
            Err(e) => error_name(*e).map_or_else(
                || {
                    self.log.mark_incomparable();
                    "uncodable".to_owned()
                },
                str::to_owned,
            ),
        };
        self.log.push(op, &kind);
        result
    }

    /// 表が呼ばない操作は送らず、比較不能に数える。
    fn unsent<T>(&self, op: &str) -> Result<T, StoreError> {
        self.log.mark_incomparable();
        self.log.push(op, "unsent");
        Err(StoreError::Unknown)
    }
}

fn done(_: &()) -> String {
    "ok".to_owned()
}

fn found<T>(v: &Option<T>) -> String {
    if v.is_some() { "ok:some" } else { "ok:none" }.to_owned()
}

fn count<T>(v: &[T]) -> String {
    format!("ok:n={}", v.len())
}

fn counts(v: &Counts) -> String {
    format!("ok:{v:?}")
}

impl<S: SessionStore> session::SessionValueHashSource for Traced<S> {
    fn session_value_hash(&self, presented: &PresentedSession) -> SessionValueHash {
        crate::support::value_hash(presented)
    }
}

impl<S: SessionStore> SessionStore for Traced<S> {
    async fn insert_session(&self, record: Recorded<SessionRecord>) -> Result<(), StoreError> {
        let r = self.inner.insert_session(record).await;
        self.note("insert_session", r, done)
    }

    async fn rotate_session_with_notice(
        &self,
        _: &PresentedSession,
        _: Recorded<SessionRecord>,
    ) -> Result<(), StoreError> {
        self.unsent("rotate_session_with_notice")
    }

    async fn renew_session_value(
        &self,
        _: &PresentedSession,
        _: Recorded<SessionRenewal>,
    ) -> Result<(), StoreError> {
        self.unsent("renew_session_value")
    }

    async fn authenticate_session(
        &self,
        presented: &PresentedSession,
        now_ms: i64,
    ) -> Result<Option<AuthenticatedSession>, StoreError> {
        let r = self.inner.authenticate_session(presented, now_ms).await;
        self.note("authenticate_session", r, found)
    }

    async fn touch_session(
        &self,
        _: &SessionId,
        _: i64,
        _: SessionTouchInterval,
    ) -> Result<SessionTouchOutcome, StoreError> {
        self.unsent("touch_session")
    }

    async fn revoke_session(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> Result<(), StoreError> {
        let r = self.inner.revoke_session(revocation).await;
        self.note("revoke_session", r, done)
    }

    async fn revoke_sessions_by_connection(
        &self,
        _: Recorded<SessionOriginRevocation>,
    ) -> Result<(), StoreError> {
        self.unsent("revoke_sessions_by_connection")
    }

    async fn record_session_reauthentication(
        &self,
        _: Recorded<SessionReauthentication>,
    ) -> Result<(), StoreError> {
        self.unsent("record_session_reauthentication")
    }

    async fn session_authentication(
        &self,
        _: &SessionId,
        _: i64,
    ) -> Result<Option<SessionAuthentication>, StoreError> {
        self.unsent("session_authentication")
    }

    async fn assign_session_scope(
        &self,
        assignment: Recorded<SessionScopeAssignment>,
    ) -> Result<(), StoreError> {
        let r = self.inner.assign_session_scope(assignment).await;
        self.note("assign_session_scope", r, done)
    }

    async fn list_principal_sessions(
        &self,
        principal: &PrincipalId,
        current: Option<&SessionId>,
        now_ms: i64,
    ) -> Result<Vec<PrincipalSessionSummary>, StoreError> {
        let r = self
            .inner
            .list_principal_sessions(principal, current, now_ms)
            .await;
        self.note("list_principal_sessions", r, |v| count(v))
    }
}

impl<S: AuthCodeStore> AuthCodeStore for Traced<S> {
    async fn issue_auth_code(&self, code: &NewAuthCode) -> Result<(), StoreError> {
        let r = self.inner.issue_auth_code(code).await;
        self.note("issue_auth_code", r, done)
    }

    async fn exchange_auth_code(
        &self,
        code: &AuthCodeValue,
        presented: &AuthCodeBinding,
        now_ms: i64,
        issued: Recorded<&IssuedTokenSet>,
    ) -> Result<AuthCodeGrant, StoreError> {
        let r = self
            .inner
            .exchange_auth_code(code, presented, now_ms, issued)
            .await;
        self.note("exchange_auth_code", r, |_| "ok:grant".to_owned())
    }
}

impl<S: TokenStore> TokenStore for Traced<S> {
    async fn rotate_refresh(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> Result<RefreshRotationOutcome, StoreError> {
        let r = self.inner.rotate_refresh(rotation).await;
        self.note("rotate_refresh", r, |o| format!("ok:{o:?}"))
    }

    async fn revoke_refresh_lineage(
        &self,
        revocation: Recorded<RefreshLineageRevocation>,
    ) -> Result<(), StoreError> {
        let r = self.inner.revoke_refresh_lineage(revocation).await;
        self.note("revoke_refresh_lineage", r, done)
    }
}

impl<S: PendingAuthzStore> PendingAuthzStore for Traced<S> {
    async fn hold_pending_authz(
        &self,
        pending: &NewPendingAuthz,
        capacity: PendingAuthzCapacity,
    ) -> Result<(), StoreError> {
        let r = self.inner.hold_pending_authz(pending, capacity).await;
        self.note("hold_pending_authz", r, done)
    }

    async fn find_pending_authz(
        &self,
        key: &PendingAuthzKey,
        now_ms: i64,
    ) -> Result<Option<HeldPendingAuthz>, StoreError> {
        let r = self.inner.find_pending_authz(key, now_ms).await;
        self.note("find_pending_authz", r, found)
    }

    async fn resume_pending_authz(
        &self,
        key: &PendingAuthzKey,
        now_ms: i64,
    ) -> Result<Option<HeldPendingAuthz>, StoreError> {
        let r = self.inner.resume_pending_authz(key, now_ms).await;
        self.note("resume_pending_authz", r, found)
    }

    async fn purge_expired_pending_authz(&self, now_ms: i64) -> Result<u64, StoreError> {
        let r = self.inner.purge_expired_pending_authz(now_ms).await;
        self.note("purge_expired_pending_authz", r, |n| format!("ok:n={n}"))
    }
}

impl<S: WebauthnStateStore> WebauthnStateStore for Traced<S> {
    async fn issue_webauthn_state(&self, state: &WebauthnState) -> Result<(), StoreError> {
        let r = self.inner.issue_webauthn_state(state).await;
        self.note("issue_webauthn_state", r, done)
    }

    async fn consume_webauthn_state(
        &self,
        id: &WebauthnStateId,
        now_ms: i64,
    ) -> Result<Option<WebauthnState>, StoreError> {
        let r = self.inner.consume_webauthn_state(id, now_ms).await;
        self.note("consume_webauthn_state", r, found)
    }
}

impl<S: DeviceRequestStore> DeviceRequestStore for Traced<S> {
    async fn start_device_request(&self, request: &NewDeviceRequest) -> Result<(), StoreError> {
        let r = self.inner.start_device_request(request).await;
        self.note("start_device_request", r, done)
    }

    async fn insert_unique_user_code(
        &self,
        request: &NewDeviceRequest,
        user_code: &UserCodeHmac,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        let r = self
            .inner
            .insert_unique_user_code(request, user_code, now_ms)
            .await;
        self.note("insert_unique_user_code", r, done)
    }

    async fn approve_device_request(
        &self,
        id: &DeviceRequestId,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        let r = self.inner.approve_device_request(id, now_ms).await;
        self.note("approve_device_request", r, done)
    }

    async fn deny_device_request(
        &self,
        id: &DeviceRequestId,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        let r = self.inner.deny_device_request(id, now_ms).await;
        self.note("deny_device_request", r, done)
    }

    async fn exchange_device_request(
        &self,
        id: &DeviceRequestId,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        let r = self.inner.exchange_device_request(id, now_ms).await;
        self.note("exchange_device_request", r, done)
    }

    async fn device_request_state(
        &self,
        id: &DeviceRequestId,
        now_ms: i64,
    ) -> Result<Option<DeviceRequestState>, StoreError> {
        let r = self.inner.device_request_state(id, now_ms).await;
        self.note("device_request_state", r, |s| {
            format!("ok:{}", s.map_or("none", device_state_name))
        })
    }
}

impl<S: SigningKeyStore> SigningKeyStore for Traced<S> {
    async fn register_signing_key(&self, key: &NewSigningKey) -> Result<(), StoreError> {
        let r = self.inner.register_signing_key(key).await;
        self.note("register_signing_key", r, done)
    }

    async fn switch_active_signing_key(
        &self,
        key: &NewSigningKey,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        let r = self.inner.switch_active_signing_key(key, now_ms).await;
        self.note("switch_active_signing_key", r, done)
    }

    async fn active_signing_keys(&self, alg: SigningAlg) -> Result<Vec<SigningKeyId>, StoreError> {
        let r = self.inner.active_signing_keys(alg).await;
        self.note("active_signing_keys", r, |v| count(v))
    }
}

impl<S: IssuanceStore> IssuanceStore for Traced<S> {
    async fn issue_with_request_id(
        &self,
        issuance: &NewIssuance,
    ) -> Result<IssuanceOutcome, StoreError> {
        let r = self.inner.issue_with_request_id(issuance).await;
        self.note("issue_with_request_id", r, |o| format!("ok:{o:?}"))
    }

    async fn issuance_exists(&self, id: &IssuanceRequestId) -> Result<bool, StoreError> {
        let r = self.inner.issuance_exists(id).await;
        self.note("issuance_exists", r, |b| format!("ok:{b}"))
    }

    async fn issued_clients_of_principal(
        &self,
        principal: &PrincipalId,
    ) -> Result<Vec<IssuedClientId>, StoreError> {
        let r = self.inner.issued_clients_of_principal(principal).await;
        self.note("issued_clients_of_principal", r, |v| count(v))
    }
}

impl<S: ExternalStore> ExternalStore for Traced<S> {
    async fn put_connection_registration(
        &self,
        registration: &ExternalRegistration,
    ) -> Result<(), StoreError> {
        let r = self.inner.put_connection_registration(registration).await;
        self.note("put_connection_registration", r, done)
    }

    async fn list_connection_registrations(&self) -> Result<Vec<ExternalRegistration>, StoreError> {
        let r = self.inner.list_connection_registrations().await;
        self.note("list_connection_registrations", r, |v| count(v))
    }
}

impl<S: RecoveryCodeStore> RecoveryCodeStore for Traced<S> {
    async fn consume_recovery_code(&self, code: &PresentedRecoveryCode) -> Result<(), StoreError> {
        let r = self.inner.consume_recovery_code(code).await;
        self.note("consume_recovery_code", r, done)
    }

    async fn find_recovery_code_owner(
        &self,
        id: &RecoveryCodeId,
        secret: &SecretString,
    ) -> Result<Option<PrincipalId>, StoreError> {
        let r = self.inner.find_recovery_code_owner(id, secret).await;
        self.note("find_recovery_code_owner", r, found)
    }

    async fn revoke_unused_recovery_codes(
        &self,
        revocation: Recorded<RecoveryCodeRevocation>,
    ) -> Result<(), StoreError> {
        let r = self.inner.revoke_unused_recovery_codes(revocation).await;
        self.note("revoke_unused_recovery_codes", r, done)
    }

    async fn reissue_recovery_codes(
        &self,
        reissue: Recorded<RecoveryCodeReissue>,
    ) -> Result<(), StoreError> {
        let r = self.inner.reissue_recovery_codes(reissue).await;
        self.note("reissue_recovery_codes", r, done)
    }
}

impl<S: Prep> session::SessionExpirySeed for Traced<S> {
    async fn seed_session_with_expiry(
        &self,
        id: &SessionId,
        created_at_ms: i64,
        auth_time_ms: i64,
        expires_at_ms: i64,
    ) -> Result<(), StoreError> {
        let r = self
            .inner
            .seed_session(id, created_at_ms, auth_time_ms, expires_at_ms)
            .await;
        self.note("seed_session", r, done)
    }
}

impl<S: Prep> auth_code::AuthCodeIssuedReadBack for Traced<S> {
    async fn count_issued(
        &self,
        code: &AuthCodeValue,
    ) -> Result<auth_code::IssuedCounts, StoreError> {
        let r = self.inner.issued_counts(code).await;
        let [stored, live_refresh, live_access_jti] = self.note("count_issued", r, counts)?;
        Ok(auth_code::IssuedCounts {
            stored,
            live_refresh,
            live_access_jti,
        })
    }
}

impl<S: Prep> token::RefreshSeed for Traced<S> {
    async fn seed_refresh(
        &self,
        first: &NewRefresh,
        client: &AuthCodeClientId,
    ) -> Result<(), StoreError> {
        let r = self.inner.seed_first_refresh(first, client).await;
        self.note("seed_refresh", r, done)
    }
}

impl<S: Prep> token::RefreshReuseReadBack for Traced<S> {
    async fn count_refresh_effects(
        &self,
        jtis: &[RefreshJti],
        now_ms: i64,
    ) -> Result<token::RefreshReuseEffects, StoreError> {
        let r = self.inner.refresh_counts(jtis, now_ms).await;
        let [stored, active, revoked_records] = self.note("count_refresh_effects", r, counts)?;
        Ok(token::RefreshReuseEffects {
            stored,
            active,
            revoked_records,
        })
    }
}

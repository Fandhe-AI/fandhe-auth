//! 監査・署名鍵・試行の制限の領域。中身があるのは署名鍵だけで、監査の追記は `Err(StoreError::Unknown)`。

use fandhe_auth_core::db_contract::{
    AuditStore, NewAuditEntry, NewSigningKey, RateLimitStore, SigningKeyId, SigningKeyStore,
    StoreError,
};
use fandhe_auth_core::signing_alg::SigningAlg;

use super::MemoryStore;

// TODO(#7772): 監査の追記は未実装。入れる形は 1 件で完結する単独の追記で、消費や複数の行の単位は持たない。
impl AuditStore for MemoryStore {
    async fn append_audit_entry(&self, _: &NewAuditEntry) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }
}

impl SigningKeyStore for MemoryStore {
    async fn register_signing_key(&self, key: &NewSigningKey) -> Result<(), StoreError> {
        self.add_standby_key(key)
    }

    async fn switch_active_signing_key(
        &self,
        key: &NewSigningKey,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        self.switch_key(key, now_ms, None)
    }

    async fn active_signing_keys(&self, alg: SigningAlg) -> Result<Vec<SigningKeyId>, StoreError> {
        self.active_keys(alg)
    }
}

// TODO(TASK-603): 試行の制限の操作は契約に無い。
impl RateLimitStore for MemoryStore {}

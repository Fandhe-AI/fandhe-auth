//! 監査・署名鍵・試行の制限の領域。操作は全て `Err(StoreError::Unknown)`。

use fandhe_auth_core::db_contract::{
    AuditStore, NewAuditEntry, NewSigningKey, RateLimitStore, SigningKeyId, SigningKeyStore,
    StoreError,
};
use fandhe_auth_core::signing_alg::SigningAlg;

use super::MemoryStore;

// TODO(#5201): 監査の追記と署名鍵の操作を入れる（記録と同じ単位の書き込みを含む）。追跡の issue は未起票で、起票は人が決める。
impl AuditStore for MemoryStore {
    async fn append_audit_entry(&self, _: &NewAuditEntry) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }
}

impl SigningKeyStore for MemoryStore {
    async fn register_signing_key(&self, _: &NewSigningKey) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }

    async fn switch_active_signing_key(&self, _: &NewSigningKey, _: i64) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }

    async fn active_signing_keys(&self, _: SigningAlg) -> Result<Vec<SigningKeyId>, StoreError> {
        Err(StoreError::Unknown)
    }
}

// TODO(TASK-603): 試行の制限の操作は契約に無い。
impl RateLimitStore for MemoryStore {}

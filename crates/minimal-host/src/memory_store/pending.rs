//! 認可要求の保留（`OPRV-17`・`OPRV-24`・`AUDB-16`）。行は `req` の鍵のハッシュで引く。

use fandhe_auth_core::db_contract::{
    HeldPendingAuthz, NewPendingAuthz, PendingAuthzCapacity, PendingAuthzKey, Rejection, StoreError,
};

use super::digest::sha256;
use super::{MemoryStore, rejected};

fn live(held: &HeldPendingAuthz, now_ms: i64) -> Result<HeldPendingAuthz, StoreError> {
    if now_ms >= held.expires_at_ms() {
        Err(rejected(Rejection::Expired))
    } else {
        Ok(held.clone())
    }
}

impl MemoryStore {
    /// 同じ鍵の判定を上限の判定より先にする。行数には期限切れの未掃除の行も数える。
    pub(super) fn put_pending(
        &self,
        pending: &NewPendingAuthz,
        capacity: PendingAuthzCapacity,
    ) -> Result<(), StoreError> {
        let key = sha256(pending.key().secret());
        let held = HeldPendingAuthz::new(
            pending.request().clone(),
            pending.created_at_ms(),
            pending.expires_at_ms(),
        )
        .ok_or(StoreError::Unknown)?;
        self.atomically(|s| {
            if s.pending.contains_key(&key) {
                return Err(rejected(Rejection::AlreadyRegistered));
            }
            let limit = usize::try_from(capacity.get()).map_err(|_| StoreError::Unknown)?;
            if s.pending.len() >= limit {
                return Err(rejected(Rejection::CapacityReached));
            }
            s.pending.insert(key, held);
            Ok(())
        })
    }

    pub(super) fn read_pending(
        &self,
        key: &PendingAuthzKey,
        now_ms: i64,
    ) -> Result<Option<HeldPendingAuthz>, StoreError> {
        let key = sha256(key.secret());
        self.lock()?
            .pending
            .get(&key)
            .map(|h| live(h, now_ms))
            .transpose()
    }

    pub(super) fn take_pending(
        &self,
        key: &PendingAuthzKey,
        now_ms: i64,
    ) -> Result<Option<HeldPendingAuthz>, StoreError> {
        let key = sha256(key.secret());
        self.atomically(|s| {
            let taken = s.pending.get(&key).map(|h| live(h, now_ms)).transpose()?;
            if taken.is_some() {
                s.pending.remove(&key);
            }
            Ok(taken)
        })
    }

    pub(super) fn drop_expired_pending(&self, now_ms: i64) -> Result<u64, StoreError> {
        self.atomically(|s| {
            let before = s.pending.len();
            s.pending.retain(|_, h| now_ms < h.expires_at_ms());
            u64::try_from(before - s.pending.len()).map_err(|_| StoreError::Unknown)
        })
    }
}

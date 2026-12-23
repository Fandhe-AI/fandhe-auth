//! ストレージ契約（`fandhe_auth_core::db_contract`）のメモリ実装の骨組み（`LIB-6`・`TASK-716`）。
//!
//! 役割: 組込み先の DB を使わずに本体を試験で動かすための代替アダプター。呼び出し元は試験だけ。
//! 領域ごとの trait を 1 つの型 [`MemoryStore`] が実装し、状態は 1 つのロックで守る。
//!
//! - 中身があるのは `ExternalStore` だけ。ほかの必須の操作は `Err(StoreError::Unknown)` を返す（fail-closed）。
//! - trait の既定の実装は上書きしない（解除は `Ok(Unsupported)`＝何も解除していない）。
//! - `Debug` は中身を出さない（`SECR-23`）。
//!
//! 契約テストは未実施。名前と module の分け方は仮称で、人が確定する（`ACPT-7`）。

mod flow;
mod identity;
mod ops;
mod session;

use std::fmt;
use std::sync::{Mutex, MutexGuard};

use fandhe_auth_core::db_contract::{ExternalRegistration, ExternalStore, Rejection, StoreError};

/// ロックで守る状態。
#[derive(Default)]
struct State {
    connections: Vec<ExternalRegistration>,
}

/// ストレージ契約のメモリ実装（試験専用）。
#[derive(Default)]
pub struct MemoryStore {
    state: Mutex<State>,
}

impl MemoryStore {
    /// 空のメモリ実装を作る。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 毒されたロックは成否不明に倒す。
    fn lock(&self) -> Result<MutexGuard<'_, State>, StoreError> {
        self.state.lock().map_err(|_| StoreError::Unknown)
    }
}

impl fmt::Debug for MemoryStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryStore").finish_non_exhaustive()
    }
}

impl ExternalStore for MemoryStore {
    /// 確認と追加を 1 回のロックで行う（`AUDB-2`）。
    ///
    /// 同じ ID で内容が違う登録は、既存を残して `AlreadyRegistered` で拒否する。
    /// この扱いは仮で、未決（`Q-2026-11-02-13`）。
    async fn put_connection_registration(
        &self,
        registration: &ExternalRegistration,
    ) -> Result<(), StoreError> {
        let mut state = self.lock()?;
        let existing = state
            .connections
            .iter()
            .find(|r| r.connection_id() == registration.connection_id());
        match existing {
            Some(r) if r == registration => Ok(()),
            Some(_) => Err(StoreError::Rejected(Rejection::AlreadyRegistered)),
            None => {
                state.connections.push(registration.clone());
                Ok(())
            }
        }
    }

    async fn list_connection_registrations(&self) -> Result<Vec<ExternalRegistration>, StoreError> {
        Ok(self.lock()?.connections.clone())
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    use super::*;

    fn run<T>(f: impl Future<Output = T>) -> T {
        let mut f = pin!(f);
        match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("not ready"),
        }
    }

    // AUDB-5: 毒されたロックは成功と読まない。
    #[test]
    fn poisoned_lock_is_unknown() {
        let store = MemoryStore::new();
        std::thread::scope(|s| {
            let joined = s
                .spawn(|| {
                    let _guard = store.state.lock().unwrap();
                    panic!("poison");
                })
                .join();
            assert!(joined.is_err());
        });
        assert_eq!(
            run(store.list_connection_registrations()).map(|v| v.len()),
            Err(StoreError::Unknown)
        );
    }
}

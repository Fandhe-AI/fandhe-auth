//! 進行中の状態のメモリ実装（試験専用の代替アダプター。TASK-729 5/10。TASK-793 3/6 で `AUDB-73` と照らして確かめた）。
//!
//! プロセス内のロックだけで守るので、プロセスをまたぐ原子性（`AUDB-15`・`AUDB-73` の操作 (1)）の証拠にならず、
//! 保存の全体のダンプの走査（同 (4)）も受け持たない。本番の実装の代わりに使わない（`LIB-6`）。
//! 判定と消費済みの印は 1 回のロックの中で行い、ロックを持ったまま `await` しない。消費の後は中身を残さず印だけを残す（`AUDB-73`）。
//! `#[cfg(test)]` のため本番のビルドに現れない。この実装があることは `AUDB-73` を満たしたことを意味しない（`ACPT-7`）。

use std::sync::Mutex;

use super::flow_seal::StoredFlow;
use super::flow_store::{ConsumeOutcome, FlowStateStore, FlowStoreError, PutOutcome, StateKey};

enum Entry {
    Pending(StoredFlow),
    Consumed,
}

/// 試験専用の保存先。`Debug` は実装しない。
#[derive(Default)]
pub(super) struct MemoryFlowStateStore {
    rows: Mutex<Vec<(StateKey, Entry)>>,
}

impl FlowStateStore for MemoryFlowStateStore {
    async fn put(&self, key: &StateKey, flow: StoredFlow) -> Result<PutOutcome, FlowStoreError> {
        let mut rows = self.rows.lock().map_err(|_| FlowStoreError::Unknown)?;
        // SECR-10: 鍵は `StateKey` のまま持ち、照合の瞬間だけ `expose()` を借りる。
        if rows.iter().any(|(k, _)| k.expose() == key.expose()) {
            return Ok(PutOutcome::AlreadyExists);
        }
        rows.push((key.clone(), Entry::Pending(flow)));
        Ok(PutOutcome::Stored)
    }

    async fn consume_once(
        &self,
        key: &StateKey,
        now_ms: i64,
    ) -> Result<ConsumeOutcome, FlowStoreError> {
        let mut rows = self.rows.lock().map_err(|_| FlowStoreError::Unknown)?;
        let Some((_, entry)) = rows.iter_mut().find(|(k, _)| k.expose() == key.expose()) else {
            return Ok(ConsumeOutcome::NotFound);
        };
        // 期限の内外によらず、同じロックの中で中身を消して印だけにする。
        match std::mem::replace(entry, Entry::Consumed) {
            Entry::Consumed => Ok(ConsumeOutcome::AlreadyConsumed),
            Entry::Pending(flow) if now_ms < flow.expires_at_ms() => {
                Ok(ConsumeOutcome::Consumed(flow))
            }
            Entry::Pending(_) => Ok(ConsumeOutcome::Expired),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::panic::{AssertUnwindSafe, catch_unwind};

    use fandhe_auth_secret::SecretString;

    use super::super::flow_seal::SealedValue;
    use super::super::flow_store_tests::{EXP, run};
    use super::*;

    fn key(name: &str) -> StateKey {
        StateKey::new(SecretString::new(name.to_string())).unwrap()
    }

    fn state() -> StoredFlow {
        let sealed = SealedValue::new(SecretString::new("sealed".to_string())).unwrap();
        StoredFlow::new(sealed, EXP)
    }

    fn kind_of(store: &MemoryFlowStateStore, name: &str) -> Option<bool> {
        let rows = store.rows.lock().unwrap();
        rows.iter()
            .find(|(k, _)| k.expose() == name)
            .map(|(_, e)| matches!(e, Entry::Pending(_)))
    }

    #[test]
    fn audb28_poisoned_lock_is_unknown_not_success() {
        let store = MemoryFlowStateStore::default();
        let k = key("k0");
        assert!(matches!(
            run(store.put(&k, state())),
            Ok(PutOutcome::Stored)
        ));
        let _ = catch_unwind(AssertUnwindSafe(|| {
            let _guard = store.rows.lock().unwrap();
            panic!("poison for test");
        }));
        assert!(matches!(
            run(store.put(&key("k1"), state())),
            Err(FlowStoreError::Unknown)
        ));
        assert!(matches!(
            run(store.consume_once(&k, 1)),
            Err(FlowStoreError::Unknown)
        ));
    }

    #[test]
    fn audb73_consumed_row_keeps_only_the_mark() {
        let store = MemoryFlowStateStore::default();
        let k = key("k0");
        run(store.put(&k, state())).unwrap();
        assert!(matches!(
            run(store.consume_once(&k, 1)),
            Ok(ConsumeOutcome::Consumed(_))
        ));
        assert_eq!(kind_of(&store, "k0"), Some(false));
        assert!(matches!(
            run(store.consume_once(&k, 1)),
            Ok(ConsumeOutcome::AlreadyConsumed)
        ));
        assert_eq!(kind_of(&store, "k0"), Some(false));
    }

    #[test]
    fn plg4_expired_attempt_keeps_only_the_mark() {
        for now in [EXP, EXP + 1] {
            let store = MemoryFlowStateStore::default();
            let k = key("k0");
            run(store.put(&k, state())).unwrap();
            assert!(matches!(
                run(store.consume_once(&k, now)),
                Ok(ConsumeOutcome::Expired)
            ));
            assert_eq!(kind_of(&store, "k0"), Some(false));
            // 時刻を戻しても未消費に戻らない。
            assert!(matches!(
                run(store.consume_once(&k, EXP - 1)),
                Ok(ConsumeOutcome::AlreadyConsumed)
            ));
        }
    }

    #[test]
    fn put_rejects_existing_key_without_touching_the_row() {
        let store = MemoryFlowStateStore::default();
        let (pending, consumed) = (key("k0"), key("k1"));
        run(store.put(&pending, state())).unwrap();
        run(store.put(&consumed, state())).unwrap();
        run(store.consume_once(&consumed, 1)).unwrap();
        for k in [&pending, &consumed] {
            assert!(matches!(
                run(store.put(k, state())),
                Ok(PutOutcome::AlreadyExists)
            ));
        }
        assert_eq!(kind_of(&store, "k0"), Some(true));
        assert_eq!(kind_of(&store, "k1"), Some(false));
        assert_eq!(store.rows.lock().unwrap().len(), 2);
    }
}

//! 進行中の状態のメモリ実装（試験専用。TASK-729 5/10）。
//!
//! プロセス内のロックだけで守るので、プロセスをまたぐ原子性の証拠にはならない（`AUDB-15`）。
//! 本番の実装の代わりに使わない（`LIB-6`）。判定と消費済みの印は 1 回のロックの中で行い、ロックを持ったまま `await` しない。

use std::sync::Mutex;

use super::FlowState;
use super::flow_store::{ConsumeOutcome, FlowStateStore, FlowStoreError, PutOutcome, StateKey};

enum Entry {
    Pending(FlowState),
    Consumed,
}

/// 試験専用の保存先。`Debug` は実装しない。
#[derive(Default)]
pub(super) struct MemoryFlowStateStore {
    rows: Mutex<Vec<(StateKey, Entry)>>,
}

impl FlowStateStore for MemoryFlowStateStore {
    async fn put(&self, key: &StateKey, state: FlowState) -> Result<PutOutcome, FlowStoreError> {
        let mut rows = self.rows.lock().map_err(|_| FlowStoreError::Unknown)?;
        // SECR-10: 鍵は `StateKey` のまま持ち、照合の瞬間だけ `expose()` を借りる。
        if rows.iter().any(|(k, _)| k.expose() == key.expose()) {
            return Ok(PutOutcome::AlreadyExists);
        }
        rows.push((key.clone(), Entry::Pending(state)));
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
        match entry {
            Entry::Consumed => Ok(ConsumeOutcome::AlreadyConsumed),
            Entry::Pending(state) if now_ms >= state.expires_at_ms() => Ok(ConsumeOutcome::Expired),
            Entry::Pending(_) => match std::mem::replace(entry, Entry::Consumed) {
                Entry::Pending(state) => Ok(ConsumeOutcome::Consumed(state)),
                Entry::Consumed => Ok(ConsumeOutcome::AlreadyConsumed),
            },
        }
    }
}

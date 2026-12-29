//! 排他の保持者以外の口の見え方を変える模擬（TASK-325）。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use fandhe_auth_client::refresh_coalesce::session_refresh::{
    RenewedTokens, SendMark, SessionTokenStore, StoreRenewed, StoredRefresh,
};
use fandhe_auth_client::refresh_coalesce::shared::SessionLock;

use super::record::{MemLock, MockError, Peek, RefreshId};
use super::subject::{FaultGuard, Subject};
use super::{KEY, Probe, SECOND_KEY, yield_once};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    /// 陰性対照。排他の間の書き込みを、`FaultGuard` の drop まで他の口に見せない。
    DeferredCommit,
    /// 正しい形。排他の間は、他の口の読み書きが待つ（保持者の書き込みは確定している）。
    RowLock,
}

/// 排他の保持者以外の口の見え方を変える模擬。
pub(super) struct HolderViewStore {
    inner: Subject,
    mode: Mode,
    /// 保持者がいる間だけ、取得した時点の記録を持つ。
    view: CommittedView,
    /// この口が保持者。
    holding: Arc<AtomicBool>,
}

type CommittedView = Arc<Mutex<Option<[(u32, Peek); 2]>>>;

pub(super) struct HoldingGuard {
    view: CommittedView,
    holding: Arc<AtomicBool>,
    _inner: FaultGuard,
}

impl Drop for HoldingGuard {
    fn drop(&mut self) {
        self.holding.store(false, Ordering::SeqCst);
        *self.view.lock().expect("view") = None;
    }
}

/// 別の口の操作の間だけ、記録を保持の前の内容に差し替える。
struct SwappedRecords<'a> {
    store: &'a HolderViewStore,
    working: Option<[(u32, Peek); 2]>,
}

fn snap(record: &MemLock) -> [(u32, Peek); 2] {
    [KEY, SECOND_KEY].map(|key| (key, record.peek(key)))
}

fn put(record: &MemLock, rows: [(u32, Peek); 2]) {
    for (key, peek) in rows {
        record.poke(key, peek);
    }
}

impl Drop for SwappedRecords<'_> {
    fn drop(&mut self) {
        if let Some(working) = self.working {
            let record = self.store.inner.record();
            *self.store.view.lock().expect("view") = Some(snap(record));
            put(record, working);
        }
    }
}

impl HolderViewStore {
    pub(super) fn new(mode: Mode, first: RefreshId, second: RefreshId) -> Self {
        HolderViewStore {
            inner: Subject::new(None, first, second),
            mode,
            view: CommittedView::default(),
            holding: Arc::default(),
        }
    }

    fn held_elsewhere(&self) -> Option<[(u32, Peek); 2]> {
        let view = *self.view.lock().expect("view");
        view.filter(|_| !self.holding.load(Ordering::SeqCst))
    }

    fn swap(&self) -> SwappedRecords<'_> {
        let working = self.held_elsewhere().map(|committed| {
            let working = snap(self.inner.record());
            put(self.inner.record(), committed);
            working
        });
        SwappedRecords {
            store: self,
            working,
        }
    }

    async fn enter(&self) -> Option<SwappedRecords<'_>> {
        match self.mode {
            Mode::DeferredCommit => Some(self.swap()),
            Mode::RowLock => {
                self.wait_for_holder().await;
                None
            }
        }
    }
}

impl Probe for HolderViewStore {
    fn revoke(&self, key: u32) {
        let _swapped = (self.mode == Mode::DeferredCommit).then(|| self.swap());
        self.inner.revoke(key);
    }

    fn login_again(&self, key: u32, refresh: RefreshId) {
        let _swapped = (self.mode == Mode::DeferredCommit).then(|| self.swap());
        self.inner.login_again(key, refresh);
    }

    fn pass_time(&self) {
        self.inner.pass_time();
    }

    async fn wait_for_holder(&self) {
        while self.mode == Mode::RowLock && self.held_elsewhere().is_some() {
            yield_once().await;
        }
    }

    fn second_instance(&self) -> Self {
        HolderViewStore {
            inner: self.inner.second_instance(),
            mode: self.mode,
            view: Arc::clone(&self.view),
            holding: Arc::default(),
        }
    }

    fn snapshot(&self, key: u32) -> (u64, RefreshId, RefreshId, bool) {
        self.inner.snapshot(key)
    }
}

impl SessionLock<u32> for HolderViewStore {
    type Guard = HoldingGuard;
    type Error = MockError;

    async fn generation(&self, key: &u32) -> Result<u64, MockError> {
        let _swapped = self.enter().await;
        self.inner.generation(key).await
    }

    async fn acquire(&self, key: &u32) -> Result<(HoldingGuard, u64), MockError> {
        let (inner, generation) = self.inner.acquire(key).await?;
        *self.view.lock().expect("view") = Some(snap(self.inner.record()));
        self.holding.store(true, Ordering::SeqCst);
        let guard = HoldingGuard {
            view: Arc::clone(&self.view),
            holding: Arc::clone(&self.holding),
            _inner: inner,
        };
        Ok((guard, generation))
    }
}

impl SessionTokenStore<u32> for HolderViewStore {
    async fn begin_refresh(&self, key: &u32, observed: u64) -> Result<StoredRefresh, MockError> {
        let _swapped = self.enter().await;
        self.inner.begin_refresh(key, observed).await
    }

    async fn release_mark(
        &self,
        key: &u32,
        observed: u64,
        mark: SendMark,
    ) -> Result<(), MockError> {
        let _swapped = self.enter().await;
        self.inner.release_mark(key, observed, mark).await
    }

    async fn store_renewed(
        &self,
        key: &u32,
        observed: u64,
        tokens: &RenewedTokens,
    ) -> Result<StoreRenewed, MockError> {
        let _swapped = self.enter().await;
        self.inner.store_renewed(key, observed, tokens).await
    }
}

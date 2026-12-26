//! 排他を持っている間に、別の口から記録を見るケースと、その陰性対照（TASK-325 3/8。OCL-56・AUDB-20）。
//! 開始・保存の書き込みを排他の解放まで確定しない実装は、貸出の期限切れや停止で印が消える。

use std::sync::{Arc, Mutex};

use super::super::super::shared::Peek;
use super::super::*;
use super::cases::{
    NOT_MARKED, Outcome, POLL_LIMIT, RecordProbe, SECOND_KEY, ensure, lock_once, mark, poll_up_to,
    save, stored,
};
use super::subject::{Guard, Subject};

/// 別の口が、排他の保持中に待って進まなかった。合格にも不合格にも数えない。
pub(super) const UNCONFIRMED: &str = "unconfirmed: another instance waited for the holder";

/// 別の口の操作を、poll の上限まで進める。
fn elsewhere<T, E>(fut: impl Future<Output = Result<T, E>>) -> Result<T, &'static str> {
    poll_up_to(std::pin::pin!(fut), POLL_LIMIT)
        .ok_or(UNCONFIRMED)?
        .map_err(|_| "another instance failed")
}

fn stays_marked<S>(other: &S, observed: u64, reason: &'static str) -> Outcome
where
    S: SessionTokenStore<u32> + RecordProbe,
{
    let got = elsewhere(other.begin_refresh(&KEY, observed))?;
    ensure(matches!(got, StoredRefresh::Unresolved), reason)
}

pub(super) fn a_held_mark_is_visible<S>(store: &S) -> Outcome
where
    S: SessionTokenStore<u32> + RecordProbe,
{
    let other = store.second_instance();
    let (_guard, held) = lock_once(store, KEY, "setup: acquire did not complete")?;
    mark(store, KEY, held, NOT_MARKED)?;
    stays_marked(&other, held, "a mark placed by the holder was not visible")
}

pub(super) fn a_held_store_is_visible<S>(store: &S) -> Outcome
where
    S: SessionTokenStore<u32> + RecordProbe,
{
    let other = store.second_instance();
    let (_guard, held) = lock_once(store, KEY, "setup: acquire did not complete")?;
    mark(store, KEY, held, NOT_MARKED)?;
    stored(store, KEY, held, 10)?;
    let now = elsewhere(other.generation(&KEY))?;
    ensure(
        now > held,
        "a generation stored by the holder was not visible",
    )?;
    let got = elsewhere(other.begin_refresh(&KEY, now))?;
    ensure(
        matches!(&got, StoredRefresh::Current { refresh, .. }
            if RefreshId::from_secret(refresh).number() == 10),
        "a refresh stored by the holder was not visible",
    )
}

pub(super) fn a_revocation_reaches_the_holder<S>(store: &S) -> Outcome
where
    S: SessionTokenStore<u32> + RecordProbe,
{
    let other = store.second_instance();
    let (_guard, held) = lock_once(store, KEY, "setup: acquire did not complete")?;
    mark(store, KEY, held, NOT_MARKED)?;
    // 失効の口は同期なので、先に別の口が待たされないことを確かめる。
    elsewhere(other.begin_refresh(&KEY, held))?;
    other.revoke(KEY);
    ensure(
        save(store, KEY, held, 10)? == StoreRenewed::Superseded,
        "a store was accepted after another instance revoked the record",
    )
}

pub(super) fn a_held_mark_outlives_time<S>(store: &S) -> Outcome
where
    S: SessionTokenStore<u32> + RecordProbe,
{
    let other = store.second_instance();
    let (_guard, held) = lock_once(store, KEY, "setup: acquire did not complete")?;
    mark(store, KEY, held, NOT_MARKED)?;
    store.pass_time();
    stays_marked(&other, held, "a held mark was lost as time passed")
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    /// 陰性対照。排他の間の書き込みを、`Guard` の drop まで他の口に見せない。
    DeferredCommit,
    /// 正しい形。排他の間は、他の口の読み書きが待つ（保持者の書き込みは確定している）。
    RowLock,
}

/// 排他の保持者以外の口の見え方を変える模擬。
pub(super) struct Holding {
    inner: Subject,
    mode: Mode,
    /// 保持者がいる間だけ、取得した時点の記録を持つ。
    view: View,
    /// この口が保持者。
    holding: Arc<AtomicBool>,
}

type View = Arc<Mutex<Option<[(u32, Peek); 2]>>>;

pub(super) struct HoldingGuard {
    view: View,
    holding: Arc<AtomicBool>,
    _inner: Guard,
}

impl Drop for HoldingGuard {
    fn drop(&mut self) {
        self.holding.store(false, Ordering::SeqCst);
        *self.view.lock().expect("view") = None;
    }
}

/// 別の口の操作の間だけ、記録を保持の前の内容に差し替える。
struct Swapped<'a> {
    store: &'a Holding,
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

impl Drop for Swapped<'_> {
    fn drop(&mut self) {
        if let Some(working) = self.working {
            let record = self.store.inner.record();
            *self.store.view.lock().expect("view") = Some(snap(record));
            put(record, working);
        }
    }
}

impl Holding {
    pub(super) fn new(mode: Mode) -> Self {
        Holding {
            inner: Subject::new(None),
            mode,
            view: View::default(),
            holding: Arc::default(),
        }
    }

    fn held_elsewhere(&self) -> Option<[(u32, Peek); 2]> {
        let view = *self.view.lock().expect("view");
        view.filter(|_| !self.holding.load(Ordering::SeqCst))
    }

    fn swap(&self) -> Swapped<'_> {
        let working = self.held_elsewhere().map(|committed| {
            let working = snap(self.inner.record());
            put(self.inner.record(), committed);
            working
        });
        Swapped {
            store: self,
            working,
        }
    }

    async fn enter(&self) -> Option<Swapped<'_>> {
        match self.mode {
            Mode::DeferredCommit => Some(self.swap()),
            Mode::RowLock => {
                while self.held_elsewhere().is_some() {
                    yield_once().await;
                }
                None
            }
        }
    }
}

impl RecordProbe for Holding {
    fn revoke(&self, key: u32) {
        let _swapped = (self.mode == Mode::DeferredCommit).then(|| self.swap());
        self.inner.revoke(key);
    }

    fn login_again(&self, key: u32) {
        let _swapped = (self.mode == Mode::DeferredCommit).then(|| self.swap());
        self.inner.login_again(key);
    }

    fn pass_time(&self) {
        self.inner.pass_time();
    }

    fn second_instance(&self) -> Self {
        Holding {
            inner: self.inner.second_instance(),
            mode: self.mode,
            view: Arc::clone(&self.view),
            holding: Arc::default(),
        }
    }

    fn fresh(&self) -> Self {
        Holding::new(self.mode)
    }

    fn snapshot(&self, key: u32) -> (u64, u64, bool) {
        self.inner.snapshot(key)
    }
}

impl SessionLock<u32> for Holding {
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

impl SessionTokenStore<u32> for Holding {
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

//! インスタンスをまたぐと破れる模擬（TASK-325）。記録の欄を 1 つだけプロセス内の写しで読む形と、
//! プロセス内の lock だけで操作を直列にする形。`Gated` の lock を共有すれば正しい形になる
//! （同じ口の呼び出しを重ねて入れる再入の形を除く）。

use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use fandhe_auth_client::refresh_coalesce::session_refresh::{
    RenewedTokens, SendMark, SessionTokenStore, StoreRenewed, StoredRefresh,
};
use fandhe_auth_client::refresh_coalesce::shared::SessionLock;

use super::record::{MockError, Peek, RefreshId};
use super::subject::{Fault, FaultGuard, Subject};
use super::{ABSENT_KEY, Probe, block_on, yield_once};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Field {
    /// 次の印の番号の数え上げ。
    Number,
    Refresh,
    Presence,
    Generation,
    Mark,
}

pub(super) const FIELDS: [Field; 5] = [
    Field::Number,
    Field::Refresh,
    Field::Presence,
    Field::Generation,
    Field::Mark,
];

pub(super) struct CachedFieldStore {
    inner: Subject,
    field: Field,
    /// 写しを、自分の書き込みで直す。
    updates: bool,
    /// key ごとに、最初に使うときに作る。番号の数え上げは 0 から始める。
    copy: Mutex<HashMap<u32, Peek>>,
}

impl CachedFieldStore {
    pub(super) fn new(field: Field, updates: bool, first: RefreshId, second: RefreshId) -> Self {
        CachedFieldStore {
            inner: Subject::new(None, first, second),
            field,
            updates,
            copy: Mutex::default(),
        }
    }

    fn copy(&self, key: u32) -> Peek {
        let mut copy = self.copy.lock().expect("local copy");
        *copy.entry(key).or_insert_with(|| Peek {
            marks: 0,
            ..self.inner.record().peek(key)
        })
    }

    /// `to` の写している欄を `from` の値にする。
    fn take(&self, to: &mut Peek, from: Peek) {
        match self.field {
            Field::Number => to.marks = from.marks,
            Field::Refresh => to.refresh = from.refresh,
            Field::Presence => to.present = from.present,
            Field::Generation => to.generation = from.generation,
            Field::Mark => to.mark = from.mark,
        }
    }

    fn differs(&self, a: Peek, b: Peek) -> bool {
        let mut merged = a;
        self.take(&mut merged, b);
        merged != a
    }

    fn update(&self, key: u32, from: Peek) {
        if self.updates
            && let Some(copy) = self.copy.lock().expect("local copy").get_mut(&key)
        {
            self.take(copy, from);
        }
    }

    /// 写している欄を写しの値に見せて操作を実行し、操作が書かなかった欄は記録の値に戻す。
    fn through<T>(&self, key: u32, op: impl FnOnce() -> T) -> T {
        let record = self.inner.record();
        let real = record.peek(key);
        let mut view = real;
        self.take(&mut view, self.copy(key));
        record.poke(key, view);
        let out = op();
        let after = record.peek(key);
        // 保存が成立すれば、印の消去も書いたことになる。
        let wrote = self.differs(after, view)
            || (self.field == Field::Mark && after.generation != view.generation);
        let mut merged = after;
        if wrote {
            self.update(key, after);
        } else {
            self.take(&mut merged, real);
        }
        record.poke(key, merged);
        out
    }
}

impl Probe for CachedFieldStore {
    fn revoke(&self, key: u32) {
        self.copy(key);
        self.inner.revoke(key);
        self.update(key, self.inner.record().peek(key));
    }

    fn login_again(&self, key: u32, refresh: RefreshId) {
        self.copy(key);
        self.inner.login_again(key, refresh);
        self.update(key, self.inner.record().peek(key));
    }

    fn pass_time(&self) {
        self.inner.pass_time();
    }

    fn second_instance(&self) -> Self {
        CachedFieldStore {
            inner: self.inner.second_instance(),
            field: self.field,
            updates: self.updates,
            copy: Mutex::default(),
        }
    }

    fn snapshot(&self, key: u32) -> (u64, RefreshId, RefreshId, bool) {
        self.inner.snapshot(key)
    }
}

impl SessionLock<u32> for CachedFieldStore {
    type Guard = FaultGuard;
    type Error = MockError;

    async fn generation(&self, key: &u32) -> Result<u64, MockError> {
        if self.field == Field::Generation {
            return Ok(self.copy(*key).generation);
        }
        self.inner.generation(key).await
    }

    async fn acquire(&self, key: &u32) -> Result<(FaultGuard, u64), MockError> {
        let (guard, generation) = self.inner.acquire(key).await?;
        if self.field == Field::Generation {
            return Ok((guard, self.copy(*key).generation));
        }
        Ok((guard, generation))
    }
}

impl SessionTokenStore<u32> for CachedFieldStore {
    async fn begin_refresh(&self, key: &u32, observed: u64) -> Result<StoredRefresh, MockError> {
        self.through(*key, || block_on(self.inner.begin_refresh(key, observed)))
    }

    async fn release_mark(
        &self,
        key: &u32,
        observed: u64,
        mark: SendMark,
    ) -> Result<(), MockError> {
        self.through(*key, || {
            block_on(self.inner.release_mark(key, observed, mark))
        })
    }

    async fn store_renewed(
        &self,
        key: &u32,
        observed: u64,
        tokens: &RenewedTokens,
    ) -> Result<StoreRenewed, MockError> {
        self.through(*key, || {
            block_on(self.inner.store_renewed(key, observed, tokens))
        })
    }
}

/// 開始・解放・保存を 1 つの lock で直列にする。
pub(super) struct Gated {
    inner: Subject,
    busy: Arc<Mutex<Holder>>,
    /// 別のインスタンスとも同じ lock を使う。
    shared: bool,
    /// 同じインスタンスの呼び出しは、保持中の lock に重ねて入れる。
    reentrant: bool,
    port: usize,
    ports: Arc<AtomicUsize>,
    fault: Option<Fault>,
    /// 開始が lock の外で記録を読み、lock の後は印だけを確かめる（保存は lock の中で譲る）。
    stale: bool,
    /// 世代の読み取りも lock を待ち、保存は lock の中で譲る正しい形。値は世代の読み取りが待った回数。
    blocking_reads: Option<Arc<AtomicUsize>>,
}

/// lock を持つ口と、その口の中で重ねて入った数。
#[derive(Default)]
struct Holder {
    port: usize,
    depth: usize,
}

struct Turn<'a>(&'a Mutex<Holder>);

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        self.0.lock().expect("turn").depth -= 1;
    }
}

impl Gated {
    pub(super) fn new(
        fault: Option<Fault>,
        shared: bool,
        first: RefreshId,
        second: RefreshId,
    ) -> Self {
        Gated {
            inner: Subject::new(fault, first, second),
            busy: Arc::default(),
            shared,
            reentrant: false,
            port: 0,
            ports: Arc::default(),
            fault,
            stale: false,
            blocking_reads: None,
        }
    }

    /// 口をまたぐと直列だが、同じ口の中では割れる形（接続の単位で重ねて取れる lock）。
    pub(super) fn reentrant_by_port(
        fault: Option<Fault>,
        first: RefreshId,
        second: RefreshId,
    ) -> Self {
        Gated {
            reentrant: true,
            ..Gated::new(fault, true, first, second)
        }
    }

    pub(super) fn reading_before_the_lock(first: RefreshId, second: RefreshId) -> Self {
        Gated {
            stale: true,
            ..Gated::new(None, true, first, second)
        }
    }

    pub(super) fn blocking_reads(
        waited: Arc<AtomicUsize>,
        first: RefreshId,
        second: RefreshId,
    ) -> Self {
        Gated {
            blocking_reads: Some(waited),
            ..Gated::new(None, true, first, second)
        }
    }

    async fn turn(&self) -> Turn<'_> {
        loop {
            {
                let mut holder = self.busy.lock().expect("turn");
                if holder.depth == 0 || (self.reentrant && holder.port == self.port) {
                    holder.port = self.port;
                    holder.depth += 1;
                    return Turn(&self.busy);
                }
            }
            yield_once().await;
        }
    }
}

impl Probe for Gated {
    fn revoke(&self, key: u32) {
        self.inner.revoke(key);
    }

    fn login_again(&self, key: u32, refresh: RefreshId) {
        self.inner.login_again(key, refresh);
    }

    fn pass_time(&self) {
        self.inner.pass_time();
    }

    fn second_instance(&self) -> Self {
        Gated {
            inner: self.inner.second_instance(),
            busy: if self.shared {
                Arc::clone(&self.busy)
            } else {
                Arc::default()
            },
            shared: self.shared,
            reentrant: self.reentrant,
            port: self.ports.fetch_add(1, Ordering::SeqCst) + 1,
            ports: Arc::clone(&self.ports),
            fault: self.fault,
            stale: self.stale,
            blocking_reads: self.blocking_reads.clone(),
        }
    }

    fn snapshot(&self, key: u32) -> (u64, RefreshId, RefreshId, bool) {
        self.inner.snapshot(key)
    }
}

impl SessionLock<u32> for Gated {
    type Guard = FaultGuard;
    type Error = MockError;

    async fn generation(&self, key: &u32) -> Result<u64, MockError> {
        let _turn = match &self.blocking_reads {
            Some(waited) => {
                if self.busy.lock().expect("turn").depth > 0 {
                    waited.fetch_add(1, Ordering::SeqCst);
                }
                Some(self.turn().await)
            }
            None => None,
        };
        self.inner.generation(key).await
    }

    fn acquire(&self, key: &u32) -> impl Future<Output = Result<(FaultGuard, u64), MockError>> {
        self.inner.acquire(key)
    }
}

impl SessionTokenStore<u32> for Gated {
    async fn begin_refresh(&self, key: &u32, observed: u64) -> Result<StoredRefresh, MockError> {
        let early = self.inner.record().peek(*key);
        let _turn = self.turn().await;
        if self.stale && *key != ABSENT_KEY && early.present && early.generation == observed {
            let record = self.inner.record();
            if record.is_marked(*key) {
                return Ok(StoredRefresh::Unresolved);
            }
            let number = record.mark_count(*key) + 1;
            record.put_mark(*key, number);
            return Ok(StoredRefresh::Current {
                refresh: early.refresh.to_secret(),
                mark: SendMark::new(number),
            });
        }
        self.inner.begin_refresh(key, observed).await
    }

    async fn release_mark(
        &self,
        key: &u32,
        observed: u64,
        mark: SendMark,
    ) -> Result<(), MockError> {
        let _turn = self.turn().await;
        self.inner.release_mark(key, observed, mark).await
    }

    async fn store_renewed(
        &self,
        key: &u32,
        observed: u64,
        tokens: &RenewedTokens,
    ) -> Result<StoreRenewed, MockError> {
        let _turn = self.turn().await;
        if self.stale || self.blocking_reads.is_some() {
            yield_once().await;
        }
        self.inner.store_renewed(key, observed, tokens).await
    }
}

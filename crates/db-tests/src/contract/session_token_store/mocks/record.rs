//! 共有の記録の模擬（排他・世代・今の refresh を 1 つの記録に持つ）と、合成の refresh の番号。
//! `client` の `tests/refresh_compare/shared.rs` の `MemLock` を削って写したもので、元の方は
//! 契約ケースを通らない（依存の向き（LIB-16）のため共有しない）。

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use fandhe_auth_client::refresh_coalesce::session_refresh::{SendMark, StoredRefresh};
use fandhe_auth_client::refresh_coalesce::shared::SessionLock;
use fandhe_auth_secret::SecretString;

use super::super::harness::ACCESS_OFFSET;

/// 合成の refresh。秘密値の型との変換は、値の 10 進で行う（SECR-23〜SECR-27）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct RefreshId(pub(super) u64);

/// 数は合成値そのものなので出さない。
impl std::fmt::Debug for RefreshId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RefreshId(..)")
    }
}

impl RefreshId {
    /// 値を消した欄（refresh・アクセストークン）。合成値は 0 にならない。
    pub(super) const ERASED: RefreshId = RefreshId(0);

    /// この refresh と組のアクセストークン（`Values::renewed` の組の番号の差と同じ）。
    pub(super) fn access(self) -> RefreshId {
        RefreshId(self.0 + ACCESS_OFFSET)
    }

    /// 同じ記録の組の番号 11。順の実行は `First` に書かないので「表にある別の refresh」になる。
    pub(super) fn other(self) -> RefreshId {
        RefreshId(self.0 / 10_000 * 10_000 + 11)
    }

    pub(super) fn to_secret(self) -> SecretString {
        SecretString::new(self.0.to_string())
    }

    pub(super) fn from_secret(secret: &SecretString) -> Self {
        RefreshId(secret.expose().parse().expect("synthetic refresh id"))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct MockError;

struct Slot {
    holders: usize,
    generation: u64,
    refresh: RefreshId,
    access: RefreshId,
    removed: bool,
    mark: Option<SendMark>,
    marks: u64,
    waiters: Vec<(u64, Waker)>,
}

struct State {
    slots: BTreeMap<u32, Slot>,
    next_waiter: u64,
    acquires: usize,
}

struct Inner {
    initial: RefreshId,
    exclusive: bool,
    bump_generation: bool,
    state: Mutex<State>,
}

impl Inner {
    fn st(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().expect("shared record lock")
    }

    fn slot<'a>(&self, s: &'a mut State, key: u32) -> &'a mut Slot {
        s.slots.entry(key).or_insert_with(|| Slot {
            holders: 0,
            generation: 0,
            refresh: self.initial,
            access: self.initial.access(),
            removed: false,
            mark: None,
            marks: 0,
            waiters: Vec::new(),
        })
    }
}

/// 1 つの key の記録の欄。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Peek {
    pub(super) present: bool,
    pub(super) generation: u64,
    pub(super) refresh: RefreshId,
    pub(super) access: RefreshId,
    pub(super) mark: Option<u64>,
    /// 印の番号の数え上げ。
    pub(super) marks: u64,
}

/// インスタンス間で共有する記録。`clone` した全員が同じ記録を見る。
#[derive(Clone)]
pub(super) struct MemLock(Arc<Inner>);

impl MemLock {
    fn build(initial: RefreshId, exclusive: bool, bump_generation: bool) -> Self {
        MemLock(Arc::new(Inner {
            initial,
            exclusive,
            bump_generation,
            state: Mutex::new(State {
                slots: BTreeMap::new(),
                next_waiter: 0,
                acquires: 0,
            }),
        }))
    }

    pub(super) fn new(initial: RefreshId) -> Self {
        Self::build(initial, true, true)
    }

    /// 排他しない陰性対照。
    pub(super) fn without_exclusion(initial: RefreshId) -> Self {
        Self::build(initial, false, true)
    }

    /// 書き込みで世代を進めない陰性対照。
    pub(super) fn without_generation_bump(initial: RefreshId) -> Self {
        Self::build(initial, true, false)
    }

    pub(super) fn read(&self, key: u32) -> RefreshId {
        let mut s = self.0.st();
        self.0.slot(&mut s, key).refresh
    }

    /// 組の書き換えと世代の加算を同じ lock の中で行う。
    pub(super) fn store(&self, key: u32, next: RefreshId) {
        let mut s = self.0.st();
        let bump = self.0.bump_generation;
        let slot = self.0.slot(&mut s, key);
        slot.refresh = next;
        slot.access = next.access();
        slot.removed = false;
        slot.mark = None;
        if bump {
            slot.generation += 1;
        }
    }

    /// 失効・世代・印の確認と、印を置いて今の refresh を返すことを、同じ lock の中で行う。
    pub(super) fn begin_at(&self, key: u32, observed: u64) -> StoredRefresh {
        let mut s = self.0.st();
        let slot = self.0.slot(&mut s, key);
        if slot.removed {
            StoredRefresh::Missing
        } else if slot.generation != observed {
            StoredRefresh::Superseded
        } else if slot.mark.is_some() {
            StoredRefresh::Unresolved
        } else {
            slot.marks += 1;
            let mark = SendMark::new(slot.marks);
            slot.mark = Some(mark);
            StoredRefresh::Current {
                refresh: slot.refresh.to_secret(),
                mark,
            }
        }
    }

    /// 世代と印の番号が一致するときだけ、印を解く。
    pub(super) fn release_mark(&self, key: u32, observed: u64, mark: SendMark) {
        let mut s = self.0.st();
        let slot = self.0.slot(&mut s, key);
        if slot.generation == observed && slot.mark == Some(mark) {
            slot.mark = None;
        }
    }

    // 以下の 4 つは、契約を破って操作を割る模擬のためのもの。
    pub(super) fn mark_count(&self, key: u32) -> u64 {
        let mut s = self.0.st();
        self.0.slot(&mut s, key).marks
    }

    /// 確認せずに、指定の番号の印を置く。
    pub(super) fn put_mark(&self, key: u32, number: u64) {
        let mut s = self.0.st();
        let slot = self.0.slot(&mut s, key);
        slot.marks = slot.marks.max(number);
        slot.mark = Some(SendMark::new(number));
    }

    /// 世代を進めずに組を書き換える。
    pub(super) fn set_tokens(&self, key: u32, next: RefreshId) {
        self.set_refresh(key, next);
        self.set_access(key, next.access());
    }

    pub(super) fn set_access(&self, key: u32, next: RefreshId) {
        let mut s = self.0.st();
        self.0.slot(&mut s, key).access = next;
    }

    pub(super) fn access_of(&self, key: u32) -> RefreshId {
        let mut s = self.0.st();
        self.0.slot(&mut s, key).access
    }

    /// 世代を進めずに refresh の欄だけを書き換える。
    pub(super) fn set_refresh(&self, key: u32, next: RefreshId) {
        let mut s = self.0.st();
        self.0.slot(&mut s, key).refresh = next;
    }

    /// refresh を書かずに、世代を進めて印を消す。
    pub(super) fn advance(&self, key: u32) {
        let mut s = self.0.st();
        let slot = self.0.slot(&mut s, key);
        slot.generation += 1;
        slot.mark = None;
    }

    pub(super) fn peek(&self, key: u32) -> Peek {
        let mut s = self.0.st();
        let slot = self.0.slot(&mut s, key);
        Peek {
            present: !slot.removed,
            generation: slot.generation,
            refresh: slot.refresh,
            access: slot.access,
            mark: slot.mark.map(SendMark::number),
            marks: slot.marks,
        }
    }

    pub(super) fn poke(&self, key: u32, next: Peek) {
        let mut s = self.0.st();
        let slot = self.0.slot(&mut s, key);
        slot.removed = !next.present;
        slot.generation = next.generation;
        slot.refresh = next.refresh;
        slot.access = next.access;
        slot.mark = next.mark.map(SendMark::new);
        slot.marks = next.marks;
    }

    pub(super) fn is_marked(&self, key: u32) -> bool {
        let mut s = self.0.st();
        self.0.slot(&mut s, key).mark.is_some()
    }

    /// 記録があり世代が `observed` と等しいときだけ、同じ lock の中で書き換えて世代を進める。
    pub(super) fn store_if(&self, key: u32, observed: u64, next: RefreshId) -> bool {
        let mut s = self.0.st();
        let slot = self.0.slot(&mut s, key);
        if slot.removed || slot.generation != observed {
            return false;
        }
        slot.refresh = next;
        slot.access = next.access();
        slot.generation += 1;
        slot.mark = None;
        true
    }

    /// 失効を模す。排他は取らず、印を付けて世代を進め、refresh は残す。
    pub(super) fn revoke(&self, key: u32) {
        let mut s = self.0.st();
        let slot = self.0.slot(&mut s, key);
        slot.removed = true;
        slot.generation += 1;
        slot.mark = None;
    }

    /// 契約に反して世代を進めずに消す（有無の条件だけで弾けることを見る）。
    pub(super) fn remove_without_bump(&self, key: u32) {
        let mut s = self.0.st();
        self.0.slot(&mut s, key).removed = true;
    }

    pub(super) fn is_present(&self, key: u32) -> bool {
        let mut s = self.0.st();
        !self.0.slot(&mut s, key).removed
    }

    pub(super) fn generation_of(&self, key: u32) -> u64 {
        let mut s = self.0.st();
        self.0.slot(&mut s, key).generation
    }

    /// `key` の排他を今持っている数。
    pub(super) fn holders_of(&self, key: u32) -> usize {
        let mut s = self.0.st();
        self.0.slot(&mut s, key).holders
    }

    pub(super) fn acquires(&self) -> usize {
        self.0.st().acquires
    }
}

/// drop で排他を解放し、待つ側を起こす。
pub(super) struct MemGuard {
    inner: Arc<Inner>,
    key: u32,
}

impl Drop for MemGuard {
    fn drop(&mut self) {
        let wakers = {
            let mut s = self.inner.st();
            let slot = self.inner.slot(&mut s, self.key);
            slot.holders -= 1;
            slot.waiters
                .iter()
                .map(|(_, w)| w.clone())
                .collect::<Vec<_>>()
        };
        wakers.into_iter().for_each(Waker::wake);
    }
}

/// 排他を待つ future。drop（取り消し）で待ち行列から外れる。
pub(super) struct Acquire {
    inner: Arc<Inner>,
    key: u32,
    id: Option<u64>,
}

impl Future for Acquire {
    type Output = Result<(MemGuard, u64), MockError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let inner = Arc::clone(&self.inner);
        let key = self.key;
        let mut s = inner.st();
        let id = match self.id {
            Some(id) => id,
            None => {
                let id = s.next_waiter;
                s.next_waiter += 1;
                self.id = Some(id);
                id
            }
        };
        let exclusive = inner.exclusive;
        let slot = inner.slot(&mut s, key);
        if exclusive && slot.holders > 0 {
            match slot.waiters.iter_mut().find(|(i, _)| *i == id) {
                Some((_, w)) => w.clone_from(cx.waker()),
                None => slot.waiters.push((id, cx.waker().clone())),
            }
            return Poll::Pending;
        }
        slot.holders += 1;
        slot.waiters.retain(|(i, _)| *i != id);
        let generation = slot.generation;
        Poll::Ready(Ok((
            MemGuard {
                inner: Arc::clone(&inner),
                key,
            },
            generation,
        )))
    }
}

impl Drop for Acquire {
    fn drop(&mut self) {
        if let Some(id) = self.id {
            let mut s = self.inner.st();
            let key = self.key;
            self.inner
                .slot(&mut s, key)
                .waiters
                .retain(|(i, _)| *i != id);
        }
    }
}

impl SessionLock<u32> for MemLock {
    type Guard = MemGuard;
    type Error = MockError;

    fn generation(&self, key: &u32) -> impl Future<Output = Result<u64, MockError>> {
        let mut s = self.0.st();
        std::future::ready(Ok(self.0.slot(&mut s, *key).generation))
    }

    fn acquire(&self, key: &u32) -> impl Future<Output = Result<(MemGuard, u64), MockError>> {
        self.0.st().acquires += 1;
        Acquire {
            inner: Arc::clone(&self.0),
            key: *key,
            id: None,
        }
    }
}

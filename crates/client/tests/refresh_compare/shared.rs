//! 共有の記録の模擬（試験専用。TASK-597 3/6。OCL-56・AUDB-20）。
//! 排他・世代・今の refresh を 1 つの記録に持つ。値は連番の数値で、トークンは作らない。

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use fandhe_auth_client::refresh_coalesce::session_refresh::{SendMark, StoredRefresh};
use fandhe_auth_client::refresh_coalesce::shared::SessionLock;

use crate::provider::RefreshId;

#[derive(Debug, PartialEq, Eq)]
pub struct MockError;

struct Slot {
    holders: usize,
    generation: u64,
    refresh: RefreshId,
    removed: bool,
    mark: Option<SendMark>,
    marks: u64,
    waiters: Vec<(u64, Waker)>,
}

struct State {
    slots: BTreeMap<u32, Slot>,
    next_waiter: u64,
    held_now: usize,
    max_held: usize,
    acquires: usize,
    generations: usize,
    fail_acquire: bool,
    fail_generation: bool,
    fail_grant: bool,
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
            removed: false,
            mark: None,
            marks: 0,
            waiters: Vec::new(),
        })
    }
}

/// 1 つの key の記録の欄。
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Peek {
    pub present: bool,
    pub generation: u64,
    pub refresh: RefreshId,
    pub mark: Option<u64>,
    /// 印の番号の数え上げ。
    pub marks: u64,
}

/// インスタンス間で共有する記録。`clone` した全員が同じ記録を見る。
#[derive(Clone)]
pub struct MemLock(Arc<Inner>);

impl MemLock {
    fn build(initial: RefreshId, exclusive: bool, bump_generation: bool) -> Self {
        MemLock(Arc::new(Inner {
            initial,
            exclusive,
            bump_generation,
            state: Mutex::new(State {
                slots: BTreeMap::new(),
                next_waiter: 0,
                held_now: 0,
                max_held: 0,
                acquires: 0,
                generations: 0,
                fail_acquire: false,
                fail_generation: false,
                fail_grant: false,
            }),
        }))
    }

    pub fn new(initial: RefreshId) -> Self {
        Self::build(initial, true, true)
    }

    /// 排他しない陰性対照。
    pub fn without_exclusion(initial: RefreshId) -> Self {
        Self::build(initial, false, true)
    }

    /// 書き込みで世代を進めない陰性対照。
    pub fn without_generation_bump(initial: RefreshId) -> Self {
        Self::build(initial, true, false)
    }

    pub fn read(&self, key: u32) -> RefreshId {
        let mut s = self.0.st();
        self.0.slot(&mut s, key).refresh
    }

    /// refresh の書き換えと世代の加算を同じ lock の中で行う。
    pub fn store(&self, key: u32, next: RefreshId) {
        let mut s = self.0.st();
        let bump = self.0.bump_generation;
        let slot = self.0.slot(&mut s, key);
        slot.refresh = next;
        slot.removed = false;
        slot.mark = None;
        if bump {
            slot.generation += 1;
        }
    }

    /// 失効・世代・印の確認と、印を置いて今の refresh を返すことを、同じ lock の中で行う。
    pub fn begin_at(&self, key: u32, observed: u64) -> StoredRefresh {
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
    pub fn release_mark(&self, key: u32, observed: u64, mark: SendMark) {
        let mut s = self.0.st();
        let slot = self.0.slot(&mut s, key);
        if slot.generation == observed && slot.mark == Some(mark) {
            slot.mark = None;
        }
    }

    // 以下の 4 つは、契約を破って操作を割る模擬のためのもの。
    pub fn mark_count(&self, key: u32) -> u64 {
        let mut s = self.0.st();
        self.0.slot(&mut s, key).marks
    }

    /// 確認せずに、指定の番号の印を置く。
    pub fn put_mark(&self, key: u32, number: u64) {
        let mut s = self.0.st();
        let slot = self.0.slot(&mut s, key);
        slot.marks = slot.marks.max(number);
        slot.mark = Some(SendMark::new(number));
    }

    /// 世代を進めずに refresh を書き換える。
    pub fn set_refresh(&self, key: u32, next: RefreshId) {
        let mut s = self.0.st();
        self.0.slot(&mut s, key).refresh = next;
    }

    /// refresh を書かずに、世代を進めて印を消す。
    pub fn advance(&self, key: u32) {
        let mut s = self.0.st();
        let slot = self.0.slot(&mut s, key);
        slot.generation += 1;
        slot.mark = None;
    }

    pub fn peek(&self, key: u32) -> Peek {
        let mut s = self.0.st();
        let slot = self.0.slot(&mut s, key);
        Peek {
            present: !slot.removed,
            generation: slot.generation,
            refresh: slot.refresh,
            mark: slot.mark.map(SendMark::number),
            marks: slot.marks,
        }
    }

    pub fn poke(&self, key: u32, next: Peek) {
        let mut s = self.0.st();
        let slot = self.0.slot(&mut s, key);
        slot.removed = !next.present;
        slot.generation = next.generation;
        slot.refresh = next.refresh;
        slot.mark = next.mark.map(SendMark::new);
        slot.marks = next.marks;
    }

    pub fn is_marked(&self, key: u32) -> bool {
        let mut s = self.0.st();
        self.0.slot(&mut s, key).mark.is_some()
    }

    /// 記録があり世代が `observed` と等しいときだけ、同じ lock の中で書き換えて世代を進める。
    pub fn store_if(&self, key: u32, observed: u64, next: RefreshId) -> bool {
        let mut s = self.0.st();
        let slot = self.0.slot(&mut s, key);
        if slot.removed || slot.generation != observed {
            return false;
        }
        slot.refresh = next;
        slot.generation += 1;
        slot.mark = None;
        true
    }

    /// 失効を模す。排他は取らず、印を付けて世代を進め、refresh は残す。
    pub fn revoke(&self, key: u32) {
        let mut s = self.0.st();
        let slot = self.0.slot(&mut s, key);
        slot.removed = true;
        slot.generation += 1;
        slot.mark = None;
    }

    /// 失効と refresh の取り出しを同じ lock の中で行う。失効済みなら `None`。
    pub fn revoke_and_take(&self, key: u32) -> Option<RefreshId> {
        let mut s = self.0.st();
        let slot = self.0.slot(&mut s, key);
        if slot.removed {
            return None;
        }
        slot.removed = true;
        slot.generation += 1;
        slot.mark = None;
        Some(slot.refresh)
    }

    /// 世代が `observed` と一致するときだけ、同じ lock の中で失効させる（呼び出し側の義務の役）。
    pub fn revoke_if(&self, key: u32, observed: u64) -> bool {
        let mut s = self.0.st();
        let slot = self.0.slot(&mut s, key);
        if slot.removed || slot.generation != observed {
            return false;
        }
        slot.removed = true;
        slot.generation += 1;
        slot.mark = None;
        true
    }

    /// 契約に反して世代を進めずに消す（有無の条件だけで弾けることを見る）。
    pub fn remove_without_bump(&self, key: u32) {
        let mut s = self.0.st();
        self.0.slot(&mut s, key).removed = true;
    }

    pub fn is_present(&self, key: u32) -> bool {
        let mut s = self.0.st();
        !self.0.slot(&mut s, key).removed
    }

    pub fn generation_of(&self, key: u32) -> u64 {
        let mut s = self.0.st();
        self.0.slot(&mut s, key).generation
    }

    pub fn fail_next_acquire(&self) {
        self.0.st().fail_acquire = true;
    }

    /// 待った末、排他を渡す時点で 1 回だけ失敗させる。
    pub fn fail_next_grant(&self) {
        self.0.st().fail_grant = true;
    }

    pub fn fail_next_generation(&self) {
        self.0.st().fail_generation = true;
    }

    pub fn max_held(&self) -> usize {
        self.0.st().max_held
    }

    /// `key` の排他を今持っている数。
    pub fn holders_of(&self, key: u32) -> usize {
        let mut s = self.0.st();
        self.0.slot(&mut s, key).holders
    }

    pub fn held_now(&self) -> usize {
        self.0.st().held_now
    }

    pub fn acquires(&self) -> usize {
        self.0.st().acquires
    }

    pub fn generations(&self) -> usize {
        self.0.st().generations
    }

    pub fn waiters(&self, key: u32) -> usize {
        let mut s = self.0.st();
        self.0.slot(&mut s, key).waiters.len()
    }
}

/// drop で排他を解放し、待つ側を起こす。
pub struct MemGuard {
    inner: Arc<Inner>,
    key: u32,
}

impl Drop for MemGuard {
    fn drop(&mut self) {
        let wakers = {
            let mut s = self.inner.st();
            s.held_now -= 1;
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
pub struct Acquire {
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
        if std::mem::take(&mut s.fail_acquire) {
            return Poll::Ready(Err(MockError));
        }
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
        if std::mem::take(&mut s.fail_grant) {
            return Poll::Ready(Err(MockError));
        }
        let slot = inner.slot(&mut s, key);
        slot.holders += 1;
        slot.waiters.retain(|(i, _)| *i != id);
        let generation = slot.generation;
        s.held_now += 1;
        s.max_held = s.max_held.max(s.held_now);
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
        s.generations += 1;
        if std::mem::take(&mut s.fail_generation) {
            return std::future::ready(Err(MockError));
        }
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

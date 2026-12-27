//! セッション単位で、同時の更新を 1 件に束ねる処理（OCL-56 の (b)・AUDB-20）。
//!
//! 同じ key の更新が重なったとき、先頭の 1 件だけが Provider へ更新を出し、後続はその結果の
//! 複製を受け取る。重なった提示を Provider へ出さないので、`AUDB-19` の系列の失効（再ログイン）
//! を起こさない。契約（`AUDB-19`）そのものは変えない。
//! この束ねは 1 プロセス内に限り、インスタンスをまたぐ排他の契約と合成は [`shared`] が持つ。
//! 排他の実装は組込み先のストレージが満たす条件である（OCL-56）。
//! セッションの key で呼ぶ更新の入口（読む・出す・保存する順の固定）は [`session_refresh`] が持つ。
//! ログアウトの記録の失効と Provider の失効は [`session_logout`] が持つ。
//!
//! 束ねを外す設定・feature・環境変数は置かない。

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::hash::Hash;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Poll, Waker};

pub mod refresh_revocation;
pub mod session_logout;
pub mod session_refresh;
pub mod shared;

/// 更新が結果を出せなかったときの誤り。先頭・後続のどちらが受け取るかは各列挙子に書く。
///
/// 内部で再試行しない。古い値での再提示は系列の失効を招くため、判断は呼び出し側に残す。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CoalesceError {
    /// 先頭の future が完了せずに捨てられた（取り消し・panic の巻き戻し）。後続だけが受け取る。
    LeaderAbandoned,
    /// 共有の排他の取得に失敗した。更新は出していない。先頭も同じインスタンスの後続も受け取る。
    SharedLockFailed,
}

impl fmt::Display for CoalesceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CoalesceError::LeaderAbandoned => f.write_str("refresh leader was abandoned"),
            CoalesceError::SharedLockFailed => f.write_str("shared refresh lock failed"),
        }
    }
}

impl std::error::Error for CoalesceError {}

enum State<T> {
    /// 待機中の後続の (登録 id, waker)。後続が drop されたら自分の分を外す。
    Running(Vec<(u64, Waker)>),
    Done(Arc<T>),
    Abandoned,
}

struct Flight<T> {
    state: Mutex<State<T>>,
    next_id: AtomicU64,
}

/// 後続の待機登録。drop（取り消し）で自分の waker を flight から外す。
struct Waiter<T> {
    flight: Arc<Flight<T>>,
    id: u64,
}

impl<T> Drop for Waiter<T> {
    fn drop(&mut self) {
        if let State::Running(wakers) = &mut *lock(&self.flight.state) {
            wakers.retain(|(id, _)| *id != self.id);
        }
    }
}

type Flights<K, T> = Mutex<HashMap<K, Arc<Flight<T>>>>;

// lock の毒は無視して続ける。lock を持つ区間で利用者のコードを呼ばないので、
// 状態は途中で壊れず、ライブラリが panic する理由にならない。
fn lock<X>(m: &Mutex<X>) -> MutexGuard<'_, X> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// セッション単位で同時の更新を 1 件に束ねる。
///
/// - 前提: 保存中の refresh は `run` に渡す `lead` の中で読む。束ねに入る前に読んだ値を
///   渡すと、束ねの後に来た要求が消費済みの値を出して系列を失効させる（`AUDB-19`）。
/// - 戻り値: 先頭は `lead` の結果、後続は先頭の結果の複製。拒否・一時的な失敗もそのまま共有し、
///   内部で再試行しない。
/// - 誤り: 先頭が完了せずに捨てられたとき、後続は [`CoalesceError::LeaderAbandoned`]。
/// - key: セッションごとに一意の非秘密の識別子を渡す。セッションの値などの秘密値を使わない。
///   key と結果をログ・誤りに出さない。`Debug` は実装しない。
/// - 結果の型 `T` は `Send + Sync` なら、この型は `Send + Sync` になる。
pub struct SessionRefreshCoalescer<K, T> {
    flights: Flights<K, T>,
}

impl<K, T> Default for SessionRefreshCoalescer<K, T> {
    fn default() -> Self {
        SessionRefreshCoalescer {
            flights: Mutex::new(HashMap::new()),
        }
    }
}

impl<K, T> SessionRefreshCoalescer<K, T> {
    pub fn new() -> Self {
        Self::default()
    }
}

/// 先頭が完了せずに drop されたとき、flight を放棄にして後続を起こす。
struct LeaderGuard<'a, K: Eq + Hash, T> {
    flights: &'a Flights<K, T>,
    key: Option<K>,
    flight: Arc<Flight<T>>,
}

impl<K: Eq + Hash, T> LeaderGuard<'_, K, T> {
    fn settle(&mut self, next: State<T>) {
        if let Some(key) = self.key.take() {
            let mut map = lock(self.flights);
            if map.get(&key).is_some_and(|f| Arc::ptr_eq(f, &self.flight)) {
                map.remove(&key);
            }
        }
        let wakers = {
            let mut st = lock(&self.flight.state);
            match std::mem::replace(&mut *st, next) {
                State::Running(w) => w.into_iter().map(|(_, w)| w).collect(),
                _ => Vec::new(),
            }
        };
        for w in wakers {
            w.wake();
        }
    }
}

impl<K: Eq + Hash, T> Drop for LeaderGuard<'_, K, T> {
    fn drop(&mut self) {
        if self.key.is_some() {
            self.settle(State::Abandoned);
        }
    }
}

impl<K: Eq + Hash + Clone, T: Clone> SessionRefreshCoalescer<K, T> {
    /// `key` の更新を束ねて実行する。契約は型の doc を参照する。
    ///
    /// 別の key は互いに待たない。待ち時間の上限は呼び出し側の実行環境に任せる。
    pub async fn run<F, Fut>(&self, key: K, lead: F) -> Result<T, CoalesceError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = T>,
    {
        let (flight, is_lead) = {
            let mut map = lock(&self.flights);
            match map.get(&key) {
                Some(f) => (Arc::clone(f), false),
                None => {
                    let f = Arc::new(Flight {
                        state: Mutex::new(State::Running(Vec::new())),
                        next_id: AtomicU64::new(0),
                    });
                    map.insert(key.clone(), Arc::clone(&f));
                    (f, true)
                }
            }
        };
        if is_lead {
            let mut guard = LeaderGuard {
                flights: &self.flights,
                key: Some(key),
                flight,
            };
            let value = lead().await;
            guard.settle(State::Done(Arc::new(value.clone())));
            return Ok(value);
        }
        let waiter = Waiter {
            id: flight.next_id.fetch_add(1, Ordering::Relaxed),
            flight,
        };
        let shared = std::future::poll_fn(|cx| {
            let mut st = lock(&waiter.flight.state);
            match &mut *st {
                State::Running(wakers) => {
                    match wakers.iter_mut().find(|(id, _)| *id == waiter.id) {
                        Some((_, w)) => w.clone_from(cx.waker()),
                        None => wakers.push((waiter.id, cx.waker().clone())),
                    }
                    Poll::Pending
                }
                State::Done(v) => Poll::Ready(Ok(Arc::clone(v))),
                State::Abandoned => Poll::Ready(Err(CoalesceError::LeaderAbandoned)),
            }
        })
        .await?;
        Ok(T::clone(&shared))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Wake};

    struct Counter(AtomicUsize);
    impl Wake for Counter {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    type Fut<'a> = Pin<Box<dyn Future<Output = Result<u32, CoalesceError>> + 'a>>;

    /// 数える waker 付きで future を 1 つずつ poll する。
    struct Task<'a> {
        fut: Fut<'a>,
        woken: Arc<Counter>,
        out: Option<Result<u32, CoalesceError>>,
    }

    impl<'a> Task<'a> {
        fn new(fut: Fut<'a>) -> Self {
            Task {
                fut,
                woken: Arc::new(Counter(AtomicUsize::new(0))),
                out: None,
            }
        }
        fn poll(&mut self) {
            if self.out.is_none() {
                let waker = Waker::from(Arc::clone(&self.woken));
                let mut cx = Context::from_waker(&waker);
                if let Poll::Ready(v) = self.fut.as_mut().poll(&mut cx) {
                    self.out = Some(v);
                }
            }
        }
        fn wakes(&self) -> usize {
            self.woken.0.load(Ordering::SeqCst)
        }
    }

    /// 開くまで Pending を返す門。
    #[derive(Default)]
    struct Gate(Mutex<(bool, Vec<Waker>)>);
    impl Gate {
        fn open(&self) {
            let ws = {
                let mut g = self.0.lock().unwrap();
                g.0 = true;
                std::mem::take(&mut g.1)
            };
            ws.into_iter().for_each(Waker::wake);
        }
        async fn wait(&self) {
            std::future::poll_fn(|cx| {
                let mut g = self.0.lock().unwrap();
                if g.0 {
                    Poll::Ready(())
                } else {
                    g.1.push(cx.waker().clone());
                    Poll::Pending
                }
            })
            .await
        }
    }

    fn task<'a>(
        c: &'a SessionRefreshCoalescer<&'static str, u32>,
        key: &'static str,
        gate: &'a Gate,
        calls: &'a AtomicUsize,
    ) -> Task<'a> {
        Task::new(Box::pin(c.run(key, move || async move {
            calls.fetch_add(1, Ordering::SeqCst);
            gate.wait().await;
            7
        })))
    }

    fn map_len(c: &SessionRefreshCoalescer<&'static str, u32>) -> usize {
        lock(&c.flights).len()
    }

    fn waiter_count(c: &SessionRefreshCoalescer<&'static str, u32>) -> usize {
        lock(&c.flights)
            .values()
            .map(|f| match &*lock(&f.state) {
                State::Running(w) => w.len(),
                _ => 0,
            })
            .sum()
    }

    #[test]
    fn dropped_follower_releases_its_waker() {
        let c = SessionRefreshCoalescer::new();
        let (gate, calls) = (Gate::default(), AtomicUsize::new(0));
        let mut lead = task(&c, "s", &gate, &calls);
        let mut f1 = task(&c, "s", &gate, &calls);
        let mut f2 = task(&c, "s", &gate, &calls);
        lead.poll();
        f1.poll();
        f2.poll();
        f2.poll();
        assert_eq!(waiter_count(&c), 2);
        drop(f1);
        assert_eq!(waiter_count(&c), 1);
        gate.open();
        lead.poll();
        f2.poll();
        assert_eq!(f2.out, Some(Ok(7)));
    }

    #[test]
    fn same_key_runs_lead_once_and_shares_result() {
        for n in [2usize, 8] {
            let c = SessionRefreshCoalescer::new();
            let (gate, calls) = (Gate::default(), AtomicUsize::new(0));
            let mut ts: Vec<_> = (0..n).map(|_| task(&c, "s", &gate, &calls)).collect();
            ts.iter_mut().for_each(Task::poll);
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            gate.open();
            ts.iter_mut().for_each(Task::poll);
            assert!(ts.iter().all(|t| t.out == Some(Ok(7))));
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert_eq!(map_len(&c), 0);
        }
    }

    #[test]
    fn followers_are_woken_when_the_leader_completes() {
        let c = SessionRefreshCoalescer::new();
        let (gate, calls) = (Gate::default(), AtomicUsize::new(0));
        let mut lead = task(&c, "s", &gate, &calls);
        let mut f1 = task(&c, "s", &gate, &calls);
        let mut f2 = task(&c, "s", &gate, &calls);
        lead.poll();
        f1.poll();
        f2.poll();
        assert_eq!((f1.wakes(), f2.wakes()), (0, 0));
        gate.open();
        assert_eq!(lead.wakes(), 1);
        lead.poll();
        assert_eq!((f1.wakes(), f2.wakes()), (1, 1));
    }

    #[test]
    fn different_keys_do_not_wait_for_each_other() {
        let c = SessionRefreshCoalescer::new();
        let (gate_a, gate_b, calls) = (Gate::default(), Gate::default(), AtomicUsize::new(0));
        let mut a = task(&c, "a", &gate_a, &calls);
        let mut b = task(&c, "b", &gate_b, &calls);
        a.poll();
        b.poll();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        gate_b.open();
        a.poll();
        b.poll();
        assert!(a.out.is_none());
        assert_eq!(b.out, Some(Ok(7)));
        gate_a.open();
        a.poll();
        assert_eq!(a.out, Some(Ok(7)));
    }

    #[test]
    fn a_request_after_completion_starts_a_new_flight() {
        let c = SessionRefreshCoalescer::new();
        let (gate, calls) = (Gate::default(), AtomicUsize::new(0));
        gate.open();
        for round in 1..=2 {
            let mut t = task(&c, "s", &gate, &calls);
            t.poll();
            assert_eq!(t.out, Some(Ok(7)));
            assert_eq!(calls.load(Ordering::SeqCst), round);
            assert_eq!(map_len(&c), 0);
        }
    }

    #[test]
    fn dropped_leader_abandons_followers_and_clears_the_entry() {
        let c = SessionRefreshCoalescer::new();
        let (gate, calls) = (Gate::default(), AtomicUsize::new(0));
        let mut lead = task(&c, "s", &gate, &calls);
        let mut f = task(&c, "s", &gate, &calls);
        lead.poll();
        f.poll();
        drop(lead);
        assert_eq!(f.wakes(), 1);
        f.poll();
        assert_eq!(f.out, Some(Err(CoalesceError::LeaderAbandoned)));
        assert_eq!(map_len(&c), 0);
        gate.open();
        let mut next = task(&c, "s", &gate, &calls);
        next.poll();
        assert_eq!(next.out, Some(Ok(7)));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn follower_of_a_panicking_leader_gets_abandoned() {
        let c: SessionRefreshCoalescer<&'static str, u32> = SessionRefreshCoalescer::new();
        let gate = Gate::default();
        let calls = AtomicUsize::new(0);
        let mut lead = Box::pin(c.run("s", || async {
            gate.wait().await;
            panic!("boom")
        }));
        let mut f = task(&c, "s", &gate, &calls);
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        assert!(lead.as_mut().poll(&mut cx).is_pending());
        f.poll();
        gate.open();
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = lead.as_mut().poll(&mut cx);
        }));
        assert!(r.is_err());
        f.poll();
        assert_eq!(f.out, Some(Err(CoalesceError::LeaderAbandoned)));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(map_len(&c), 0);
    }

    #[test]
    fn failure_is_shared_without_retry() {
        let c: SessionRefreshCoalescer<&'static str, Result<u32, &'static str>> =
            SessionRefreshCoalescer::new();
        let calls = AtomicUsize::new(0);
        let mk = || {
            Box::pin(c.run("s", || async {
                calls.fetch_add(1, Ordering::SeqCst);
                std::future::poll_fn(|cx| {
                    if calls.load(Ordering::SeqCst) < 100 {
                        calls.fetch_add(100, Ordering::SeqCst);
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    Poll::Ready(())
                })
                .await;
                Err("rejected")
            }))
        };
        let (mut a, mut b) = (mk(), mk());
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut ra = None;
        let mut rb = None;
        for _ in 0..4 {
            if ra.is_none()
                && let Poll::Ready(v) = a.as_mut().poll(&mut cx)
            {
                ra = Some(v);
            }
            if rb.is_none()
                && let Poll::Ready(v) = b.as_mut().poll(&mut cx)
            {
                rb = Some(v);
            }
        }
        assert_eq!(ra, Some(Ok(Err("rejected"))));
        assert_eq!(rb, Some(Ok(Err("rejected"))));
        assert_eq!(calls.load(Ordering::SeqCst) % 100, 1);
    }

    #[test]
    fn error_display_is_fixed_english() {
        assert_eq!(
            CoalesceError::LeaderAbandoned.to_string(),
            "refresh leader was abandoned"
        );
    }
}

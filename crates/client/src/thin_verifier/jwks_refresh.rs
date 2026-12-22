//! JWKS の定期の取得と、知らない `kid` を契機にした背景の取り直し（`SIGN-45`〜`SIGN-47` の暫定）。
//!
//! 作るのは `TASK-370`。要求側の [`JwksKeys`] は待たずに返り、背景の [`JwksRefreshDriver`] が取得する。
//! 依存は足さず、取得・時刻・待ちは trait で受ける。背景で流すのは組込み先。
//! 名前は仮称で、満たしたとは言わない（`ACPT-7`）。
// TODO(TASK-372): この module を `jwks-refresh` に差し替える。差し替えの前に再試験を流す（`SIGN-46`・`CG-6`）。

use std::collections::HashSet;
use std::convert::Infallible;
use std::fmt;
use std::future::{Future, poll_fn};
use std::pin::pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Poll, Waker};
use std::time::{Duration, Instant};

use super::{HeaderChecked, JwkEntry, KeySelected, Rejection, select_key};

/// 取り直しの 3 つの時間。全て必須で、既定値は持たない。
// TODO(TASK-372): `jwks-refresh` の設定に替わる。
// TODO(TASK-369): 指針の値と、値どうしの関係式の検査。
#[derive(Debug, Clone, Copy)]
pub(crate) struct RefreshIntervals {
    /// 定期の取得の周期。
    period: Duration,
    /// 取得の開始どうしの間隔の下限。全ての契機に掛ける（`SIGN-45`）。
    floor: Duration,
    /// 最後に成功した取得の鍵を使ってよい上限（`SIGN-47`）。
    max_stale: Duration,
}

/// 時間の値の不正。値は運ばない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct IntervalRejected;

impl RefreshIntervals {
    /// 0 の値を拒む。
    pub(crate) fn new(
        period: Duration,
        floor: Duration,
        max_stale: Duration,
    ) -> Result<Self, IntervalRejected> {
        if period.is_zero() || floor.is_zero() || max_stale.is_zero() {
            return Err(IntervalRejected);
        }
        Ok(Self {
            period,
            floor,
            max_stale,
        })
    }
}

/// 取得した解析済みの鍵と、応答の `max-age`。
// TODO(TASK-685): JSON の解析。
pub(crate) struct FetchedJwks {
    pub(crate) keys: Vec<JwkEntry>,
    pub(crate) max_age: Option<Duration>,
}

/// 取得の失敗。値は運ばない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct JwksFetchFailed;

/// JWKS の取得の口。
///
/// 実装の義務: 設定した発行者の JWKS だけを取る（トークンから URL を受けない。`SIGN-16`）・有限の時間で返す。
/// 既定の実装は置かない（`HOST-23`）。
// TODO(TASK-372): `jwks-refresh` に渡す取得関数になる。本番の実装はまだ無い。
pub(crate) trait JwksSource {
    fn fetch(&self) -> impl Future<Output = Result<FetchedJwks, JwksFetchFailed>> + Send;
}

/// 単調な時計と待ち。クレームの `exp` に使う UNIX 秒とは別のもの。
pub(crate) trait RefreshTimer {
    fn now(&self) -> Instant;
    fn sleep(&self, duration: Duration) -> impl Future<Output = ()> + Send;
}

/// 要求側と駆動側が共有する状態。駆動の future を drop しても残る。
#[derive(Default)]
struct State {
    /// 最後に成功した取得の鍵と、その取得の開始時刻。
    keys: Option<(Arc<[JwkEntry]>, Instant)>,
    last_attempt: Option<Instant>,
    last_succeeded: bool,
    max_age: Option<Duration>,
    /// 知らない `kid` の通知の世代と、取り直し済みの世代。要求ごとに記憶は増えない。
    notified: u64,
    handled: u64,
    waker: Option<Waker>,
}

impl State {
    fn notification_pending(&self) -> bool {
        self.notified != self.handled
    }

    /// 次の取得の開始までの残り。
    fn remaining(&self, intervals: &RefreshIntervals, now: Instant) -> Duration {
        let Some(last) = self.last_attempt else {
            return Duration::ZERO;
        };
        let wait = if !self.last_succeeded || self.notification_pending() {
            intervals.floor
        } else {
            let max_age = self.max_age.unwrap_or(intervals.period);
            intervals.floor.max(intervals.period.min(max_age))
        };
        wait.saturating_sub(now.saturating_duration_since(last))
    }
}

// 毒は無視して続ける。lock を持つ区間で取得・待ち・wake を呼ばない。
fn lock(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

/// 要求側の共有の口と、背景の駆動側を作る。
pub(crate) fn jwks_refresh(intervals: RefreshIntervals) -> (JwksKeys, JwksRefreshDriver) {
    let state = Arc::new(Mutex::new(State::default()));
    let keys = JwksKeys {
        state: Arc::clone(&state),
        intervals,
    };
    (keys, JwksRefreshDriver { state, intervals })
}

/// 要求側の口。どのメソッドも取得を待たない。
// TODO(TASK-372): `jwks-refresh` の鍵の集合に替わり、消える。
#[derive(Clone)]
pub(crate) struct JwksKeys {
    state: Arc<Mutex<State>>,
    intervals: RefreshIntervals,
}

impl JwksKeys {
    /// 使ってよい鍵の集合。未取得か、取得の開始から `max_stale` を超えたら空（全て拒否。`SIGN-47`）。
    pub(crate) fn snapshot(&self, now: Instant) -> Arc<[JwkEntry]> {
        match &lock(&self.state).keys {
            Some((keys, fetched))
                if now.saturating_duration_since(*fetched) <= self.intervals.max_stale =>
            {
                Arc::clone(keys)
            }
            _ => Arc::from(Vec::new()),
        }
    }

    /// [`select_key`] を呼び、`unknown_kid` なら取り直しを促して同じ拒否をすぐ返す（`SIGN-45`）。
    /// `use`・`kty` の不適合も `unknown_kid` なので契機になる（取得は下限で抑える）。
    ///
    /// 呼び出し側の前提: `snapshot` には直前に同じ時計の [`snapshot`](Self::snapshot) で取った集合を渡し、
    /// 保持して使い回さない。`max_stale` の拒否は `snapshot` の中だけで効く（`SIGN-47`）。
    pub(crate) fn select<'a>(
        &self,
        header: HeaderChecked,
        snapshot: &'a [JwkEntry],
    ) -> Result<KeySelected<'a>, Rejection> {
        let selected = select_key(header, snapshot);
        if matches!(selected, Err(Rejection::UnknownKid)) {
            self.notify_unknown_kid();
        }
        selected
    }

    fn notify_unknown_kid(&self) {
        let waker = {
            let mut state = lock(&self.state);
            state.notified = state.notified.wrapping_add(1);
            state.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

impl fmt::Debug for JwksKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JwksKeys(<redacted>)")
    }
}

/// 背景の駆動側。`Clone` は無く、[`run`](Self::run) は `&mut` を取るので取得は重ならない。
// TODO(TASK-372): `jwks-refresh` の取り直しに替わり、消える。
pub(crate) struct JwksRefreshDriver {
    state: Arc<Mutex<State>>,
    intervals: RefreshIntervals,
}

impl JwksRefreshDriver {
    /// 定期の取得と取り直しを続ける。終わらないので、止めるときは future を drop する。
    pub(crate) async fn run<S, T>(&mut self, source: &S, timer: &T) -> Infallible
    where
        S: JwksSource + Sync,
        T: RefreshTimer + Sync,
    {
        loop {
            let now = timer.now();
            let (remaining, pending) = {
                let state = lock(&self.state);
                (
                    state.remaining(&self.intervals, now),
                    state.notification_pending(),
                )
            };
            if remaining.is_zero() {
                self.fetch_once(source, timer).await;
            } else if pending {
                // 通知では起きない（空回りを防ぐ）。
                timer.sleep(remaining).await;
            } else {
                self.sleep_or_notified(timer.sleep(remaining)).await;
            }
        }
    }

    /// 待ちの完了か通知の早い方まで待つ。通知の確認と waker の登録は同じ lock の中で行う。
    async fn sleep_or_notified(&self, sleep: impl Future<Output = ()> + Send) {
        let mut sleep = pin!(sleep);
        poll_fn(|cx| {
            if sleep.as_mut().poll(cx).is_ready() {
                return Poll::Ready(());
            }
            let mut state = lock(&self.state);
            if state.notification_pending() {
                return Poll::Ready(());
            }
            state.waker = Some(cx.waker().clone());
            Poll::Pending
        })
        .await;
    }

    async fn fetch_once<S, T>(&mut self, source: &S, timer: &T)
    where
        S: JwksSource + Sync,
        T: RefreshTimer + Sync,
    {
        // 開始を先に記録し、取得の途中で drop されても下限と通知が失われないようにする。
        let start = timer.now();
        let generation = {
            let mut state = lock(&self.state);
            state.last_attempt = Some(start);
            state.last_succeeded = false;
            state.notified
        };
        let Ok(fetched) = source.fetch().await else {
            return;
        };
        // 壊れた集合では置き換えない。
        if !is_usable(&fetched.keys) {
            return;
        }
        let mut state = lock(&self.state);
        state.keys = Some((Arc::from(fetched.keys), start));
        state.last_succeeded = true;
        state.max_age = fetched.max_age;
        // 取得中に来た通知は未処理のまま残す。
        state.handled = generation;
    }
}

impl fmt::Debug for JwksRefreshDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JwksRefreshDriver(<redacted>)")
    }
}

/// 1 件以上で、`kid` が重複していない集合だけを使う。
fn is_usable(keys: &[JwkEntry]) -> bool {
    let mut seen = HashSet::new();
    !keys.is_empty() && keys.iter().all(|k| seen.insert(k.kid.as_str()))
}

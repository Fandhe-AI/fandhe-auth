//! 接続ごとの JWKS の保持と取り直し（`D-2026-12-23-3`。名前・置き場は〔提案〕で人の確認待ち）。
//!
//! 根拠: `PLG-8`・`PLG-21`・`PLG-31`・`PLG-38`・`AUDB-16`。いずれも検討中で、この実装で確定にしない（`ACPT-7`）。
//!
//! - 1 接続 = 1 インスタンス。接続 ID と `jwks_uri` は作成時に固定し、設定が変わったら作り直す。
//! - 保持は 10 分未満。期限切れの一覧は使わない。保持はメモリだけ。
//! - 待たずに取り直すことと引き継ぎは、2026-12-24 の利用者の決定（#5715 の issuecomment-8017881159）。
//! - 使える一覧（期限内）が無ければ、前回の取得を待たずに取り直す。期限内の一覧に無い `kid` の取り直しは、
//!   前回の取得の開始（成否を問わない）から 30 秒以上あける。同時の取得は 1 つに束ねる（1 プロセス内）。
//! - 代表して取得する future が結果なしに破棄されたら、待つ側の 1 つが取得を引き継ぐ（30 秒の間隔は当てない）。
//!   panic では引き継がず、待つ側は全て失敗する（Claude の案。同じ panic の繰り返しを避ける）。
//!   間隔を当てないのは、引き継ぎの決定に基づく Claude の読み。
//! - 取得の頻度の限界は `docs/records/task-737-plugin-scope.md` の 2026-12-24 の追記。
//! - 時刻は呼び出し側が渡す関数（UTC ミリ秒）で受ける。非減少は組込み先の義務（`HOST-1`）。
//!   このキャッシュが直前に見た時刻より戻ったら一覧を捨て、進行中の取得の結果も使わない。
//!   直前に見た時刻以上への戻りは検出できない。

use core::fmt;
use core::future::poll_fn;
use core::sync::atomic::{AtomicU64, Ordering};
use core::task::{Poll, Waker};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use fandhe_auth_core::external_login::{ConnectionId, PluginError};

use super::{ConnectionJwks, ConnectionKeySource, JwksFetch, fetch_connection_jwks};
use crate::signature::key_ids;

/// 保持の上限。経過がこの値に達したら期限切れ（`D-2026-12-23-3` の (3)(b): 最大 10 分）。
const MAX_AGE_MS: i64 = 600_000;
/// 取得の開始どうしの最小の間隔（`D-2026-12-23-3` の (3)(b): 未知の `kid` の取り直しは 30 秒以上あける）。
const REFETCH_INTERVAL_MS: i64 = 30_000;

/// 取得に成功した一覧。
struct HeldKeys {
    jwks: Arc<ConnectionJwks>,
    key_ids: Vec<String>,
    /// 取得の開始の時刻（保持が延びない側）。
    fetched_at_ms: i64,
    /// 取得の開始時の世代。
    generation: u64,
}

impl HeldKeys {
    fn is_fresh(&self, now_ms: i64) -> bool {
        elapsed_ms(now_ms, self.fetched_at_ms).is_some_and(|e| e < MAX_AGE_MS)
    }

    fn has(&self, kid: &str) -> bool {
        self.key_ids.iter().any(|k| k == kid)
    }
}

/// 経過。負（時計の逆行）と桁あふれは `None` で、呼び出し側は拒否の側に倒す。
fn elapsed_ms(now_ms: i64, since_ms: i64) -> Option<i64> {
    now_ms.checked_sub(since_ms).filter(|e| *e >= 0)
}

type FlightResult = Result<Arc<HeldKeys>, PluginError>;

/// 進行中の取得の状態。
#[derive(Default)]
struct Progress {
    /// 待つ側の登録 ID と `Waker`（初回の poll の前は `None`）。
    waiters: Vec<(u64, Option<Waker>)>,
    /// 代表が取り消され、次の代表がまだ居ない。
    vacant: bool,
    result: Option<FlightResult>,
}

/// 進行中の 1 回の取得（引き継ぎをまたぐ）。
#[derive(Default)]
struct Flight {
    progress: Mutex<Progress>,
    next_waiter: AtomicU64,
}

#[derive(Default)]
struct State {
    held: Option<Arc<HeldKeys>>,
    /// 最後の取得の開始。成否を問わない。
    last_attempt_ms: Option<i64>,
    /// 最後に見た時刻。
    last_seen_ms: Option<i64>,
    /// 時計の戻りを見るたびに進む。開始時と違う世代の一覧は保存も使用もしない。
    generation: u64,
    flight: Option<Arc<Flight>>,
}

/// 次の動作。
enum Step {
    Use(Arc<ConnectionJwks>),
    /// 進行中の取得を待つ。登録 ID を持つ。
    Join(Arc<Flight>, u64),
    /// 先頭。開始の時刻と世代を持つ。
    Lead(Arc<Flight>, i64, u64),
}

impl State {
    /// 時刻を記録する。直前に見た時刻より戻っていたら、一覧を捨てて世代を進める。
    fn observe(&mut self, now_ms: i64) {
        if self
            .last_seen_ms
            .replace(now_ms)
            .is_some_and(|t| now_ms < t)
        {
            self.held = None;
            self.generation = self.generation.wrapping_add(1);
        }
    }

    /// 次の動作を決める。先頭になる場合は開始の時刻と `flight` を、待つ場合は登録を、返る前に記録する。
    fn next_step(&mut self, kid: &str, now_ms: i64) -> Result<Step, PluginError> {
        self.observe(now_ms);
        let fresh = self.held.as_ref().filter(|h| h.is_fresh(now_ms));
        if let Some(held) = fresh
            && held.has(kid)
        {
            return Ok(Step::Use(Arc::clone(&held.jwks)));
        }
        if let Some(flight) = &self.flight {
            let id = flight.next_waiter.fetch_add(1, Ordering::Relaxed);
            lock(&flight.progress).waiters.push((id, None));
            return Ok(Step::Join(Arc::clone(flight), id));
        }
        // 間隔は、使える一覧があるのに `kid` が無いときだけに当てる。
        if fresh.is_some()
            && let Some(last) = self.last_attempt_ms
            && elapsed_ms(now_ms, last).is_none_or(|e| e < REFETCH_INTERVAL_MS)
        {
            return Err(PluginError::Signature);
        }
        let flight = Arc::new(Flight::default());
        self.last_attempt_ms = Some(now_ms);
        self.flight = Some(Arc::clone(&flight));
        Ok(Step::Lead(flight, now_ms, self.generation))
    }
}

// lock の順は `State`、`Progress`。lock を持つ区間で呼ぶ利用者のコードは時刻の関数だけで、状態を書く前に呼ぶ。
// `Waker` の複製・起床・drop は lock の外で行う。毒は無視して続ける。
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// 先頭の取得の後始末。結果があれば drop で公開する。結果なしの drop は、取り消しなら待つ側へ引き継ぎ、
/// panic なら `IdpUnavailable` を公開する。
struct Lead<'a> {
    cache: &'a ConnectionJwksCache,
    flight: Arc<Flight>,
    outcome: Option<FlightResult>,
}

impl<'a> Lead<'a> {
    fn new(cache: &'a ConnectionJwksCache, flight: Arc<Flight>) -> Self {
        Self {
            cache,
            flight,
            outcome: None,
        }
    }
}

impl Drop for Lead<'_> {
    fn drop(&mut self) {
        let outcome = self
            .outcome
            .take()
            .or_else(|| std::thread::panicking().then_some(Err(PluginError::IdpUnavailable)));
        let wake: Vec<Waker> = {
            let mut state = lock(&self.cache.state);
            let mut progress = lock(&self.flight.progress);
            match outcome {
                Some(result) => {
                    // 失敗では保持中の一覧も期限も変えない。
                    if let Ok(held) = &result
                        && held.generation == state.generation
                    {
                        state.held = Some(Arc::clone(held));
                    }
                    state.flight = None;
                    progress.result = Some(result);
                    let waiters = core::mem::take(&mut progress.waiters);
                    waiters.into_iter().filter_map(|(_, w)| w).collect()
                }
                // 引き継ぐ相手が居ない。
                None if progress.waiters.is_empty() => {
                    state.flight = None;
                    Vec::new()
                }
                None => {
                    progress.vacant = true;
                    let waiters = progress.waiters.iter_mut();
                    waiters.filter_map(|(_, w)| w.take()).collect()
                }
            }
        };
        wake.into_iter().for_each(Waker::wake);
    }
}

/// 待つ側の登録。drop で登録を外し、引き継ぐ相手が居なくなった取得は片付ける。
struct Waiting<'a> {
    cache: &'a ConnectionJwksCache,
    flight: Arc<Flight>,
    id: u64,
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        let removed = {
            let mut state = lock(&self.cache.state);
            let mut progress = lock(&self.flight.progress);
            let removed = progress
                .waiters
                .iter()
                .position(|(id, _)| *id == self.id)
                .map(|i| progress.waiters.swap_remove(i));
            if progress.vacant && progress.waiters.is_empty() {
                progress.vacant = false;
                state.flight = None;
            }
            removed
        };
        drop(removed);
    }
}

/// 待った結果。
enum Joined<'a> {
    Done(FlightResult),
    /// 代表を引き継ぐ。後始末の役、開始の時刻と世代を持つ。
    TakeOver(Lead<'a>, i64, u64),
}

impl<'a> Waiting<'a> {
    /// 結果が出るか、代表を引き継ぐまで待つ。引き継ぐのは、空席を最初に見た 1 つだけ。
    async fn join<N: Fn() -> i64 + Sync + ?Sized>(&self, now_unix_ms: &N) -> Joined<'a> {
        poll_fn(|cx| {
            let waker = cx.waker().clone();
            let (claimed, done, unused) = {
                let mut state = lock(&self.cache.state);
                let mut progress = lock(&self.flight.progress);
                let own = progress.waiters.iter().position(|(id, _)| *id == self.id);
                if let Some(result) = &progress.result {
                    (None, Some(result.clone()), (None, Some(waker)))
                } else if progress.vacant {
                    let now_ms = now_unix_ms();
                    state.observe(now_ms);
                    state.last_attempt_ms = Some(now_ms);
                    progress.vacant = false;
                    let old = own.and_then(|i| progress.waiters.swap_remove(i).1);
                    (Some((now_ms, state.generation)), None, (old, Some(waker)))
                } else {
                    let slot = own.and_then(|i| progress.waiters.get_mut(i));
                    let old = match slot {
                        Some((_, w)) => w.replace(waker),
                        None => Some(waker),
                    };
                    (None, None, (old, None))
                }
            };
            // 後始末の役は `Waker` の drop より先に作る。drop の panic で代表の居ない取得を残さない。
            let joined = match claimed {
                Some((started_ms, generation)) => {
                    let lead = Lead::new(self.cache, Arc::clone(&self.flight));
                    Some(Joined::TakeOver(lead, started_ms, generation))
                }
                None => done.map(Joined::Done),
            };
            drop(unused);
            joined.map_or(Poll::Pending, Poll::Ready)
        })
        .await
    }
}

/// 1 つの接続の JWKS の保持。
pub(crate) struct ConnectionJwksCache {
    source: ConnectionKeySource,
    state: Mutex<State>,
}

impl ConnectionJwksCache {
    /// 何も持たない状態で作る。
    pub(crate) fn new(source: ConnectionKeySource) -> Self {
        Self {
            source,
            state: Mutex::new(State::default()),
        }
    }

    /// このキャッシュを固定した接続の ID。
    pub(crate) fn connection_id(&self) -> &ConnectionId {
        self.source.connection_id()
    }

    /// `kid` を含む、期限内の鍵の集まりを返す。必要なら取得する（1 回の呼び出しで 1 回まで）。
    ///
    /// - 前提: `kid` は `signature::requested_kid` の値。`now_unix_ms` は非減少（`HOST-1`。組込み先の義務）で、
    ///   全ての呼び出しで同じ時計を使い、呼ばれた時点で読む（要求の開始時に取った値を返さない）。
    ///   すぐ返り、このキャッシュを呼ばない。
    /// - 戻り値: 返す `Arc` は 1 回の検証だけに使い、保持しない（保持すると期限が効かない）。
    /// - エラー: 期限内の一覧に `kid` が無ければ `Signature`、使える一覧が無ければ `IdpUnavailable`。
    ///   取得した場合と待った場合の失敗は、取得の失敗の種別。
    pub(crate) async fn keys_for<F, N>(
        &self,
        kid: &str,
        fetcher: &F,
        now_unix_ms: &N,
    ) -> Result<Arc<ConnectionJwks>, PluginError>
    where
        F: JwksFetch + ?Sized,
        N: Fn() -> i64 + Sync + ?Sized,
    {
        // 時刻は lock の中で読み、並行する呼び出しの間で判定の順が前後しないようにする。
        let step = {
            let mut state = lock(&self.state);
            let now_ms = now_unix_ms();
            state.next_step(kid, now_ms)?
        };
        let result = match step {
            Step::Use(jwks) => return Ok(jwks),
            Step::Join(flight, id) => {
                let waiting = Waiting {
                    cache: self,
                    flight,
                    id,
                };
                match waiting.join(now_unix_ms).await {
                    Joined::Done(result) => result,
                    Joined::TakeOver(lead, started_ms, generation) => {
                        self.lead(lead, started_ms, generation, fetcher).await
                    }
                }
            }
            Step::Lead(flight, started_ms, generation) => {
                let lead = Lead::new(self, flight);
                self.lead(lead, started_ms, generation, fetcher).await
            }
        };
        let held = result?;
        let (now_ms, generation) = {
            let mut state = lock(&self.state);
            let now_ms = now_unix_ms();
            state.observe(now_ms);
            (now_ms, state.generation)
        };
        // 取得の開始の後に時計の戻りを見た一覧は使わない。
        if held.generation != generation || !held.is_fresh(now_ms) {
            return Err(PluginError::IdpUnavailable);
        }
        if !held.has(kid) {
            return Err(PluginError::Signature);
        }
        Ok(Arc::clone(&held.jwks))
    }

    async fn lead<F: JwksFetch + ?Sized>(
        &self,
        mut lead: Lead<'_>,
        started_ms: i64,
        generation: u64,
        fetcher: &F,
    ) -> FlightResult {
        let result = fetch_connection_jwks(&self.source, fetcher)
            .await
            .and_then(|jwks| {
                // 口の実装が形を確かめていなくても、読めない一覧では置き換えない。
                let key_ids = key_ids(jwks.document().as_str())?;
                Ok(Arc::new(HeldKeys {
                    jwks: Arc::new(jwks),
                    key_ids,
                    fetched_at_ms: started_ms,
                    generation,
                }))
            });
        lead.outcome = Some(result.clone());
        result
    }
}

impl fmt::Debug for ConnectionJwksCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionJwksCache")
            .field("connection_id", self.source.connection_id())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;

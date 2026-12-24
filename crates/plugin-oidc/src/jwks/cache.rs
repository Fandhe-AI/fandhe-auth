//! 接続ごとの JWKS の保持と取り直し（`D-2026-12-23-3`。名前・置き場は〔提案〕で人の確認待ち）。
//!
//! 根拠: `PLG-8`・`PLG-21`・`PLG-31`・`PLG-38`・`AUDB-16`。いずれも検討中で、この実装で確定にしない（`ACPT-7`）。
//!
//! - 1 接続 = 1 インスタンス。接続 ID と `jwks_uri` は作成時に固定し、設定が変わったら作り直す。
//! - 保持は 10 分未満。期限切れの一覧は使わない。保持はメモリだけ。
//! - 取得の開始は、前回の開始（成否を問わない）から 30 秒以上あける。同時の取得は 1 つに束ねる（1 プロセス内）。
//! - 時刻は呼び出し側が渡す関数（UTC ミリ秒）で受ける。非減少は組込み先の義務（`HOST-1`）。
//!   このキャッシュが直前に見た時刻より戻ったら一覧を捨て、進行中の取得の結果も使わない。次の取得は、
//!   戻りを見た時刻から 30 秒以内に始められる。直前に見た時刻以上への戻りは検出できない。
//! - 30 秒の間隔は、初回と期限切れの取得にも当てる（人の確認待ちの読み）。
//!
//! 結線の前に決めること（`PLG-21`・`PLG-31`）: 先頭の future が破棄されると待つ側が全て失敗し、30 秒は
//! 取得しない。待つ側へ取得を引き継ぐか、取得を要求の寿命から切り離すことを契約に書くか。

use core::fmt;
use core::future::poll_fn;
use core::sync::atomic::{AtomicU64, Ordering};
use core::task::{Poll, Waker};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use fandhe_auth_core::external_login::PluginError;

use super::{ConnectionJwks, ConnectionKeySource, JwksFetch, fetch_connection_jwks};
use crate::signature::key_ids;

/// 保持の上限。経過がこの値に達したら期限切れ。
const MAX_AGE_MS: i64 = 600_000;
/// 取得の開始どうしの最小の間隔。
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

enum FlightState {
    /// 取得中。待つ側の登録 ID と `Waker`。
    Running(Vec<(u64, Waker)>),
    Done(FlightResult),
}

/// 進行中の 1 回の取得。
struct Flight {
    state: Mutex<FlightState>,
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
    Join(Arc<Flight>),
    /// 先頭。開始の時刻と世代を持つ。
    Lead(Arc<Flight>, i64, u64),
}

impl State {
    /// 時刻を記録する。直前に見た時刻より戻っていたら、一覧を捨てて世代を進め、前回の取得の開始を
    /// 今の時刻以下にする（今から 30 秒で次の取得ができ、戻った幅だけ拒否が延びない）。
    fn observe(&mut self, now_ms: i64) {
        if self
            .last_seen_ms
            .replace(now_ms)
            .is_some_and(|t| now_ms < t)
        {
            self.held = None;
            self.generation = self.generation.wrapping_add(1);
            self.last_attempt_ms = self.last_attempt_ms.map(|last| last.min(now_ms));
        }
    }

    /// 次の動作を決める。先頭になる場合は、返る前に開始の時刻と `flight` を記録する。
    fn next_step(&mut self, kid: &str, now_ms: i64) -> Result<Step, PluginError> {
        self.observe(now_ms);
        let fresh = self.held.as_ref().filter(|h| h.is_fresh(now_ms));
        if let Some(held) = fresh
            && held.has(kid)
        {
            return Ok(Step::Use(Arc::clone(&held.jwks)));
        }
        if let Some(flight) = &self.flight {
            return Ok(Step::Join(Arc::clone(flight)));
        }
        if let Some(last) = self.last_attempt_ms
            && elapsed_ms(now_ms, last).is_none_or(|e| e < REFETCH_INTERVAL_MS)
        {
            return Err(match fresh {
                Some(_) => PluginError::Signature,
                None => PluginError::IdpUnavailable,
            });
        }
        let flight = Arc::new(Flight {
            state: Mutex::new(FlightState::Running(Vec::new())),
            next_waiter: AtomicU64::new(0),
        });
        self.last_attempt_ms = Some(now_ms);
        self.flight = Some(Arc::clone(&flight));
        Ok(Step::Lead(flight, now_ms, self.generation))
    }
}

// lock を持つ区間で呼ぶ利用者のコードは時刻の関数だけで、状態を書く前に呼ぶ。毒は無視して続ける。
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// 先頭の取得の後始末。drop で結果を公開する（取り消し・panic では `IdpUnavailable`）。
struct Lead<'a> {
    cache: &'a ConnectionJwksCache,
    flight: Arc<Flight>,
    outcome: Option<FlightResult>,
}

impl Drop for Lead<'_> {
    fn drop(&mut self) {
        let result = self
            .outcome
            .take()
            .unwrap_or(Err(PluginError::IdpUnavailable));
        {
            let mut state = lock(&self.cache.state);
            // 失敗では保持中の一覧も期限も変えない。
            if let Ok(held) = &result
                && held.generation == state.generation
            {
                state.held = Some(Arc::clone(held));
            }
            state.flight = None;
        }
        let previous =
            core::mem::replace(&mut *lock(&self.flight.state), FlightState::Done(result));
        if let FlightState::Running(waiters) = previous {
            waiters.into_iter().for_each(|(_, w)| w.wake());
        }
    }
}

/// 待つ側の登録。drop で自分の `Waker` を外す。
struct Waiting<'a> {
    flight: &'a Flight,
    id: u64,
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        let removed = match &mut *lock(&self.flight.state) {
            FlightState::Running(waiters) => waiters
                .iter()
                .position(|(id, _)| *id == self.id)
                .map(|i| waiters.swap_remove(i)),
            FlightState::Done(_) => None,
        };
        // `Waker` は lock の外で drop する。
        drop(removed);
    }
}

async fn join(flight: &Flight) -> FlightResult {
    let waiting = Waiting {
        flight,
        id: flight.next_waiter.fetch_add(1, Ordering::Relaxed),
    };
    poll_fn(|cx| {
        // `Waker` の複製と drop は lock の外で行う。
        let waker = cx.waker().clone();
        let (poll, unused) = match &mut *lock(&waiting.flight.state) {
            FlightState::Done(result) => (Poll::Ready(result.clone()), Some(waker)),
            FlightState::Running(waiters) => {
                let old = match waiters.iter_mut().find(|(id, _)| *id == waiting.id) {
                    Some((_, w)) => Some(core::mem::replace(w, waker)),
                    None => {
                        waiters.push((waiting.id, waker));
                        None
                    }
                };
                (Poll::Pending, old)
            }
        };
        drop(unused);
        poll
    })
    .await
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
            Step::Join(flight) => join(&flight).await,
            Step::Lead(flight, started_ms, generation) => {
                self.lead(flight, started_ms, generation, fetcher).await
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
        flight: Arc<Flight>,
        started_ms: i64,
        generation: u64,
        fetcher: &F,
    ) -> FlightResult {
        let mut lead = Lead {
            cache: self,
            flight,
            outcome: None,
        };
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

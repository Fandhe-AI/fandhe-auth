//! 同じ `state` の再使用と、保存に無い `state` を拒む試験（`OCL-49`・`CSRF-49`）。
//! 全て偽の口〔モック〕で、保存はプロセス内のメモリ。通っても満たしたことにならない（`ACPT-7`・`CG-2`）。
//! 失敗の表示に値を出さない。

use std::sync::Barrier;

use super::super::super::pending_store::tests::{FakeSeal, MemoryPendingStore, seal};
use super::super::super::{PendingAuthorization, PendingStorage};
use super::*;
use crate::pending_port::{
    PendingConsume, PendingContext, PendingPeek, PendingPut, PendingStartKey, PendingStartStore,
    PendingStoreFailed, SealedPending,
};

/// 値を共有の偽の暗号の口で置く先。
pub(super) fn storage<S>(store: &S) -> PendingStorage<'_, S, FakeSeal> {
    PendingStorage {
        store,
        cipher: seal(),
    }
}

const ATTEMPTS: usize = 100;
const CONCURRENT: usize = 8;

/// 1 回の認可要求について、ブラウザと偽の Provider が持つ値。
struct Flow {
    state: SecretString,
    binding: SecretString,
    /// 開始で発行した Cookie の名前。
    cookie_name: String,
    /// 開始に使った設定。戻りにも同じものを渡す。
    settings: AuthorizationSettings,
    exchange: Exchange,
    verifier: Verifier,
}

impl Flow {
    fn begin<S: PendingStartStore>(store: &S, random: &CountingRandom) -> Self {
        Self::begin_at(store, random, settings_for(CLIENT, REDIRECT), NOW)
    }

    fn begin_at<S: PendingStartStore>(
        store: &S,
        random: &CountingRandom,
        settings: AuthorizationSettings,
        started_at: i64,
    ) -> Self {
        let clock = FixedClock(Some(started_at));
        let begun = ready(starter_with(settings.clone()).begin(
            storage(store),
            random,
            &FakeSha,
            &clock,
            &[],
        ))
        .unwrap();
        let url = begun.redirect.expose();
        let value = |name: &str| {
            let (_, query) = url.split_once('?').unwrap();
            query
                .split('&')
                .find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))
                .unwrap()
        };
        let (cookie_name, rest) = split_cookie(begun.set_cookies.into_iter().next_back().unwrap());
        Self {
            settings,
            cookie_name,
            state: SecretString::new(value("state")),
            exchange: Exchange::with_challenge(value("code_challenge").to_owned()),
            verifier: Verifier::with(TestClaim::Str(SecretString::new(value("nonce")))),
            binding: SecretString::new(rest.split_once(';').unwrap().0),
        }
    }

    fn params(&self) -> CallbackParams {
        params(
            Some(self.state.expose()),
            Some("code"),
            self.binding.expose(),
        )
    }

    fn call<S: PendingStartStore>(
        &self,
        store: &S,
        params: CallbackParams,
        now: Option<i64>,
    ) -> CallbackOutcome {
        ready(complete_callback(
            &self.settings,
            storage(store),
            params,
            &FakeSha,
            &FixedClock(now),
            &self.exchange,
            &self.verifier,
        ))
    }

    /// 本人のブラウザからの正しいコールバック。
    fn genuine<S: PendingStartStore>(&self, store: &S) -> CallbackOutcome {
        self.call(store, self.params(), Some(NOW))
    }

    fn ports(&self) -> (usize, usize) {
        (self.exchange.count(), self.verifier.count())
    }
}

/// 拒否の区分と、消去値の有無。成立は `None`。
fn seen(outcome: CallbackOutcome) -> (Option<CallbackRejected>, bool) {
    (outcome.result.err(), outcome.clear_state_cookie.is_some())
}

const PASSED: (Option<CallbackRejected>, bool) = (None, true);

// OCL-49: 同じ `state` の 2 回目は、Cookie が残っていても成立しない。
#[test]
fn ocl49_the_same_state_never_completes_twice() {
    let store = MemoryPendingStore::default();
    let random = CountingRandom::default();
    for i in 0..ATTEMPTS {
        let flow = Flow::begin(&store, &random);
        assert_eq!(seen(flow.genuine(&store)), PASSED, "i={i}");
        let second = seen(flow.genuine(&store));
        assert_eq!(
            second,
            (Some(CallbackRejected::StateAlreadyUsed), false),
            "i={i}"
        );
        assert_eq!(flow.ports(), (1, 1), "i={i}");
    }
    assert_eq!(store.consume_calls(), ATTEMPTS);
}

// OCL-49: 保存に無い `state` は、どの口も呼ばずに拒む。
#[test]
fn ocl49_a_state_that_was_never_stored_is_rejected() {
    let store = MemoryPendingStore::default();
    let random = CountingRandom::default();
    let flow = Flow::begin(&store, &random);
    for i in 0..ATTEMPTS {
        let unknown = format!("{i:0>32}");
        let callback = params(Some(&unknown), Some("code"), flow.binding.expose());
        let got = seen(flow.call(&store, callback, Some(NOW)));
        assert_eq!(got, (Some(CallbackRejected::StateNotFound), false), "i={i}");
    }
    assert_eq!((store.consume_calls(), flow.ports()), (0, (0, 0)));
}

// OCL-49: 結び付けが合わないコールバックでは消費せず、本人の要求は使えるまま残る。
#[test]
fn ocl49_a_callback_from_another_browser_does_not_consume() {
    use CallbackRejected as R;
    let store = MemoryPendingStore::default();
    let random = CountingRandom::default();
    for i in 0..ATTEMPTS {
        let victim = Flow::begin(&store, &random);
        let attacker = Flow::begin(&store, &random);
        let wrong = SecretString::new(format!("{}0", victim.binding.expose()));
        for (binding, want) in [
            (None, R::BrowserBindingMissing),
            (Some(wrong.expose()), R::BrowserBindingMismatch),
            (Some(attacker.binding.expose()), R::BrowserBindingMismatch),
        ] {
            let state = Some(victim.state.expose());
            let callback = params_with_iss(state, Some(ISSUER), Some("code"), binding);
            let got = seen(victim.call(&store, callback, Some(NOW)));
            assert_eq!(got, (Some(want), false), "i={i}");
        }
        assert_eq!(store.consume_calls(), i, "i={i}");
        assert_eq!(seen(victim.genuine(&store)), PASSED, "i={i}");
    }
}

const EXPIRED: (Option<CallbackRejected>, bool) = (Some(CallbackRejected::RequestExpired), true);

// OCL-49・CSRF-49: 期限の外では、消費してから拒んで消去値を返す。
#[test]
fn ocl49_an_expired_request_is_consumed_and_refused() {
    for now in [Some(NOW + 600), Some(i64::MAX), None] {
        let store = MemoryPendingStore::default();
        let flow = Flow::begin(&store, &CountingRandom::default());
        let got = seen(flow.call(&store, flow.params(), now));
        assert_eq!(got, EXPIRED, "{now:?}");
        assert_eq!((store.consume_calls(), flow.ports()), (1, (0, 0)));
    }
}

/// `now` で拒まれた後に、期限内の時計の台へ同じコールバックを送る。
fn assert_never_completes_after_refusal_at(now: Option<i64>) {
    let store = MemoryPendingStore::default();
    let flow = Flow::begin(&store, &CountingRandom::default());
    assert_eq!(seen(flow.call(&store, flow.params(), now)), EXPIRED);
    let used = (Some(CallbackRejected::StateAlreadyUsed), false);
    for behind in [NOW, NOW + 599] {
        let got = seen(flow.call(&store, flow.params(), Some(behind)));
        assert_eq!(got, used, "behind={behind}");
    }
    assert_eq!(flow.ports(), (0, 0));
}

// OCL-49: 期限切れで拒んだ `state` は、時計が戻っても成立しない。
#[test]
fn ocl49_an_expired_state_never_completes_when_the_clock_goes_back() {
    assert_never_completes_after_refusal_at(Some(NOW + 600));
}

// OCL-49: 時刻が分からずに拒んだ `state` は、時刻が分かっても成立しない。
#[test]
fn ocl49_a_state_refused_without_a_clock_never_completes_later() {
    assert_never_completes_after_refusal_at(None);
}

// OCL-49: 期限の外でも、結び付けが合わないコールバックでは消費しない。
#[test]
fn ocl49_an_expired_callback_from_another_browser_does_not_consume() {
    let store = MemoryPendingStore::default();
    let random = CountingRandom::default();
    let victim = Flow::begin(&store, &random);
    let attacker = Flow::begin(&store, &random);
    for now in [Some(NOW + 600), None] {
        let state = Some(victim.state.expose());
        let callback = params(state, Some("code"), attacker.binding.expose());
        let got = seen(victim.call(&store, callback, now));
        let want = (Some(CallbackRejected::BrowserBindingMismatch), false);
        assert_eq!(got, want, "{now:?}");
    }
    assert_eq!((store.consume_calls(), victim.ports()), (0, (0, 0)));
}

const NOT_YET: (Option<CallbackRejected>, bool) =
    (Some(CallbackRejected::RequestNotYetStarted), false);

// OCL-49: 時計の遅れは許容幅ちょうどまで受け、越えれば消費せずに拒む。
#[test]
fn ocl49_a_clock_behind_the_start_is_accepted_up_to_the_tolerance() {
    let random = CountingRandom::default();
    for tolerance in [TOLERANCE, 300] {
        let settings = || settings_with_tolerance(CLIENT, REDIRECT, tolerance);
        for behind in [0, 1, tolerance] {
            let store = MemoryPendingStore::default();
            let flow = Flow::begin_at(&store, &random, settings(), NOW);
            let got = seen(flow.call(&store, flow.params(), Some(NOW - behind)));
            assert_eq!(got, PASSED, "tolerance={tolerance} behind={behind}");
            assert_eq!((store.consume_calls(), flow.ports()), (1, (1, 1)));
        }
        let store = MemoryPendingStore::default();
        let flow = Flow::begin_at(&store, &random, settings(), NOW);
        let got = seen(flow.call(&store, flow.params(), Some(NOW - tolerance - 1)));
        assert_eq!(got, NOT_YET, "tolerance={tolerance}");
        assert_eq!((store.consume_calls(), flow.ports()), (0, (0, 0)));
    }
}

// OCL-49: 許容幅は期限を延ばさない。
#[test]
fn ocl49_the_tolerance_does_not_extend_the_expiry() {
    for (tolerance, max_age) in [(TOLERANCE, 600), (300, 600), (300, 1)] {
        for past in [0, 1, tolerance] {
            let settings = settings_with_tolerance(CLIENT, REDIRECT, tolerance)
                .with_state_cookie_max_age_secs(max_age)
                .unwrap();
            let store = MemoryPendingStore::default();
            let flow = Flow::begin_at(&store, &CountingRandom::default(), settings, NOW);
            let now = NOW + i64::from(max_age) + past;
            let got = seen(flow.call(&store, flow.params(), Some(now)));
            assert_eq!(got, EXPIRED, "tolerance={tolerance} max_age={max_age}");
            assert_eq!(flow.ports(), (0, 0));
        }
    }
}

// OCL-49: 許容幅の内で受けた `state` も 1 回だけで、時計が戻っても 2 回目は使えない。
#[test]
fn ocl49_a_state_accepted_within_the_tolerance_stays_used() {
    let used = (Some(CallbackRejected::StateAlreadyUsed), false);
    for first in [NOW - TOLERANCE, NOW] {
        let store = MemoryPendingStore::default();
        let flow = Flow::begin(&store, &CountingRandom::default());
        assert_eq!(seen(flow.call(&store, flow.params(), Some(first))), PASSED);
        for again in [NOW - TOLERANCE, NOW - 1, NOW] {
            let got = seen(flow.call(&store, flow.params(), Some(again)));
            assert_eq!(got, used, "first={first} again={again}");
        }
        assert_eq!(flow.ports(), (1, 1), "first={first}");
    }
}

// OCL-49: 許容幅を引いた下限を表せなければ拒む。
#[test]
fn ocl49_an_unrepresentable_lower_bound_is_refused() {
    for (started_at, want) in [
        (i64::MIN + TOLERANCE - 1, NOT_YET),
        (i64::MIN + TOLERANCE, PASSED),
    ] {
        let store = MemoryPendingStore::default();
        let settings = settings_for(CLIENT, REDIRECT);
        let flow = Flow::begin_at(&store, &CountingRandom::default(), settings, started_at);
        let got = seen(flow.call(&store, flow.params(), Some(i64::MIN)));
        assert_eq!(got, want);
    }
}

// OCL-49: 許容幅を越えて開始より前なら消費せず Cookie も消さないので、時刻が追い付けば通る。
#[test]
fn ocl49_a_request_before_its_start_keeps_the_cookie() {
    let store = MemoryPendingStore::default();
    let random = CountingRandom::default();
    let flow = Flow::begin(&store, &random);
    let got = seen(flow.call(&store, flow.params(), Some(NOW - TOLERANCE - 1)));
    assert_eq!(got, NOT_YET);
    assert_eq!((store.consume_calls(), flow.ports()), (0, (0, 0)));
    // 開始の時刻ちょうどは通る。
    assert_eq!(seen(flow.genuine(&store)), PASSED);
}

/// 全員が `peek` を通ってから消費へ進ませる保存。
pub(super) struct Gated {
    pub(super) inner: MemoryPendingStore,
    pub(super) gate: Barrier,
}

impl PendingStartStore for Gated {
    fn put(
        &self,
        key: PendingStartKey,
        sealed: SealedPending,
        expires_at: i64,
    ) -> impl Future<Output = Result<PendingPut, PendingStoreFailed>> + Send {
        self.inner.put(key, sealed, expires_at)
    }

    fn peek(
        &self,
        key: &PendingStartKey,
    ) -> impl Future<Output = Result<PendingPeek, PendingStoreFailed>> + Send {
        let looked = self.inner.peek(key);
        self.gate.wait();
        looked
    }

    fn consume_once(
        &self,
        key: &PendingStartKey,
        now: i64,
    ) -> impl Future<Output = Result<PendingConsume, PendingStoreFailed>> + Send {
        self.inner.consume_once(key, now)
    }

    fn purge_expired(
        &self,
        now: i64,
    ) -> impl Future<Output = Result<u64, PendingStoreFailed>> + Send {
        self.inner.purge_expired(now)
    }
}

// OCL-49: 同時に届いても成立は 1 件だけで、交換も 1 回だけ。
#[test]
fn ocl49_concurrent_callbacks_complete_exactly_once() {
    for callers in [2, CONCURRENT] {
        let store = Gated {
            inner: MemoryPendingStore::default(),
            gate: Barrier::new(callers),
        };
        let flow = Flow::begin(&store, &CountingRandom::default());
        let results: Vec<_> = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..callers)
                .map(|_| scope.spawn(|| seen(flow.genuine(&store))))
                .collect();
            threads.into_iter().map(|t| t.join().unwrap()).collect()
        });
        let lost = (Some(CallbackRejected::StateAlreadyUsed), true);
        assert_eq!(results.iter().filter(|r| **r == PASSED).count(), 1);
        assert_eq!(results.iter().filter(|r| **r == lost).count(), callers - 1);
        assert_eq!(store.inner.consume_calls(), callers);
        assert_eq!(flow.ports(), (1, 1), "callers={callers}");
    }
}

// OCL-49: 期限切れの区分は、消費に負けても変わらない。
#[test]
fn ocl49_concurrent_expired_callbacks_are_all_refused_as_expired() {
    let store = Gated {
        inner: MemoryPendingStore::default(),
        gate: Barrier::new(2),
    };
    let flow = Flow::begin(&store, &CountingRandom::default());
    let call = || seen(flow.call(&store, flow.params(), Some(NOW + 600)));
    let results = std::thread::scope(|scope| {
        [scope.spawn(call), scope.spawn(call)].map(|t| t.join().unwrap())
    });
    assert_eq!(results, [EXPIRED, EXPIRED]);
    assert_eq!((store.inner.consume_calls(), flow.ports()), (2, (0, 0)));
}

// OCL-49: 消費の後に失敗した `state` も、2 回目は使えない。
#[test]
fn ocl49_a_state_that_failed_after_consuming_stays_used() {
    let store = MemoryPendingStore::default();
    let random = CountingRandom::default();
    let used = (Some(CallbackRejected::StateAlreadyUsed), false);

    let flow = Flow::begin(&store, &random);
    let other_issuer = params_with_iss(
        Some(flow.state.expose()),
        Some("https://other.example"),
        Some("code"),
        Some(flow.binding.expose()),
    );
    let got = seen(flow.call(&store, other_issuer, Some(NOW)));
    assert_eq!(got, (Some(CallbackRejected::IssParamMismatch), true));
    assert_eq!(seen(flow.genuine(&store)), used);
    assert_eq!(flow.ports(), (0, 0));

    let mut flow = Flow::begin(&store, &random);
    flow.exchange.failure = Some(CodeExchangeFailed::Unavailable);
    let got = seen(flow.genuine(&store));
    assert_eq!(got, (Some(CallbackRejected::CodeExchangeUnavailable), true));
    assert_eq!(seen(flow.genuine(&store)), used);
    assert_eq!(flow.ports(), (1, 0));
}

/// 指定した操作だけを失敗させるか、消費で別の行・競合の負け・期限切れを返す壊れた保存。
#[derive(Default)]
struct Broken {
    inner: MemoryPendingStore,
    fail_peek: bool,
    fail_consume: bool,
    vanish: bool,
    lost: bool,
    expired: bool,
    swapped: Mutex<Option<SealedPending>>,
    consumes: AtomicUsize,
}

impl PendingStartStore for Broken {
    fn put(
        &self,
        key: PendingStartKey,
        sealed: SealedPending,
        expires_at: i64,
    ) -> impl Future<Output = Result<PendingPut, PendingStoreFailed>> + Send {
        self.inner.put(key, sealed, expires_at)
    }

    fn peek(
        &self,
        key: &PendingStartKey,
    ) -> impl Future<Output = Result<PendingPeek, PendingStoreFailed>> + Send {
        let looked = ready(self.inner.peek(key));
        std::future::ready(if self.fail_peek {
            Err(PendingStoreFailed)
        } else {
            looked
        })
    }

    fn consume_once(
        &self,
        key: &PendingStartKey,
        now: i64,
    ) -> impl Future<Output = Result<PendingConsume, PendingStoreFailed>> + Send {
        self.consumes.fetch_add(1, Ordering::SeqCst);
        // 失敗でも行は消費しておく（成否が分からない形）。
        let consumed = ready(self.inner.consume_once(key, now));
        let swapped = self.swapped.lock().unwrap().take();
        std::future::ready(match swapped {
            _ if self.fail_consume => Err(PendingStoreFailed),
            _ if self.vanish => Ok(PendingConsume::NotFound),
            _ if self.lost => Ok(PendingConsume::AlreadyConsumed),
            _ if self.expired => Ok(PendingConsume::Expired),
            Some(other) => Ok(PendingConsume::Consumed(other)),
            None => consumed,
        })
    }

    fn purge_expired(
        &self,
        now: i64,
    ) -> impl Future<Output = Result<u64, PendingStoreFailed>> + Send {
        self.inner.purge_expired(now)
    }
}

// OCL-49: 保存の口の失敗は拒否にし、再試行も交換もしない。
#[test]
fn ocl49_store_failures_are_refused_without_retry() {
    for (fail_peek, fail_consume, clears, consumes) in
        [(true, false, false, 0), (false, true, true, 1)]
    {
        let store = Broken {
            fail_peek,
            fail_consume,
            ..Broken::default()
        };
        let flow = Flow::begin(&store, &CountingRandom::default());
        let got = seen(flow.genuine(&store));
        assert_eq!(got, (Some(CallbackRejected::StateStoreUnavailable), clears));
        assert_eq!(store.consumes.load(Ordering::SeqCst), consumes);
        assert_eq!(flow.ports(), (0, 0));
    }
}

// OCL-49: 期限切れの区分は、消費の口が失敗しても行が無くなっていても変わらない。
#[test]
fn ocl49_an_expired_refusal_does_not_depend_on_the_consume_result() {
    for (fail_consume, vanish) in [(true, false), (false, true)] {
        let store = Broken {
            fail_consume,
            vanish,
            ..Broken::default()
        };
        let flow = Flow::begin(&store, &CountingRandom::default());
        let got = seen(flow.call(&store, flow.params(), Some(NOW + 600)));
        assert_eq!(got, EXPIRED);
        assert_eq!(store.consumes.load(Ordering::SeqCst), 1);
        assert_eq!(flow.ports(), (0, 0));
    }
}

// OCL-49: 読み出しの後に行が無くなっていたら、交換せずに拒む。
#[test]
fn ocl49_a_row_gone_at_consume_is_rejected() {
    let store = Broken {
        vanish: true,
        ..Broken::default()
    };
    let flow = Flow::begin(&store, &CountingRandom::default());
    let got = seen(flow.genuine(&store));
    assert_eq!(got, (Some(CallbackRejected::StateNotFound), true));
    assert_eq!(store.consumes.load(Ordering::SeqCst), 1);
    assert_eq!(flow.ports(), (0, 0));
}

// CSRF-49: 消費の段の前後で拒むときの消去値は、発行した Cookie の名前で `Max-Age=0`。
#[test]
fn csrf49_a_refusal_around_consuming_clears_the_issued_cookie() {
    use CallbackRejected as R;
    let broken = Broken::default;
    let cases = [
        (broken(), Some(NOW + 600), R::RequestExpired),
        (broken(), None, R::RequestExpired),
        (
            Broken {
                fail_consume: true,
                ..broken()
            },
            Some(NOW),
            R::StateStoreUnavailable,
        ),
        (
            Broken {
                vanish: true,
                ..broken()
            },
            Some(NOW),
            R::StateNotFound,
        ),
        (
            Broken {
                lost: true,
                ..broken()
            },
            Some(NOW),
            R::StateAlreadyUsed,
        ),
        (
            Broken {
                expired: true,
                ..broken()
            },
            Some(NOW),
            R::RequestExpired,
        ),
        (
            Broken {
                swapped: Mutex::new(Some(SealedPending::new(SecretString::new("x")))),
                ..broken()
            },
            Some(NOW),
            R::StateValueRejected,
        ),
    ];
    for (case, (store, now, want)) in cases.into_iter().enumerate() {
        let flow = Flow::begin(&store, &CountingRandom::default());
        let outcome = flow.call(&store, flow.params(), now);
        assert_eq!(outcome.result.err(), Some(want), "case {case}");
        let cleared = outcome
            .clear_state_cookie
            .unwrap_or_else(|| panic!("case {case} ({want:?}): no clear value"));
        let (name, rest) = split_cookie(cleared);
        assert!(
            name == flow.cookie_name,
            "case {case} ({want:?}): name differs"
        );
        assert!(rest == CLEARED, "case {case} ({want:?}): not a clear value");
        assert_eq!(flow.ports(), (0, 0), "case {case} ({want:?})");
    }
}

/// 別の要求の値を、`flow` の要求の関連データで暗号にする。暗号の口の鍵を持つ者の代わり。
fn sealed_for(flow: &Flow, other: &PendingAuthorization) -> SealedPending {
    let key = PendingStartKey::derive(&flow.state, &FakeSha);
    let settings = settings_for(CLIENT, REDIRECT);
    let context = PendingContext::new(&settings.issuer, &settings.client_id, &key);
    other.seal(seal(), &context).unwrap()
}

// OCL-59 の (a): 消費で別の要求の値が返っても、値の再照合で拒む。`peek` で見た値は使わない。
#[test]
fn ocl59_a_store_returning_another_row_is_still_rejected() {
    let store = Broken::default();
    let random = CountingRandom::default();
    let flow = Flow::begin(&store, &random);
    let other = starter_for(CLIENT, REDIRECT)
        .start(&random, &FakeSha, &CLOCK)
        .unwrap();
    *store.swapped.lock().unwrap() = Some(sealed_for(&flow, &other.pending));
    let got = seen(flow.genuine(&store));
    assert_eq!(got, (Some(CallbackRejected::StateMismatch), false));
    assert_eq!(flow.ports(), (0, 0));
}

// OCL-49: `state` が無いコールバックは、保存を読まない。
#[test]
fn ocl49_a_callback_without_state_does_not_read_the_store() {
    let store = Broken {
        fail_peek: true,
        ..Broken::default()
    };
    let flow = Flow::begin(&store, &CountingRandom::default());
    let callback = params(None, Some("code"), flow.binding.expose());
    let got = seen(flow.call(&store, callback, Some(NOW)));
    assert_eq!(got, (Some(CallbackRejected::StateMismatch), false));
    assert_eq!(store.consumes.load(Ordering::SeqCst), 0);
}

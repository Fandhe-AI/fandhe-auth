//! 保存の値が中身の見えない 1 つの値であることと、消費の時刻の試験（`OCL-49`・`D-2026-12-30-2` の (3)(a)(b)）。
//! 全て偽の口〔モック〕。通っても満たしたことにならない（`ACPT-7`・`CG-2`）。失敗の表示に値を出さない。

use std::sync::atomic::{AtomicUsize, Ordering};

use super::super::super::PendingStorage;
use super::super::super::pending_store::tests::{FakeSeal, MemoryPendingStore, seal};
use super::super::super::pending_store::{
    PendingContext, PendingSealFailed, PendingSealPort, SealedPending,
};
use super::state_reuse::storage;
use super::*;

const REJECTED: (Option<CallbackRejected>, bool) =
    (Some(CallbackRejected::StateValueRejected), false);
const EXPIRED: (Option<CallbackRejected>, bool) = (Some(CallbackRejected::RequestExpired), true);
const PASSED: (Option<CallbackRejected>, bool) = (None, true);

/// 1 回の認可要求について、ブラウザと偽の Provider が持つ値。
struct Flow {
    state: SecretString,
    binding: SecretString,
    exchange: Exchange,
    verifier: Verifier,
}

fn flow(store: &MemoryPendingStore, random: &CountingRandom) -> Flow {
    let begun =
        ready(starter_for(CLIENT, REDIRECT).begin(storage(store), random, &FakeSha, &CLOCK, &[]))
            .unwrap();
    let value = |name| redirect_param(&begun.redirect, name);
    Flow {
        state: SecretString::new(value("state")),
        exchange: Exchange::with_challenge(value("code_challenge")),
        verifier: Verifier::with(TestClaim::Str(SecretString::new(value("nonce")))),
        binding: SecretString::new(binding_of(
            begun.set_cookies.into_iter().next_back().unwrap(),
        )),
    }
}

impl Flow {
    fn params(&self) -> CallbackParams {
        params(
            Some(self.state.expose()),
            Some("code"),
            self.binding.expose(),
        )
    }

    fn call_with<C: PendingSealPort>(
        &self,
        settings: &AuthorizationSettings,
        storage: PendingStorage<'_, MemoryPendingStore, C>,
        now: Option<i64>,
    ) -> (Option<CallbackRejected>, bool) {
        let outcome = ready(complete_callback(
            settings,
            storage,
            self.params(),
            &FakeSha,
            &FixedClock(now),
            &self.exchange,
            &self.verifier,
        ));
        (outcome.result.err(), outcome.clear_state_cookie.is_some())
    }

    fn call(
        &self,
        store: &MemoryPendingStore,
        now: Option<i64>,
    ) -> (Option<CallbackRejected>, bool) {
        let settings = settings_for(CLIENT, REDIRECT);
        self.call_with(&settings, storage(store), now)
    }

    fn ports(&self) -> (usize, usize) {
        (self.exchange.count(), self.verifier.count())
    }
}

/// 消費せず、Cookie も消さず、どの口も呼ばずに拒んだ。
fn assert_untouched(
    flow: &Flow,
    store: &MemoryPendingStore,
    got: (Option<CallbackRejected>, bool),
) {
    assert_eq!(got, REJECTED);
    assert_eq!((store.consume_calls(), flow.ports()), (0, (0, 0)));
}

/// 呼ぶたびに次の時刻を返す時計。最後の値は繰り返す。
struct SteppingClock {
    times: [i64; 2],
    calls: AtomicUsize,
}

impl VerificationClock for SteppingClock {
    fn instant(&self) -> std::time::Instant {
        std::time::Instant::now()
    }

    fn unix_seconds(&self) -> Option<i64> {
        let call = self.calls.fetch_add(1, Ordering::SeqCst);
        Some(self.times[call.min(1)])
    }
}

// 消費の後の照合でも、時刻を読み直して期限を見る。
#[test]
fn a_request_that_expires_between_the_two_checks_is_refused() {
    let store = MemoryPendingStore::default();
    let flow = flow(&store, &CountingRandom::default());
    let clock = SteppingClock {
        times: [NOW + 599, NOW + 600],
        calls: AtomicUsize::new(0),
    };
    let outcome = ready(complete_callback(
        &settings_for(CLIENT, REDIRECT),
        storage(&store),
        flow.params(),
        &FakeSha,
        &clock,
        &flow.exchange,
        &flow.verifier,
    ));
    let got = (outcome.result.err(), outcome.clear_state_cookie.is_some());
    assert_eq!(got, EXPIRED);
    assert_eq!(store.consume_times(), [NOW + 599]);
    assert_eq!(flow.ports(), (0, 0));
}

// 暗号の口が関連データを照らさなくても、中の値の確かめで拒む。先頭は何も変えない対照で、封をし直した値は消費まで進む。
#[test]
fn inner_values_are_checked_when_the_cipher_ignores_the_context() {
    let changes: [fn(&mut PendingAuthorization); 6] = [
        |_| {},
        |p| p.token_endpoint = "http://issuer.example/token".to_owned(),
        |p| p.client_id = "client-b".to_owned(),
        |p| p.issuer = ExpectedIssuer::new("https://other.example").unwrap(),
        |p| p.redirect_uri = "http://rp.example/callback".to_owned(),
        |p| p.guard.expires_at = p.guard.started_at + 601,
    ];
    for (i, change) in changes.into_iter().enumerate() {
        let store = MemoryPendingStore::default();
        let cipher = FakeSeal::ignoring_context();
        let storage = || PendingStorage {
            store: &store,
            cipher: &cipher,
        };
        let settings = settings_for(CLIENT, REDIRECT);
        let begun = ready(starter_for(CLIENT, REDIRECT).begin(
            storage(),
            &CountingRandom::default(),
            &FakeSha,
            &CLOCK,
            &[],
        ))
        .unwrap();
        let state = SecretString::new(redirect_param(&begun.redirect, "state"));
        let cookie = begun.set_cookies.into_iter().next_back().unwrap();
        let binding = SecretString::new(binding_of(cookie));
        let key = PendingKey::derive(&state, &FakeSha);
        let context = PendingContext::new(&settings.issuer, &settings.client_id, &key);
        let mut pending =
            PendingAuthorization::open(&cipher, &context, &store.values()[0], &settings).unwrap();
        change(&mut pending);
        store.overwrite(0, pending.seal(&cipher, &context).unwrap());
        let exchange = Exchange::with_challenge(String::new());
        let verifier = Verifier::with(TestClaim::Str(SecretString::new(String::new())));
        let outcome = ready(complete_callback(
            &settings,
            storage(),
            params(Some(state.expose()), Some("code"), binding.expose()),
            &FakeSha,
            &CLOCK,
            &exchange,
            &verifier,
        ));
        let got = (outcome.result.err(), outcome.clear_state_cookie.is_some());
        assert_eq!(got == REJECTED, i > 0, "case {i}");
        assert_eq!(store.consume_calls(), usize::from(i == 0), "case {i}");
    }
}

#[test]
fn a_changed_stored_value_is_rejected_without_consuming() {
    let store = MemoryPendingStore::default();
    let flow = flow(&store, &CountingRandom::default());
    let [original] = &store.values()[..] else {
        panic!("one row");
    };
    let changed = format!("0{}", original.as_secret().expose());
    store.overwrite(0, SealedPending::new(SecretString::new(changed)));
    assert_untouched(&flow, &store, flow.call(&store, Some(NOW)));
    // 値が戻れば、同じ要求は成立する。
    store.overwrite(0, original.clone());
    assert_eq!(flow.call(&store, Some(NOW)), PASSED);
}

// 別の `state` の行の値は、関連データの保存の鍵が違うので開けない。
#[test]
fn a_value_moved_from_another_row_is_rejected_without_consuming() {
    let store = MemoryPendingStore::default();
    let random = CountingRandom::default();
    let first = flow(&store, &random);
    let _second = flow(&store, &random);
    store.overwrite(0, store.values()[1].clone());
    assert_untouched(&first, &store, first.call(&store, Some(NOW)));
}

// 開始と違う発行者・`client_id` の設定では開けない。
#[test]
fn a_callback_under_other_settings_is_rejected_without_consuming() {
    let store = MemoryPendingStore::default();
    let flow = flow(&store, &CountingRandom::default());
    let tolerance = IatFutureTolerance::new(Duration::from_secs(5)).unwrap();
    let other_issuer = AuthorizationSettings::new(
        ExpectedIssuer::new("https://other.example").unwrap(),
        CLIENT,
        REDIRECT,
        vec!["openid".to_owned()],
        tolerance,
    )
    .unwrap();
    for settings in [settings_for("client-b", REDIRECT), other_issuer] {
        let got = flow.call_with(&settings, storage(&store), Some(NOW));
        assert_untouched(&flow, &store, got);
    }
}

// 期限は中の値で判定する。保存の側の期限を延ばしても、受ける時間は延びない。
#[test]
fn a_longer_expiry_in_the_store_does_not_extend_the_request() {
    let store = MemoryPendingStore::default();
    let flow = flow(&store, &CountingRandom::default());
    store.set_expiry(0, NOW + 100_000);
    assert_eq!(flow.call(&store, Some(NOW + 600)), EXPIRED);
    assert_eq!((store.consume_calls(), flow.ports()), (1, (0, 0)));
}

// 保存の側の期限が短ければ、消費の `Expired` で拒む。
#[test]
fn an_expired_answer_from_the_store_is_refused() {
    let store = MemoryPendingStore::default();
    let flow = flow(&store, &CountingRandom::default());
    store.set_expiry(0, NOW);
    assert_eq!(flow.call(&store, Some(NOW)), EXPIRED);
    assert_eq!((store.consume_calls(), flow.ports()), (1, (0, 0)));
}

// `D-2026-12-30-2` の (3)(b): 消費の口には読んだ時刻を渡す。分からなければ、どの期限も過ぎる値にする。
#[test]
fn consume_receives_the_time_of_the_callback() {
    for (now, passed) in [
        (Some(NOW), NOW),
        (Some(NOW + 7), NOW + 7),
        (Some(NOW + 600), NOW + 600),
        (None, i64::MAX),
    ] {
        let store = MemoryPendingStore::default();
        let flow = flow(&store, &CountingRandom::default());
        flow.call(&store, now);
        assert_eq!(store.consume_times(), [passed], "{now:?}");
    }
}

/// `allowed` 回まで復号し、以後は失敗する暗号の口。
struct OpensOnly {
    allowed: usize,
    opened: AtomicUsize,
}

impl PendingSealPort for OpensOnly {
    fn seal(
        &self,
        context: &PendingContext,
        plaintext: &SecretString,
    ) -> Result<SealedPending, PendingSealFailed> {
        seal().seal(context, plaintext)
    }

    fn open(
        &self,
        context: &PendingContext,
        sealed: &SealedPending,
    ) -> Result<SecretString, PendingSealFailed> {
        if self.opened.fetch_add(1, Ordering::SeqCst) < self.allowed {
            seal().open(context, sealed)
        } else {
            Err(PendingSealFailed)
        }
    }
}

// 消費の後に開けなければ拒み、消費は戻さない。
#[test]
fn a_failure_to_open_the_consumed_value_keeps_it_used() {
    let store = MemoryPendingStore::default();
    let flow = flow(&store, &CountingRandom::default());
    let cipher = OpensOnly {
        allowed: 1,
        opened: AtomicUsize::new(0),
    };
    let storage = PendingStorage {
        store: &store,
        cipher: &cipher,
    };
    let got = flow.call_with(&settings_for(CLIENT, REDIRECT), storage, Some(NOW));
    let rejected = (Some(CallbackRejected::StateValueRejected), true);
    assert_eq!(got, rejected);
    assert_eq!((store.consume_calls(), flow.ports()), (1, (0, 0)));
    let again = flow.call(&store, Some(NOW));
    assert_eq!(again, (Some(CallbackRejected::StateAlreadyUsed), false));
}

/// 関連データを照らさない暗号の口でも、値の再照合で別の要求の値を拒む（`OCL-59` の (a)）。
#[test]
fn ocl59_matching_still_applies_when_the_cipher_ignores_the_context() {
    let store = MemoryPendingStore::default();
    let cipher = FakeSeal::ignoring_context();
    let storage = || PendingStorage {
        store: &store,
        cipher: &cipher,
    };
    let starter = starter_for(CLIENT, REDIRECT);
    let random = CountingRandom::default();
    let begin = || ready(starter.begin(storage(), &random, &FakeSha, &CLOCK, &[])).unwrap();
    let (first, second) = (begin(), begin());
    let state = redirect_param(&first.redirect, "state");
    let value = |name| redirect_param(&second.redirect, name);
    let exchange = Exchange::with_challenge(value("code_challenge"));
    let verifier = Verifier::with(TestClaim::Str(SecretString::new(value("nonce"))));
    let binding = binding_of(second.set_cookies.into_iter().next_back().unwrap());
    store.overwrite(0, store.values()[1].clone());
    let outcome = ready(complete_callback(
        &settings_for(CLIENT, REDIRECT),
        storage(),
        params(Some(&state), Some("code"), &binding),
        &FakeSha,
        &CLOCK,
        &exchange,
        &verifier,
    ));
    assert_eq!(outcome.result.err(), Some(CallbackRejected::StateMismatch));
    assert!(outcome.clear_state_cookie.is_none());
    assert_eq!((exchange.count(), verifier.count()), (0, 0));
}

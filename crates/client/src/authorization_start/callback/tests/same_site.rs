//! `state` の Cookie の `SameSite` がコールバックの消去値に出ることの試験（`CSRF-49`）。全て偽の口〔モック〕で、
//! ブラウザは通さない。通っても満たしたことにならない（`ACPT-7`・`CG-2`）。失敗の表示に値を出さない。

use super::super::super::pending_store::tests::MemoryPendingStore;
use super::super::super::state_cookie::SameSite;
use super::state_reuse::storage;
use super::*;

const CLEARED_STRICT: &str = "; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0";

fn strict_settings() -> AuthorizationSettings {
    settings_for(CLIENT, REDIRECT).with_state_cookie_same_site(SameSite::Strict)
}

fn assert_clears(clear: Option<StateSetCookieValue>, issued_name: &str, case: &str) {
    let (name, rest) = split_cookie(clear.unwrap_or_else(|| panic!("{case}: no clear value")));
    assert!(name == issued_name, "{case}: name differs");
    assert!(rest == CLEARED_STRICT, "{case}: not a strict clear value");
}

// 保存と暗号の口を通して読み戻した値でも、成功と期限切れの消去値は Strict。
#[test]
fn csrf49_strict_clear_values_after_the_stored_values_are_read_back() {
    let cases = [
        ("passed", NOW, None),
        ("expired", NOW + 600, Some(CallbackRejected::RequestExpired)),
    ];
    for (case, now, expected) in cases {
        let store = MemoryPendingStore::default();
        let mut begun = ready(starter_with(strict_settings()).begin(
            storage(&store),
            &CountingRandom::default(),
            &FakeSha,
            &CLOCK,
            &[],
        ))
        .unwrap();
        let value = |name| redirect_param(&begun.redirect, name);
        let state = value("state");
        let exchange = Exchange::with_challenge(value("code_challenge"));
        let verifier = Verifier::with(TestClaim::Str(SecretString::new(value("nonce"))));
        let (name, rest) = split_cookie(begun.set_cookies.pop().unwrap());
        let binding = rest.split_once(';').unwrap().0;
        let outcome = ready(complete_callback(
            &strict_settings(),
            storage(&store),
            params(Some(&state), Some("code"), binding),
            &FakeSha,
            &FixedClock(Some(now)),
            &exchange,
            &verifier,
        ));
        assert_eq!(outcome.result.err(), expected, "{case}");
        assert_clears(outcome.clear_state_cookie, &name, case);
    }
}

// 保存を通さない照合でも、開始の時の設定が消去値に出る。
#[test]
fn csrf49_strict_clear_value_from_the_started_values() {
    let started = starter_with(strict_settings())
        .start(&CountingRandom::default(), &FakeSha, &CLOCK)
        .unwrap();
    let exchange = Exchange::for_request(&started);
    let verifier = Verifier::for_request(&started);
    let state = param(&started, "state");
    let (name, rest) = split_cookie(started.state_cookie);
    let binding = rest.split_once(';').unwrap().0;
    let outcome = ready(started.pending.complete(
        params(Some(&state), Some("code"), binding),
        &FakeSha,
        &CLOCK,
        &exchange,
        &verifier,
    ));
    assert_eq!(outcome.result.err(), None);
    assert_clears(outcome.clear_state_cookie, &name, "started");
}

// Strict で Cookie が付かないコールバックは拒み、消去値を返さず、開始した値も消費しない。
#[test]
fn csrf49_strict_callback_without_the_cookie_is_refused() {
    let store = MemoryPendingStore::default();
    let begun = ready(starter_with(strict_settings()).begin(
        storage(&store),
        &CountingRandom::default(),
        &FakeSha,
        &CLOCK,
        &[],
    ))
    .unwrap();
    let state = redirect_param(&begun.redirect, "state");
    let exchange = Exchange::with_challenge(redirect_param(&begun.redirect, "code_challenge"));
    let verifier = Verifier::with(TestClaim::Absent);
    let outcome = ready(complete_callback(
        &strict_settings(),
        storage(&store),
        params_with_iss(Some(&state), Some(ISSUER), Some("code"), None),
        &FakeSha,
        &CLOCK,
        &exchange,
        &verifier,
    ));
    assert_eq!(
        outcome.result.err(),
        Some(CallbackRejected::BrowserBindingMissing)
    );
    assert!(outcome.clear_state_cookie.is_none());
    assert_eq!((store.consume_calls(), exchange.count()), (0, 0));
}

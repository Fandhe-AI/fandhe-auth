//! 別のブラウザと未開始の `state` を拒む試験と、期限の試験（`OCL-49`・`CSRF-49`）。
//! 全て偽の口〔モック〕で、ブラウザは通さない。通っても満たしたことにならない（`ACPT-7`・`CG-2`）。
//! 失敗の表示に値を出さない。

use std::collections::HashMap;

use super::*;

const ATTEMPTS: usize = 100;

/// コールバックを 1 回流し、結果・消去値の有無・交換と検証の口の呼び出し回数を返す。
struct Run {
    rejected: Option<CallbackRejected>,
    clears: bool,
    ports: (usize, usize),
}

fn run(
    pending: PendingAuthorization,
    params: CallbackParams,
    now: Option<i64>,
    exchange: &Exchange,
    verifier: &Verifier,
) -> Run {
    let outcome = ready(pending.complete(params, &FakeSha, &FixedClock(now), exchange, verifier));
    Run {
        rejected: outcome.result.err(),
        clears: outcome.clear_state_cookie.is_some(),
        ports: (exchange.count(), verifier.count()),
    }
}

/// 末尾の 1 文字だけを変える。
fn flip_last(value: &str) -> String {
    let (head, last) = value.split_at(value.len() - 1);
    format!("{head}{}", if last == "0" { "1" } else { "0" })
}

// OCL-49 (a): 開始していないブラウザからは、`state` が正しくても成立しない。
#[test]
fn ocl49_other_browsers_never_complete_a_started_state() {
    use CallbackRejected as R;
    for case in 0..4 {
        let starter = starter_for(CLIENT, REDIRECT);
        let random = CountingRandom::default();
        for i in 0..ATTEMPTS {
            let [victim, attacker] =
                [(); 2].map(|()| starter.start(&random, &FakeSha, &CLOCK).unwrap());
            let exchange = Exchange::for_request(&victim);
            let verifier = Verifier::for_request(&victim);
            let state = param(&victim, "state");
            let mine = binding_of(victim.state_cookie);
            let (presented, expected) = match case {
                0 => (None, R::BrowserBindingMissing),
                1 => (Some(String::new()), R::BrowserBindingMismatch),
                // 別のブラウザが自分で開始して持つ、本物の値。
                2 => (
                    Some(binding_of(attacker.state_cookie)),
                    R::BrowserBindingMismatch,
                ),
                _ => (Some(flip_last(&mine)), R::BrowserBindingMismatch),
            };
            let got = run(
                victim.pending,
                params_with_iss(
                    Some(&state),
                    Some(ISSUER),
                    Some("code"),
                    presented.as_deref(),
                ),
                Some(NOW),
                &exchange,
                &verifier,
            );
            assert_eq!(got.rejected, Some(expected), "{case} {i}");
            assert_eq!(got.ports, (0, 0), "{case} {i}");
            assert!(!got.clears, "{case} {i}");
        }
    }
}

// OCL-49 (b): 開始していない `state` は、正しい結び付けの値を付けても成立しない。
#[test]
fn ocl49_unstarted_state_never_completes() {
    let starter = starter_for(CLIENT, REDIRECT);
    let random = CountingRandom::default();
    for i in 0..ATTEMPTS {
        let started = starter.start(&random, &FakeSha, &CLOCK).unwrap();
        let exchange = Exchange::for_request(&started);
        let verifier = Verifier::for_request(&started);
        let unstarted = format!("{i:032x}");
        assert!(unstarted != param(&started, "state"), "{i}");
        let binding = binding_of(started.state_cookie);
        let got = run(
            started.pending,
            params(Some(&unstarted), Some("code"), &binding),
            Some(NOW),
            &exchange,
            &verifier,
        );
        assert_eq!(got.rejected, Some(CallbackRejected::StateMismatch), "{i}");
        assert_eq!(got.ports, (0, 0), "{i}");
        assert!(!got.clears, "{i}");
    }
}

// OCL-49: 保存した値を応答の `state` で引くと `state` は必ず一致するので、結び付けで拒む。
#[test]
fn ocl49_lookup_by_state_still_requires_the_browser_binding() {
    let starter = starter_for(CLIENT, REDIRECT);
    let random = CountingRandom::default();
    let attacker = starter.start(&random, &FakeSha, &CLOCK).unwrap();
    let theirs = binding_of(attacker.state_cookie);
    // 試験の中の保存の代わり。本番の保存の口はまだ無い。
    let mut store = HashMap::new();
    let states: Vec<String> = (0..ATTEMPTS)
        .map(|_| {
            let started = starter.start(&random, &FakeSha, &CLOCK).unwrap();
            let state = param(&started, "state");
            store.insert(state.clone(), started);
            state
        })
        .collect();
    for (i, state) in states.iter().enumerate() {
        let started = store.remove(state).unwrap();
        let exchange = Exchange::for_request(&started);
        let verifier = Verifier::for_request(&started);
        let presented = (i % 2 == 0).then_some(theirs.as_str());
        let got = run(
            started.pending,
            params_with_iss(Some(state), Some(ISSUER), Some("code"), presented),
            Some(NOW),
            &exchange,
            &verifier,
        );
        let expected = match presented {
            Some(_) => CallbackRejected::BrowserBindingMismatch,
            None => CallbackRejected::BrowserBindingMissing,
        };
        assert_eq!(got.rejected, Some(expected), "{i}");
        assert_eq!(got.ports, (0, 0), "{i}");
    }
    // 表に無い `state` は引けない。これは試験の表の動作で、本番の拒否の証拠ではない。
    assert!(!store.contains_key("unstarted"));
}

/// 有効時間 `max_age`（`None` は既定）で開始し、`elapsed` 秒後に正しい Cookie で流す。
fn run_after(max_age: Option<u32>, elapsed: i64) -> Run {
    let mut settings = settings_for(CLIENT, REDIRECT);
    if let Some(secs) = max_age {
        settings = settings.with_state_cookie_max_age_secs(secs).unwrap();
    }
    let started = starter_with(settings)
        .start(&CountingRandom::default(), &FakeSha, &CLOCK)
        .unwrap();
    let exchange = Exchange::for_request(&started);
    let verifier = Verifier::for_request(&started);
    let state = param(&started, "state");
    let binding = binding_of(started.state_cookie);
    run(
        started.pending,
        params(Some(&state), Some("code"), &binding),
        Some(NOW + elapsed),
        &exchange,
        &verifier,
    )
}

// OCL-49・CSRF-49: 期限は開始に使った設定の有効時間で、過ぎれば Cookie が残っていても拒む。
#[test]
fn ocl49_expired_request_is_rejected_even_with_the_right_cookie() {
    for (max_age, limit) in [(Some(30), 30), (None, 600)] {
        // 偽の検証部の時刻は固定なので、期限の内側は成立する。
        let inside = run_after(max_age, limit - 1);
        assert_eq!(inside.rejected, None, "{limit}");
        assert_eq!(inside.ports, (1, 1), "{limit}");
        for elapsed in [limit, limit + 1] {
            let got = run_after(max_age, elapsed);
            assert_eq!(
                got.rejected,
                Some(CallbackRejected::RequestExpired),
                "{elapsed}"
            );
            assert_eq!(got.ports, (0, 0), "{elapsed}");
            assert!(got.clears, "{elapsed}");
        }
    }
}

#[test]
fn ocl49_unknown_time_rejects_the_callback() {
    let [started] = start();
    let exchange = Exchange::for_request(&started);
    let verifier = Verifier::for_request(&started);
    let state = param(&started, "state");
    let binding = binding_of(started.state_cookie);
    let got = run(
        started.pending,
        params(Some(&state), Some("code"), &binding),
        None,
        &exchange,
        &verifier,
    );
    assert_eq!(got.rejected, Some(CallbackRejected::RequestExpired));
    assert_eq!(got.ports, (0, 0));
    assert!(got.clears);
}

// `state`、結び付け、期限、`iss` の順に見る。
#[test]
fn ocl49_checks_run_in_the_order_state_binding_expiry_iss() {
    use CallbackRejected as R;
    // (`state` が正しい, 結び付けが正しい, 期待する区分)。どの件も期限切れで `iss` は無い。
    let cases = [
        (false, false, R::StateMismatch),
        (true, false, R::BrowserBindingMismatch),
        (true, true, R::RequestExpired),
    ];
    for (good_state, good_binding, expected) in cases {
        let [started] = start();
        let exchange = Exchange::for_request(&started);
        let verifier = Verifier::for_request(&started);
        let mut state = param(&started, "state");
        let mut binding = binding_of(started.state_cookie);
        if !good_state {
            state = flip_last(&state);
        }
        if !good_binding {
            binding = flip_last(&binding);
        }
        let got = run(
            started.pending,
            params_with_iss(Some(&state), None, Some("code"), Some(&binding)),
            Some(NOW + 600),
            &exchange,
            &verifier,
        );
        assert_eq!(got.rejected, Some(expected));
        assert_eq!(got.ports, (0, 0));
    }
}

// 結び付けの比較は、壊れた SHA-256 でも違う値を通さない。
#[test]
fn ocl49_a_broken_sha256_port_does_not_accept_another_binding() {
    let [started, other] = start();
    let exchange = Exchange::for_request(&started);
    let verifier = Verifier::for_request(&started);
    let state = param(&started, "state");
    let theirs = binding_of(other.state_cookie);
    let got = ready(started.pending.complete(
        params(Some(&state), Some("code"), &theirs),
        &ConstantSha,
        &CLOCK,
        &exchange,
        &verifier,
    ));
    assert_eq!(
        got.result.unwrap_err(),
        CallbackRejected::BrowserBindingMismatch
    );
}

// 陽性対照: 同じ組み立てで全て正しければ通る。
#[test]
fn ocl49_the_starting_browser_completes_every_time() {
    let starter = starter_for(CLIENT, REDIRECT);
    let random = CountingRandom::default();
    for i in 0..ATTEMPTS {
        let started = starter.start(&random, &FakeSha, &CLOCK).unwrap();
        let exchange = Exchange::for_request(&started);
        let verifier = Verifier::for_request(&started);
        let state = param(&started, "state");
        let binding = binding_of(started.state_cookie);
        let got = run(
            started.pending,
            params(Some(&state), Some("code"), &binding),
            Some(NOW),
            &exchange,
            &verifier,
        );
        assert_eq!(got.rejected, None, "{i}");
        assert!(got.clears, "{i}");
    }
}

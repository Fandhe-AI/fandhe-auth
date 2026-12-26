//! 正常なコールバックを 3 クライアントで各 100 回流す件数の試験（`OCL-47`・`OCL-48`）。
//! 検証部は本物の `IdTokenVerifier`、他の口は全て偽〔モック〕。通っても満たしたことにならない
//! （`ACPT-7`・`CG-2`）。失敗時の文言には値を出さない。

use std::collections::HashSet;

use super::*;
use crate::thin_verifier::tests::id_token_fakes::{Rig, Setup, Val};

const CALLBACKS: usize = 100;

/// 名前・`redirect_uri`・登録の署名方式。
pub(super) type Client = (&'static str, &'static str, AllowedAlg);

pub(super) const CLIENTS: [Client; 3] = [
    (
        "client-a",
        "https://a.rp.example/callback",
        AllowedAlg::Es256,
    ),
    (
        "client-b",
        "https://b.rp.example/callback",
        AllowedAlg::Rs256,
    ),
    (
        "client-c",
        "https://c.rp.example/callback",
        AllowedAlg::Es256,
    ),
];

type Outcome = Result<PartiallyMatched, CallbackRejected>;

pub(super) fn access_token_of(name: &str, i: usize) -> String {
    runtime_value(&format!("access-{name}-{i}"))
}

/// 先に全件を開始してから 1 件ずつコールバックを流す。
/// `issued` には認可要求の `state`・`nonce`・`code_challenge` を足す。
fn run_client(
    (name, redirect_uri, alg): Client,
    random: &CountingRandom,
    issued: &mut HashSet<String>,
) -> (Vec<Outcome>, Rig) {
    let starter = starter_for(name, redirect_uri);
    let rig = Setup::new(ISSUER, name, alg).build().unwrap();
    let pending: Vec<_> = (0..CALLBACKS)
        .map(|_| starter.start(random, &FakeSha, &CLOCK).unwrap())
        .collect();
    let outcomes = pending
        .into_iter()
        .enumerate()
        .map(|(i, started)| {
            let [state, nonce, challenge] =
                ["state", "nonce", "code_challenge"].map(|p| param(&started, p));
            let access = access_token_of(name, i);
            {
                let mut segments = rig.segments.lock().unwrap();
                let text = |v: &str| Some(Val::Str(SecretString::new(v)));
                segments.set("nonce", text(&nonce));
                segments.set("at_hash", text(&left_half(&access)));
            }
            let mut exchange = Exchange::for_request(&started);
            exchange.id_token = rig.token.compact.clone();
            exchange.access_token = SecretString::new(access);
            let code = runtime_value(&format!("code-{name}-{i}"));
            let binding = binding_of(started.state_cookie);
            let outcome = ready(started.pending.complete(
                params(Some(&state), Some(&code), &binding),
                &FakeSha,
                &CLOCK,
                &exchange,
                &rig.verifier,
            ))
            .result;
            let calls = exchange.calls.lock().unwrap();
            assert_eq!(calls.len(), 1, "{name} {i}");
            assert_eq!(calls[0].0, [TOKEN_ENDPOINT, name, redirect_uri], "{i}");
            assert!(calls[0].1.expose() == code, "{name} {i}: code differs");
            issued.extend([state, nonce, challenge]);
            outcome
        })
        .collect();
    (outcomes, rig)
}

/// 全件が成功し、各回のアクセストークンが返ることを確かめる。
fn assert_all_succeeded(name: &str, outcomes: &[Outcome]) {
    let rejected: Vec<_> = outcomes.iter().filter_map(|o| o.as_ref().err()).collect();
    assert!(rejected.is_empty(), "{name}: {rejected:?}");
    let returned = outcomes.iter().enumerate().filter(|(i, o)| {
        o.as_ref()
            .is_ok_and(|m| m.access_token().expose() == access_token_of(name, *i))
    });
    assert_eq!(returned.count(), CALLBACKS, "{name}");
}

/// 交換で得た ID トークンそのものが、全件で解析と署名の口に渡ったことを確かめる。
fn assert_exchanged_token_verified(name: &str, rig: &Rig) {
    for calls in [&rig.decoded, &rig.signed] {
        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), CALLBACKS, "{name}");
        assert!(calls.iter().all(|matched| *matched), "{name}");
    }
}

#[test]
fn ocl47_three_clients_each_complete_100_of_100_callbacks() {
    let random = CountingRandom::default();
    let mut issued = HashSet::new();
    for client in CLIENTS {
        let name = client.0;
        let (outcomes, rig) = run_client(client, &random, &mut issued);
        assert_all_succeeded(name, &outcomes);
        assert_exchanged_token_verified(name, &rig);
        assert_eq!(rig.fetches(), 1, "{name}");
    }
    assert_eq!(issued.len(), CLIENTS.len() * CALLBACKS * 3);
}

#[test]
fn ocl48_100_callbacks_with_matching_at_hash_succeed() {
    let name = CLIENTS[0].0;
    let random = CountingRandom::default();
    let (outcomes, rig) = run_client(CLIENTS[0], &random, &mut HashSet::new());
    assert_all_succeeded(name, &outcomes);
    assert_exchanged_token_verified(name, &rig);
    let mut matched = HashSet::new();
    for (i, outcome) in outcomes.iter().enumerate() {
        let claims = outcome.as_ref().unwrap().claims().claims();
        let expected = left_half(&access_token_of(name, i));
        if matches!(claims.get("at_hash"), Some(ClaimValue::Str(v)) if v.expose() == expected) {
            matched.insert(expected);
        }
    }
    assert_eq!(matched.len(), CALLBACKS);
}

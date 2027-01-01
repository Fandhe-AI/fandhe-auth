//! `client_secret_post` を `allow_post` が真のクライアントに限る規則の試験（`OCL-19`・`OPRV-43`。〔モック〕）。
//!
//! 公開の読み込みは `allow_post` の真を拒否するので、真の登録は試験専用の `with_allow_post` で作る。

use std::pin::pin;
use std::sync::atomic::Ordering;
use std::task::{Context, Waker};

use fandhe_auth_secret::SecretString;

use super::exchange_tests::{exchange_as, issued_store};
use super::tests::{
    Answers, BASIC, ClientSubject, FIRST_PARTY, FIRST_PARTY_N, FakePort, allow, first_party_basic,
    load, registrations, run, runtime_text, secret, without_secret_clients,
};
use super::{
    ClientAuthRejected, PresentedMethod, authenticate_client_secret_basic,
    authenticate_client_secret_post,
};
use crate::attempt_gate::fake::{FakeAttemptGate, Injected};
use crate::attempt_gate::single_use_contract::{
    ALL_SCENES, MIN_JUDGED_ALL, REFUSING_SCENES, check,
};
use crate::attempt_gate::{AttemptDecision, AttemptKind};
use crate::client_registry::LoadedRegistrations;
use crate::client_registry::unbound::with_allow_post;

const ROUNDS: usize = 100;

/// 先頭の basic だけに post を許した登録。
fn first_allowed() -> LoadedRegistrations {
    with_allow_post(registrations(), BASIC[0])
}

/// 要求を流した件数。
#[derive(Debug, Default, PartialEq, Eq)]
struct Tally {
    rejected: usize,
    exchanges: usize,
    issued: usize,
    /// 認証を経ずに持ち主として交換し、成功した件数（コードが有効だったことの対照）。
    control: usize,
}

const ALL_ISSUED: Tally = Tally {
    rejected: 0,
    exchanges: ROUNDS,
    issued: ROUNDS,
    control: 0,
};
const NOTHING_ISSUED: Tally = Tally {
    rejected: ROUNDS,
    exchanges: 0,
    issued: 0,
    control: ROUNDS,
};

/// 認証し、通れば交換する。`owner` はコードの持ち主。前段は許可で、問いは 1 回。
#[allow(clippy::too_many_arguments)]
fn attempt(
    method: PresentedMethod,
    regs: &LoadedRegistrations,
    port: &FakePort,
    client_id: &str,
    presented: &SecretString,
    owner: &str,
    n: usize,
    tally: &mut Tally,
) {
    let gate = allow();
    let store = issued_store(regs, owner, n);
    let got = match method {
        PresentedMethod::Basic => run(authenticate_client_secret_basic(
            &gate, port, regs, client_id, presented,
        )),
        PresentedMethod::Post => run(authenticate_client_secret_post(
            &gate, port, regs, client_id, presented,
        )),
    };
    match got {
        Ok(client) => {
            let _ = exchange_as(client.registration().client_id().as_str(), &store, n);
        }
        Err(ClientAuthRejected) => tally.rejected += 1,
    }
    assert_eq!(
        gate.requests(),
        vec![(AttemptKind::ClientAuthentication, None)]
    );
    tally.exchanges += store.exchanges.load(Ordering::SeqCst);
    tally.issued += usize::from(store.consumed());
    tally.control += usize::from(exchange_as(owner, &store, n).is_ok());
}

#[test]
fn ocl19_method_and_allow_post_decide_issuance_100_each() {
    use PresentedMethod::{Basic, Post};
    let regs = first_allowed();
    // (`basic-a` は許可が真、`basic-b` は偽。secret の番号は登録の並び)
    for (n, method, want) in [
        (0, Post, ALL_ISSUED),
        (0, Basic, ALL_ISSUED),
        (1, Basic, ALL_ISSUED),
        (1, Post, NOTHING_ISSUED),
    ] {
        let mut tally = Tally::default();
        for round in 0..ROUNDS {
            let port = FakePort::new(Answers::Table);
            let (id, presented) = (BASIC[n], secret(n));
            attempt(method, &regs, &port, id, &presented, id, round, &mut tally);
            assert_eq!(port.calls(), 1, "{id} {method:?}");
        }
        assert_eq!(tally, want, "{} {method:?}", BASIC[n]);
    }
}

#[test]
fn ocl19_wrong_post_requests_issue_nothing() {
    let regs = first_allowed();
    let wrong = SecretString::new(runtime_text("wrong", 0));
    // (提示する client_id, 提示する secret, コードの持ち主)
    let cases = [
        (BASIC[0], wrong, BASIC[0]),
        (BASIC[0], secret(1), BASIC[0]),
        // 代わりのハッシュの持ち主の正しい secret を提示する。
        ("BASIC-A", secret(0), BASIC[0]),
        ("basic-a ", secret(0), BASIC[0]),
        ("unknown", secret(0), BASIC[0]),
        (BASIC[1], secret(0), BASIC[0]),
    ];
    for (k, (id, presented, owner)) in cases.into_iter().enumerate() {
        let port = FakePort::new(Answers::Table);
        let mut tally = Tally::default();
        let method = PresentedMethod::Post;
        attempt(method, &regs, &port, id, &presented, owner, k, &mut tally);
        assert_eq!((tally.rejected, tally.issued), (1, 0), "{id} {k}");
        assert_eq!(tally.control, 1, "{id} {k}");
        assert_eq!(port.calls(), 1, "{id} {k}");
    }
}

// 公開の読み込みと同じ変換を通った登録では、post はどの提示先も通らず、照合も呼ばない。
#[test]
fn ocl19_loaded_registrations_reject_post() {
    let regs = registrations();
    let ids = BASIC
        .into_iter()
        .chain([FIRST_PARTY, "public", "jwt", "unknown"]);
    for (k, id) in ids.enumerate() {
        for answers in [Answers::Table, Answers::AlwaysMatch] {
            let n = BASIC.iter().position(|b| *b == id).unwrap_or(0);
            let owner = if id == "unknown" { BASIC[0] } else { id };
            let port = FakePort::new(answers);
            let mut tally = Tally::default();
            let (method, presented) = (PresentedMethod::Post, secret(n));
            attempt(method, &regs, &port, id, &presented, owner, k, &mut tally);
            assert_eq!((tally.rejected, tally.issued), (1, 0), "{id} {answers:?}");
            assert_eq!(port.calls(), 0, "{id} {answers:?}");
        }
    }
}

// secret で認証しない登録は、`allow_post` が真でも post で通らない。
#[test]
fn ocl29_post_refuses_non_secret_clients_even_if_allowed() {
    let only_refused = || {
        let mut entries = without_secret_clients();
        entries.push(first_party_basic());
        load(entries)
    };
    // (登録, 照合の呼び出し回数)。通せる登録があれば代わりの照合を 1 回呼ぶ。
    for (base, port_calls) in [(only_refused(), 0), (first_allowed(), 1)] {
        let regs = [FIRST_PARTY, "public", "jwt"]
            .into_iter()
            .fold(base, with_allow_post);
        for id in [FIRST_PARTY, "public", "jwt"] {
            for answers in [Answers::Table, Answers::AlwaysMatch] {
                let port = FakePort::new(answers);
                let got = run(authenticate_client_secret_post(
                    &allow(),
                    &port,
                    &regs,
                    id,
                    &secret(FIRST_PARTY_N),
                ));
                assert_eq!(got.err(), Some(ClientAuthRejected), "{id} {answers:?}");
                assert_eq!(port.calls(), port_calls, "{id} {answers:?}");
            }
        }
    }
}

#[test]
fn ocl19_unavailable_verification_rejects_allowed_post() {
    let port = FakePort::new(Answers::AlwaysUnavailable);
    let regs = first_allowed();
    let got = run(authenticate_client_secret_post(
        &allow(),
        &port,
        &regs,
        BASIC[0],
        &secret(0),
    ));
    assert_eq!(got.err(), Some(ClientAuthRejected));
    assert_eq!(port.calls(), 1);
}

// 口が常に一致を返すと、許した登録への誤った secret は発行が数に出る（数え方の対照）。
#[test]
fn ocl19_counter_detects_issuance_with_always_matching_port() {
    let port = FakePort::new(Answers::AlwaysMatch);
    let mut tally = Tally::default();
    let wrong = SecretString::new(runtime_text("wrong", 0));
    let (method, regs) = (PresentedMethod::Post, first_allowed());
    attempt(
        method, &regs, &port, BASIC[0], &wrong, BASIC[0], 0, &mut tally,
    );
    assert_eq!(tally.issued, 1);
}

#[test]
fn host_26_post_deny_or_no_response_never_reaches_the_port() {
    let regs = first_allowed();
    let presented = secret(0);
    for injected in [
        Injected::Respond(AttemptDecision::Deny),
        Injected::NoResponse,
    ] {
        let gate = FakeAttemptGate::always(injected);
        let port = FakePort::new(Answers::AlwaysMatch);
        {
            let mut f = pin!(authenticate_client_secret_post(
                &gate, &port, &regs, BASIC[0], &presented
            ));
            let mut cx = Context::from_waker(Waker::noop());
            let got = f.as_mut().poll(&mut cx);
            assert!(!matches!(got, std::task::Poll::Ready(Ok(_))));
        }
        assert_eq!(port.calls(), 0);
        assert_eq!(
            gate.requests(),
            vec![(AttemptKind::ClientAuthentication, None)]
        );
    }
}

/// 全ての basic に post を許した主体。
fn post_subject(client_id: Option<&'static str>) -> ClientSubject {
    ClientSubject {
        regs: BASIC.into_iter().fold(registrations(), with_allow_post),
        client_id,
        method: PresentedMethod::Post,
    }
}

#[test]
fn host_26_post_verify_does_not_reuse_permission() {
    let report = check(|| post_subject(None), &ALL_SCENES);
    assert!(report.violations.is_empty(), "{:?}", report.violations);
    assert!(report.judged >= MIN_JUDGED_ALL);
}

#[test]
fn host_26_post_unregistered_client_still_asks_first() {
    let report = check(|| post_subject(Some("unknown")), &REFUSING_SCENES);
    assert!(report.violations.is_empty(), "{:?}", report.violations);
    assert!(report.judged >= 7);
}

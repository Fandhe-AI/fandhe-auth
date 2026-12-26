//! 本物の [`IdTokenVerifier`](crate::thin_verifier::id_token::IdTokenVerifier) をコールバックに渡す
//! 結線の試験（`OCL-47`・`OCL-55`・`OCL-59`）。解析・署名・時計・JWKS の取得は偽の口〔モック〕。

use super::*;
use crate::thin_verifier::tests::id_token_fakes::{Rig, Setup, Val};

const ALGS: [AllowedAlg; 2] = [AllowedAlg::Es256, AllowedAlg::Rs256];

/// 開始した要求に対して全て正しい組。
fn setup_for(started: &StartedAuthorization, alg: AllowedAlg) -> Setup {
    let mut setup = Setup::new(ISSUER, CLIENT, alg);
    let nonce = Val::Str(SecretString::new(param(started, "nonce")));
    let at_hash = Val::Str(SecretString::new(left_half(&runtime_value("access"))));
    setup.segments.set("nonce", Some(nonce));
    setup.segments.set("at_hash", Some(at_hash));
    setup
}

/// 組を `change` で変えてコールバックを 1 回流す。
fn run(
    alg: AllowedAlg,
    change: impl FnOnce(&mut Setup),
) -> (Result<PartiallyMatched, CallbackRejected>, Rig) {
    let [started] = start();
    let exchange = Exchange::for_request(&started);
    let mut setup = setup_for(&started, alg);
    change(&mut setup);
    let rig = setup.build().unwrap();
    let state = param(&started, "state");
    let binding = binding_of(started.state_cookie);
    let got = ready(started.pending.complete(
        params(Some(&state), Some(&runtime_value("code")), &binding),
        &FakeSha,
        &CLOCK,
        &exchange,
        &rig.verifier,
    ))
    .result;
    (got, rig)
}

#[test]
fn a_correct_callback_passes_through_the_real_verifier() {
    for alg in ALGS {
        for array in [false, true] {
            let (got, rig) = run(alg, |s| {
                if array {
                    s.segments
                        .set("aud", Some(Val::Arr(vec![SecretString::new(CLIENT)])));
                }
            });
            assert!(got.unwrap().claims().claims().get("sub").is_some());
            assert_eq!(rig.signed.lock().unwrap().len(), 1);
        }
    }
}

type Change<'a> = &'a dyn Fn(&mut Setup);

#[test]
fn verifier_rejections_keep_their_reason() {
    let other = || Some(Val::Str(SecretString::new("https://other.example")));
    let cases: [(Change<'_>, Rejection); 4] = [
        (&|s| s.signature_accepts = false, Rejection::BadSignature),
        (&|s| s.segments.set("iss", other()), Rejection::IssMismatch),
        (&|s| s.segments.set("aud", other()), Rejection::AudMismatch),
        (
            &|s| s.segments.set("exp", Some(Val::Int(0))),
            Rejection::Expired,
        ),
    ];
    for (change, expected) in cases {
        let (got, _) = run(AllowedAlg::Es256, change);
        assert_eq!(got.unwrap_err(), CallbackRejected::IdToken(expected));
    }
}

// CLM-20: 未来の `iat` は、区別できる理由でコールバックを失敗にする。
#[test]
fn a_future_iat_fails_the_callback_with_its_own_label() {
    let (got, _) = run(AllowedAlg::Es256, |s| {
        s.segments.set("iat", Some(Val::Int(i64::MAX)));
    });
    let rejected = got.unwrap_err();
    assert_eq!(
        rejected,
        CallbackRejected::IdToken(Rejection::IssuedInFuture)
    );
    assert_eq!(rejected.record_label(), "id_token:issued_in_future");
}

// OCL-47: 検証を通っても `nonce` が合わなければ拒む。
#[test]
fn nonce_is_checked_after_verification() {
    for nonce in [Some(Val::Str(SecretString::new("other"))), None] {
        let (got, rig) = run(AllowedAlg::Es256, |s| s.segments.set("nonce", nonce));
        assert_eq!(got.unwrap_err(), CallbackRejected::NonceMismatch);
        assert_eq!(rig.signed.lock().unwrap().len(), 1);
    }
}

#[test]
fn the_signature_is_rejected_before_the_nonce() {
    let (got, _) = run(AllowedAlg::Es256, |s| {
        s.signature_accepts = false;
        s.segments.set("nonce", None);
    });
    assert_eq!(
        got.unwrap_err(),
        CallbackRejected::IdToken(Rejection::BadSignature)
    );
}

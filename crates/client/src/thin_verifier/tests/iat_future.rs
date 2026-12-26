//! ID トークンの未来の `iat` の拒否の試験（`CLM-20`・`OCL-55`・`OCL-59`）。
//! 偽の口〔モック〕で、許容幅の値は試験用の仮の値。通っても満たしたことにならない（`ACPT-7`・`CG-2`）。

use std::pin::pin;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use fandhe_auth_secret::SecretString;

use super::id_token_fakes::{NOW, Rig, Setup, Val};
use super::{claims, run_valid_sig, with_claim};
use crate::authorization_start::IdTokenVerifyPort;
use crate::thin_verifier::{
    AllowedAlg, ClaimValue, ExpectedIssuer, IatFutureTolerance, PolicyRejected, PresentedToken,
    Rejection, TokenKind,
};

const ISS: &str = "https://issuer.example";
const AUD: &str = "svc";

fn rig(alg: AllowedAlg, tolerance: Duration, change: impl FnOnce(&mut Setup)) -> Rig {
    let mut setup = Setup::new(ISS, AUD, alg);
    setup.iat_future_tolerance = tolerance;
    // `exp` は `iat` の試験の値より後にする。
    setup
        .segments
        .set("exp", Some(Val::Int(NOW.saturating_add(1_000))));
    change(&mut setup);
    setup.build().unwrap()
}

fn verify(rig: &Rig) -> Option<Rejection> {
    let issuer = ExpectedIssuer::new(ISS).unwrap();
    let token = PresentedToken::new(SecretString::new(rig.token.compact.expose()));
    let future = rig.verifier.verify_id_token(token, &issuer, AUD);
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(out) => out.err(),
        Poll::Pending => panic!("pending"),
    }
}

fn with_iat(tolerance: u64, iat: i64) -> Option<Rejection> {
    let rig = rig(AllowedAlg::Es256, Duration::from_secs(tolerance), |s| {
        s.segments.set("iat", Some(Val::Int(iat)))
    });
    verify(&rig)
}

/// 許容幅を 5〜300 秒に散らし、ES256・RS256 を交互にした 100 件。
fn spread() -> impl Iterator<Item = (AllowedAlg, u64)> {
    (0..100u64).map(|n| {
        let alg = [AllowedAlg::Es256, AllowedAlg::Rs256][usize::from(n % 2 == 1)];
        (alg, 5 + n * 295 / 99)
    })
}

#[test]
fn an_iat_at_the_tolerance_is_accepted_and_one_second_beyond_is_rejected() {
    let (mut accepted, mut rejected) = (0, 0);
    for (alg, tolerance) in spread() {
        let edge = NOW + tolerance as i64;
        for (iat, expected) in [(edge, None), (edge + 1, Some(Rejection::IssuedInFuture))] {
            let rig = rig(alg, Duration::from_secs(tolerance), |s| {
                s.segments.set("iat", Some(Val::Int(iat)))
            });
            let got = verify(&rig);
            assert_eq!(got, expected, "{alg:?} {tolerance} {iat}");
            match got {
                None => accepted += 1,
                Some(_) => rejected += 1,
            }
        }
    }
    assert_eq!((accepted, rejected), (100, 100));
}

#[test]
fn a_tolerance_outside_the_range_is_refused() {
    let refused = [
        Duration::ZERO,
        Duration::from_secs(4),
        Duration::from_millis(4_999),
        Duration::from_secs(300) + Duration::from_nanos(1),
        Duration::from_secs(301),
        Duration::MAX,
    ];
    for value in refused {
        assert_eq!(
            IatFutureTolerance::new(value).unwrap_err(),
            PolicyRejected::IatFutureToleranceOutOfRange,
            "{value:?}"
        );
    }
    for secs in [5, 300] {
        assert!(IatFutureTolerance::new(Duration::from_secs(secs)).is_ok());
    }
}

#[test]
fn a_fraction_of_a_second_is_truncated() {
    for (iat, expected) in [(NOW + 5, None), (NOW + 6, Some(Rejection::IssuedInFuture))] {
        let rig = rig(AllowedAlg::Es256, Duration::from_millis(5_999), |s| {
            s.segments.set("iat", Some(Val::Int(iat)))
        });
        assert_eq!(verify(&rig), expected, "{iat}");
    }
}

#[test]
fn extreme_and_past_values_do_not_overflow() {
    assert_eq!(with_iat(5, i64::MAX), Some(Rejection::IssuedInFuture));
    for iat in [i64::MIN, NOW - 1_000, NOW] {
        assert_eq!(with_iat(5, iat), None, "{iat}");
    }
}

#[test]
fn a_missing_or_non_integer_iat_keeps_its_reason() {
    let cases = [
        (None, Rejection::MissingClaim),
        (Some(Val::Str(SecretString::new("1"))), Rejection::Malformed),
    ];
    for (value, expected) in cases {
        let rig = rig(AllowedAlg::Es256, Duration::from_secs(5), |s| {
            s.segments.set("iat", value)
        });
        assert_eq!(verify(&rig), Some(expected));
    }
}

// SIGN-16・SIGN-17: 許容幅は `exp`・`nbf` に及ばない。理由は `exp`・`nbf`・`iat` の順。
#[test]
fn the_tolerance_does_not_apply_to_exp_or_nbf() {
    let cases: [(i64, Option<i64>, Rejection); 4] = [
        (NOW, None, Rejection::Expired),
        (NOW + 10, Some(NOW + 1), Rejection::NotYetValid),
        (NOW, Some(NOW + 1), Rejection::Expired),
        (NOW + 10, None, Rejection::IssuedInFuture),
    ];
    for (case, (exp, nbf, expected)) in cases.into_iter().enumerate() {
        let iat = if case == 0 { NOW } else { NOW + 301 };
        let rig = rig(AllowedAlg::Es256, Duration::from_secs(300), |s| {
            s.segments.set("iat", Some(Val::Int(iat)));
            s.segments.set("exp", Some(Val::Int(exp)));
            s.segments.set("nbf", nbf.map(Val::Int));
        });
        assert_eq!(verify(&rig), Some(expected), "{case}");
    }
}

#[test]
fn the_time_comes_from_the_clock_port() {
    let rig = rig(AllowedAlg::Es256, Duration::from_secs(5), |s| {
        s.segments.set("iat", Some(Val::Int(NOW + 6)))
    });
    assert_eq!(verify(&rig), Some(Rejection::IssuedInFuture));
    *rig.clock.unix.lock().unwrap() = Some(NOW + 1);
    assert_eq!(verify(&rig), None);
}

// この変更は ID トークンに限る。
#[test]
fn access_and_logout_tokens_keep_accepting_a_future_iat() {
    for kind in [TokenKind::Access, TokenKind::Logout] {
        let entries = with_claim(kind, "iat", Some(ClaimValue::Int(i64::MAX)));
        assert_eq!(entries.len(), claims(kind).len());
        assert!(run_valid_sig(kind, entries).is_ok(), "{kind:?}");
    }
}

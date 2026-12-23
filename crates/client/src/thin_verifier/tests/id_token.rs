//! ID トークンの検証部の単体の試験（`OCL-54`・`OCL-55`・`OCL-59`・`SIGN-5`・`SIGN-17`・`SIGN-47`）。
//! 全て偽の口〔モック〕で、実物の解析・署名は無い。通っても満たしたことにならない（`ACPT-7`・`CG-2`）。

use std::pin::pin;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use fandhe_auth_secret::SecretString;

use super::id_token_fakes::{FLOOR, MAX_STALE, NOW, Rig, Setup, Val};
use crate::authorization_start::IdTokenVerifyPort;
use crate::thin_verifier::{
    AcceptedClaims, AllowedAlg, ExpectedIssuer, PolicyRejected, PresentedToken, Rejection,
};

const ISS: &str = "https://issuer.example";
const AUD: &str = "svc";
const ALGS: [AllowedAlg; 2] = [AllowedAlg::Es256, AllowedAlg::Rs256];

fn setup() -> Setup {
    Setup::new(ISS, AUD, AllowedAlg::Es256)
}

fn verify_as(rig: &Rig, token: &str, iss: &str, aud: &str) -> Result<AcceptedClaims, Rejection> {
    let issuer = ExpectedIssuer::new(iss).unwrap();
    let token = PresentedToken::new(SecretString::new(token));
    let future = rig.verifier.verify_id_token(token, &issuer, aud);
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("pending"),
    }
}

fn verify(rig: &Rig) -> Result<AcceptedClaims, Rejection> {
    verify_as(rig, rig.token.compact.expose(), ISS, AUD)
}

type Change = fn(&mut Setup);

// OCL-59: 空の値・長さ 0・方式の食い違いでは検証部を作れない。
#[test]
fn unusable_settings_do_not_make_a_verifier() {
    let cases: [(Change, PolicyRejected); 3] = [
        (|s| s.client_id.clear(), PolicyRejected::AudienceEmpty),
        (|s| s.max_token_len = 0, PolicyRejected::MaxLenZero),
        (
            |s| s.port_alg = AllowedAlg::Rs256,
            PolicyRejected::SignaturePortAlgMismatch,
        ),
    ];
    for (change, expected) in cases {
        let mut s = setup();
        change(&mut s);
        assert_eq!(s.build().err(), Some(expected));
    }
}

#[test]
fn a_correct_token_is_accepted_for_both_algorithms() {
    for alg in ALGS {
        let rig = Setup::new(ISS, AUD, alg).build().unwrap();
        assert!(verify(&rig).unwrap().claims().get("sub").is_some());
        assert_eq!(rig.signed.lock().unwrap().len(), 1);
    }
}

// SIGN-5: 署名の対象と署名は、提示されたトークンから切り出したもの。
#[test]
fn the_signature_port_receives_the_presented_token_parts() {
    let rig = setup().build().unwrap();
    verify(&rig).unwrap();
    assert_eq!(*rig.decoded.lock().unwrap(), [true]);
    assert_eq!(*rig.signed.lock().unwrap(), [true]);
}

/// 組み立ての変更と、期待する理由・署名の口の呼び出し回数。
type Case = (Change, Rejection, usize);

fn text(v: &str) -> Option<Val> {
    Some(Val::Str(SecretString::new(v)))
}

// OCL-55: 不正は項目ごとの理由で拒み、署名より前の拒否は署名の口を呼ばない。
#[test]
fn each_defect_is_rejected_with_its_reason() {
    use Rejection as R;
    let cases: &[Case] = &[
        (
            |s| s.max_token_len = s.token.compact.expose().len() - 1,
            R::TooLong,
            0,
        ),
        (|s| s.segments.fails = true, R::Malformed, 0),
        (|s| s.segments.alg = "RS256".into(), R::AlgNotAllowed, 0),
        (|s| s.segments.alg = "none".into(), R::AlgNotAllowed, 0),
        (|s| s.segments.alg = "HS256".into(), R::AlgNotAllowed, 0),
        (
            |s| s.segments.typ = Some("at+jwt".into()),
            R::TypMismatch,
            0,
        ),
        (|s| s.segments.typ = None, R::TypMismatch, 0),
        (|s| s.segments.kid = None, R::MissingKid, 0),
        (|s| s.segments.kid = Some("k2".into()), R::UnknownKid, 0),
        (|s| s.fetched = false, R::UnknownKid, 0),
        (|s| s.key_alg = AllowedAlg::Rs256, R::KeyAlgMismatch, 0),
        (|s| s.signature_accepts = false, R::BadSignature, 1),
        (
            |s| s.segments.set("iss", text("https://other.example")),
            R::IssMismatch,
            1,
        ),
        (|s| s.segments.set("aud", text("other")), R::AudMismatch, 1),
        (
            |s| {
                s.segments
                    .set("aud", Some(Val::Arr(vec![SecretString::new("other")])))
            },
            R::AudMismatch,
            1,
        ),
        (
            |s| s.segments.set("exp", Some(Val::Int(NOW))),
            R::Expired,
            1,
        ),
        (
            |s| s.segments.set("exp", Some(Val::Int(NOW - 1))),
            R::Expired,
            1,
        ),
        // SIGN-16: 未来の `nbf` と整数でない `nbf` は拒む（許容 0）。
        (
            |s| s.segments.set("nbf", Some(Val::Int(NOW + 1))),
            R::NotYetValid,
            1,
        ),
        (|s| s.segments.set("nbf", text("1")), R::Malformed, 1),
        // `exp` と `nbf` がともに不正なら `exp` を先に返す。
        (
            |s| {
                s.segments.set("exp", Some(Val::Int(NOW)));
                s.segments.set("nbf", Some(Val::Int(NOW + 1)));
            },
            R::Expired,
            1,
        ),
        // 種別は ID トークンに固定する（`sid` は必須、`scope` は禁止）。
        (|s| s.segments.set("sid", None), R::MissingClaim, 1),
        (
            |s| s.segments.set("scope", text("openid")),
            R::ForbiddenClaim,
            1,
        ),
    ];
    for (case, (change, expected, signed)) in cases.iter().enumerate() {
        let mut s = setup();
        change(&mut s);
        let rig = s.build().unwrap();
        assert_eq!(verify(&rig).unwrap_err(), *expected, "{case}");
        assert_eq!(rig.signed.lock().unwrap().len(), *signed, "{case}");
    }
}

// SIGN-16: `nbf` は現在以前なら通す。
#[test]
fn a_not_before_up_to_now_is_accepted() {
    for nbf in [NOW, NOW - 1] {
        let mut s = setup();
        s.segments.set("nbf", Some(Val::Int(nbf)));
        assert!(verify(&s.build().unwrap()).is_ok(), "{nbf}");
    }
}

fn strs(values: &[&str]) -> Option<Val> {
    Some(Val::Arr(
        values.iter().map(|v| SecretString::new(*v)).collect(),
    ))
}

// OIDC Core 3.1.3.7: 他の `aud` と、`client_id` でない `azp` を持つ ID トークンは拒む。
#[test]
fn untrusted_audiences_and_authorized_parties_are_rejected() {
    let cases: [(Option<Val>, Option<Val>, bool); 10] = [
        (strs(&[AUD]), None, true),
        (text(AUD), text(AUD), true),
        (strs(&[AUD, AUD]), text(AUD), true),
        (strs(&[AUD, AUD]), None, false),
        (strs(&[AUD, "other"]), None, false),
        (strs(&[AUD, "other"]), text(AUD), false),
        (strs(&["other", AUD]), text("other"), false),
        (text(AUD), text("other"), false),
        (text(AUD), Some(Val::Int(1)), false),
        (strs(&[]), text(AUD), false),
    ];
    for (case, (aud, azp, accepted)) in cases.into_iter().enumerate() {
        let mut s = setup();
        s.segments.set("aud", aud);
        s.segments.set("azp", azp);
        let got = verify(&s.build().unwrap());
        let expected = (!accepted).then_some(Rejection::AudMismatch);
        assert_eq!(got.err(), expected, "{case}");
    }
}

#[test]
fn a_token_without_three_parts_is_not_decoded() {
    for case in 0..3 {
        let rig = setup().build().unwrap();
        let t = &rig.token;
        let header = t.header.expose();
        let token = SecretString::new(match case {
            0 => t.signing_input.expose().to_owned(),
            1 => format!("{}.{header}", t.compact.expose()),
            _ => format!("{header}..{}", t.signature.expose()),
        });
        let got = verify_as(&rig, token.expose(), ISS, AUD);
        assert_eq!(got.unwrap_err(), Rejection::Malformed, "{case}");
        assert!(rig.decoded.lock().unwrap().is_empty());
    }
}

// SIGN-47: 古くなった JWKS の鍵は使わない。
#[test]
fn keys_older_than_max_stale_are_not_used() {
    let rig = setup().build().unwrap();
    rig.clock.advance(MAX_STALE);
    verify(&rig).unwrap();
    rig.clock.advance(Duration::from_secs(1));
    assert_eq!(verify(&rig).unwrap_err(), Rejection::UnknownKid);
}

#[test]
fn an_unknown_time_is_treated_as_expired() {
    let rig = setup().build().unwrap();
    *rig.clock.unix.lock().unwrap() = None;
    assert_eq!(verify(&rig).unwrap_err(), Rejection::Expired);
    assert_eq!(rig.signed.lock().unwrap().len(), 1);
}

// SIGN-45: 知らない `kid` だけが、周期を待たない取り直しを促す。
#[test]
fn only_an_unknown_kid_prompts_a_refetch() {
    for (kid, signature_accepts, fetches) in [("k2", true, 2), ("k1", false, 1), ("k1", true, 1)] {
        let mut s = setup();
        s.segments.kid = Some(kid.to_owned());
        s.signature_accepts = signature_accepts;
        let mut rig = s.build().unwrap();
        let _ = verify(&rig);
        rig.clock.advance(FLOOR);
        rig.poll_refresh();
        assert_eq!(rig.fetches(), fetches, "{kid} {signature_accepts}");
    }
}

// OCL-59: 作成時と違う期待値は、どの口も呼ばずに拒む。
#[test]
fn different_expectations_are_rejected_before_any_port() {
    let cases = [
        ("https://other.example", AUD, Rejection::IssMismatch),
        (ISS, "other", Rejection::AudMismatch),
    ];
    for (iss, aud, expected) in cases {
        let rig = setup().build().unwrap();
        let got = verify_as(&rig, rig.token.compact.expose(), iss, aud);
        assert_eq!(got.unwrap_err(), expected);
        assert!(rig.decoded.lock().unwrap().is_empty());
        assert!(rig.signed.lock().unwrap().is_empty());
    }
}

#[test]
fn debug_output_shows_no_values() {
    let rig = setup().build().unwrap();
    assert_eq!(format!("{:?}", rig.verifier), "IdTokenVerifier(<redacted>)");
}

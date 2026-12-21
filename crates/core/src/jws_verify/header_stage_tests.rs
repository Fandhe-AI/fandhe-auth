//! ヘッダの段の単体の試験（SIGN-5・SIGN-6。TASK-353 の 3/8。〔モック〕）。ACPT-7 により、通っても SIGN-5 を満たしたことにはならない。
//! 署名の部の検査は後続（#504）なので、この段は署名の部の中身を見ない。

use super::*;
use crate::dpop::base64url;

fn list() -> AlgAllowlist {
    VerifierConfig::new(
        VerifyIssuer::new("https://issuer.example").unwrap(),
        VerifyAudience::new("svc-a").unwrap(),
        TokenKind::Id,
        SigningAlg::Es256,
    )
    .allowlist()
}

fn tok(header: &str) -> String {
    format!("{}.e30.", base64url::encode(header.as_bytes()))
}

fn check(header: &str) -> Result<SigningAlg, VerifyRejection> {
    list().check_compact(&tok(header))
}

#[test]
fn h1_malformed_shapes() {
    let a = base64url::encode(b"{\"alg\":\"ES256\"}");
    for t in [
        format!("{a}.e30"),
        format!("{a}.e30.x.y"),
        ".e30.sig".to_owned(),
        "a+b/.e30.sig".to_owned(),
        format!("{a}=.e30.sig"),
        tok("not json"),
        tok("[\"ES256\"]"),
        tok("\"ES256\""),
        tok("{\"alg\":\"ES256\",\"alg\":\"none\"}"),
        String::new(),
    ] {
        assert_eq!(list().check_compact(&t), Err(VerifyRejection::Malformed));
    }
}

#[test]
fn h2_missing_or_non_string_alg() {
    for h in [
        "{}",
        "{\"alg\":null}",
        "{\"alg\":[\"ES256\"]}",
        "{\"alg\":{\"a\":1}}",
        "{\"alg\":1}",
        "{\"x\":{\"alg\":\"ES256\"}}",
    ] {
        assert_eq!(check(h), Err(VerifyRejection::AlgNotAllowed), "{h}");
    }
}

#[test]
fn h3_other_spellings_rejected_regardless_of_layout() {
    for h in [
        " { \"typ\" : \"x\" , \"alg\" : \"none\" } ",
        "{\"alg\":\"\\u006eone\"}",
        "{\"alg\":\"HS256\"}",
        "{\"alg\":\"es256\"}",
        "{\"alg\":\"ES256 \"}",
    ] {
        assert_eq!(check(h), Err(VerifyRejection::AlgNotAllowed), "{h}");
    }
}

#[test]
fn h4_registered_spelling_passes_and_escape_is_decoded_first() {
    // 採否は人の確認待ち（dpop の D4・D5 と同じく、解いてから比べる）。
    assert_eq!(check("{\"alg\":\"ES256\"}"), Ok(SigningAlg::Es256));
    assert_eq!(check("{\"alg\":\"\\u0045S256\"}"), Ok(SigningAlg::Es256));
}

#[test]
fn h5_signature_part_is_not_inspected() {
    let h = base64url::encode(b"{\"alg\":\"ES256\"}");
    for sig in ["", "!!!", "AAAA"] {
        assert_eq!(
            list().check_compact(&format!("{h}.e30.{sig}")),
            Ok(SigningAlg::Es256)
        );
    }
}

#[test]
fn h6_rejection_does_not_carry_input() {
    let r = check("{\"alg\":\"leak-marker\"}").unwrap_err();
    assert_eq!(format!("{r:?}"), "AlgNotAllowed");
    assert!(!r.reason().contains("leak-marker"));
    let m = list().check_compact("leak-marker").unwrap_err();
    assert_eq!(format!("{m:?}"), "Malformed");
    assert_eq!(m.reason(), "malformed");
}

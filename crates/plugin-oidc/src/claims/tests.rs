//! `iss` の照合の試験（`PLG-9` の (1)(2)）。`VerifiedSignature` は本物の署名と検証を通して得る。
//! 失敗の文言にはケースの番号だけを出し、トークン・ペイロードを出さない（`SECR-23`）。

use fandhe_auth_core::external_assertion::AssertionIssuer;
use fandhe_auth_core::external_login::{ConnectionId, PluginError};

use super::{IssuerVerified, verify_id_token_issuer};
use crate::id_token::ConnectionIssuer;
use crate::signature::tests::verified_for_test;

const ISS: &str = "https://idp.example.com";

fn expected(conn: &str, iss: &str) -> ConnectionIssuer {
    ConnectionIssuer::new(
        ConnectionId::new(conn).unwrap(),
        AssertionIssuer::new(iss).unwrap(),
    )
}

fn check(payload: &str) -> Result<IssuerVerified, PluginError> {
    verify_id_token_issuer(
        verified_for_test("conn-a", payload),
        &expected("conn-a", ISS),
    )
}

fn check_iss(iss: &str) -> Result<IssuerVerified, PluginError> {
    check(&format!("{{\"iss\":\"{iss}\",\"sub\":\"u\"}}"))
}

#[test]
fn plg_9_exact_issuer_is_accepted() {
    for n in 0..100 {
        let r = check(&format!("{{\"sub\":\"user-{n}\",\"iss\":\"{ISS}\"}}"));
        let v = r.unwrap_or_else(|_| panic!("case {n} rejected"));
        assert_eq!(v.issuer().as_str(), ISS);
        assert!(v.signature().payload().expose().contains(ISS));
    }
    // エスケープは解いた後の値で比べる。
    assert!(check_iss("https:\\/\\/idp.example.com").is_ok());
    assert!(check_iss("https://idp.\\u0065xample.com").is_ok());
}

#[test]
fn plg_9_mismatching_issuer_is_rejected() {
    let cases = [
        "https://idp.example.com/",
        "https://idp.example.com//",
        "HTTPS://idp.example.com",
        "https://IDP.example.com",
        "https://idp.example.com/Path",
        "https://other.example.com",
        "https://idp.example.co",
        "https://idp.example.comm",
        "https://idp.example.com.evil.test",
        "evil.https://idp.example.com",
        " https://idp.example.com",
        "https://idp.example.com ",
        "https://idp.example.com\\n",
        "https://idp.example.com\\u0000",
        "http://idp.example.com",
        "https://idp.example.com:443",
        "https://idp.example.com.",
        "https://idp.examp1e.com",
        "https://idp.exаmple.com",
        "",
    ];
    for (n, c) in cases.iter().enumerate() {
        let e = check_iss(c).err();
        assert_eq!(e, Some(PluginError::Issuer), "case {n}");
    }
    for n in 0..100 {
        for variant in [
            format!("{ISS}/{n}"),
            format!("https://IDP{n}.example.com"),
            format!("https://idp{n}.other.test"),
        ] {
            assert_eq!(
                check_iss(&variant).err(),
                Some(PluginError::Issuer),
                "variant {n}"
            );
        }
    }
}

#[test]
fn plg_9_missing_or_mistyped_issuer_is_rejected() {
    let cases = [
        "{\"sub\":\"u\"}",
        "{\"iss\":null}",
        "{\"iss\":1}",
        "{\"iss\":true}",
        "{\"iss\":[\"https://idp.example.com\"]}",
        "{\"iss\":[]}",
        "{\"iss\":{}}",
        "{\"iss\":{\"iss\":\"https://idp.example.com\"}}",
        "{\"nested\":{\"iss\":\"https://idp.example.com\"}}",
        "{\"ISS\":\"https://idp.example.com\"}",
        "{\"issuer\":\"https://idp.example.com\"}",
    ];
    for (n, c) in cases.iter().enumerate() {
        assert_eq!(check(c).err(), Some(PluginError::Issuer), "case {n}");
    }
}

#[test]
fn plg_9_malformed_payload_is_invalid_response() {
    let cases = [
        "[]",
        "\"https://idp.example.com\"",
        "null",
        "{\"iss\":\"https://idp.example.com\"",
        "{\"iss\":\"https://idp.example.com\"} x",
        "{\"iss\":\"https://idp.example.com\",\"iss\":\"https://idp.example.com\"}",
        "{\"iss\":\"https://evil.test\",\"iss\":\"https://idp.example.com\"}",
        "{\"iss\":\"https://idp.example.com\",\"iss\":\"https://evil.test\"}",
        "{\"iss\":\"https://idp.example.com\",\"\\u0069ss\":\"https://evil.test\"}",
    ];
    for (n, c) in cases.iter().enumerate() {
        assert_eq!(
            check(c).err(),
            Some(PluginError::InvalidResponse),
            "case {n}"
        );
    }
}

#[test]
fn plg_9_connection_mismatch_is_rejected() {
    let v = verified_for_test("conn-a", &format!("{{\"iss\":\"{ISS}\"}}"));
    let r = verify_id_token_issuer(v, &expected("conn-b", ISS));
    assert_eq!(r.err(), Some(PluginError::Issuer));
}

#[test]
fn plg_9_outputs_never_show_issuer_or_subject() {
    let payload = "{\"iss\":\"https://idp.example.com\",\"sub\":\"MARK-sub\"}";
    let v = check(payload).unwrap();
    assert_eq!(format!("{v:?}"), "IssuerVerified(<redacted>)");
    let e = expected("conn-a", "https://MARK-iss.example");
    assert!(!format!("{e:?}").contains("MARK"));
    let bad = "{\"iss\":\"https://MARK-iss.example\",\"sub\":\"MARK-sub\"}";
    let err = check(bad).unwrap_err();
    assert!(!format!("{err:?}{err}").contains("MARK"));
}

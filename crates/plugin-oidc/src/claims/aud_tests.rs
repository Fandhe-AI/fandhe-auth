//! `aud` の照合の試験（`PLG-9` の (3)(4)）。失敗の文言にはケースの番号だけを出し、値を出さない（`SECR-23`）。
//! 複数の `aud` での `azp` の拒否（`PLG-9` の (5)）は 6/10（`TASK-731`）で足す。この段の通過は受理ではない。

use fandhe_auth_core::external_assertion::AssertionIssuer;
use fandhe_auth_core::external_login::{ConnectionId, PluginError};

use super::{AudienceVerified, verify_id_token_audience, verify_id_token_issuer};
use crate::id_token::{ConnectionClientId, ConnectionIssuer};
use crate::signature::verified_for_test;

const ISS: &str = "https://idp.example.com";

fn client(conn: &str) -> ConnectionClientId {
    ConnectionClientId::new(ConnectionId::new(conn).unwrap(), "client-a").unwrap()
}

fn run(
    conn: &str,
    payload: &str,
    exp: &ConnectionClientId,
) -> Result<AudienceVerified, PluginError> {
    let issuer = ConnectionIssuer::new(
        ConnectionId::new(conn).unwrap(),
        AssertionIssuer::new(ISS).unwrap(),
    );
    let v = verify_id_token_issuer(verified_for_test(conn, payload), &issuer).unwrap();
    verify_id_token_audience(v, exp)
}

fn check(aud_json: &str) -> Result<AudienceVerified, PluginError> {
    run(
        "conn-a",
        &format!("{{\"iss\":\"{ISS}\",\"aud\":{aud_json},\"sub\":\"u\"}}"),
        &client("conn-a"),
    )
}

#[test]
fn plg_9_single_audience_is_accepted() {
    for n in 0..100 {
        let payload = format!("{{\"sub\":\"user-{n}\",\"aud\":\"client-a\",\"iss\":\"{ISS}\"}}");
        let v = run("conn-a", &payload, &client("conn-a")).unwrap_or_else(|_| panic!("case {n}"));
        assert_eq!(v.audiences(), ["client-a"], "case {n}");
        assert!(!v.has_multiple_audiences(), "case {n}");
        assert_eq!(v.issuer_verified().issuer().as_str(), ISS);
    }
    assert!(check("\"\\u0063lient-a\"").is_ok());
}

#[test]
fn plg_9_array_containing_client_id_is_accepted() {
    for n in 0..100 {
        let others = format!("\"other-{n}\",\"x\"");
        for aud in [
            format!("[\"client-a\",{others}]"),
            format!("[\"other-{n}\",\"client-a\",\"x\"]"),
            format!("[{others},\"client-a\"]"),
        ] {
            let v = check(&aud).unwrap_or_else(|_| panic!("case {n}"));
            assert!(v.has_multiple_audiences(), "case {n}");
            assert_eq!(v.audiences().len(), 3, "case {n}");
        }
    }
    let single = check("[\"client-a\"]").unwrap();
    assert!(!single.has_multiple_audiences());
    let dup = check("[\"client-a\",\"client-a\"]").unwrap();
    assert!(dup.has_multiple_audiences());
    assert_eq!(dup.audiences().len(), 2);
}

#[test]
fn plg_9_mismatching_audience_is_rejected() {
    let cases = [
        "\"client-b\"",
        "\"CLIENT-A\"",
        "\" client-a\"",
        "\"client-a \"",
        "\"client-a1\"",
        "\"xclient-a\"",
        "\"client-\"",
        "\"clіent-a\"",
        "\"client-a\\n\"",
        "\"client-a\\u0000\"",
        "\"\"",
        "[\"client-b\",\"client-c\"]",
        "[\"client-a1\",\"CLIENT-A\"]",
    ];
    for (n, c) in cases.iter().enumerate() {
        assert_eq!(check(c).err(), Some(PluginError::Claim), "case {n}");
    }
    for n in 0..100 {
        for aud in [
            format!("\"client-a{n}\""),
            format!("\"x{n}client-a\""),
            format!("[\"client-{n}\",\"other\"]"),
        ] {
            assert_eq!(check(&aud).err(), Some(PluginError::Claim), "variant {n}");
        }
    }
}

#[test]
fn plg_9_missing_or_mistyped_audience_is_rejected() {
    let aud_cases = [
        "null",
        "1",
        "true",
        "{}",
        "{\"aud\":\"client-a\"}",
        "[]",
        "[\"client-a\",1]",
        "[\"client-a\",null]",
        "[[\"client-a\"]]",
        "[{\"aud\":\"client-a\"}]",
        "[\"client-a\",\"\"]",
    ];
    for (n, c) in aud_cases.iter().enumerate() {
        assert_eq!(check(c).err(), Some(PluginError::Claim), "case {n}");
    }
    let payload_cases = [
        format!("{{\"iss\":\"{ISS}\"}}"),
        format!("{{\"iss\":\"{ISS}\",\"nested\":{{\"aud\":\"client-a\"}}}}"),
        format!("{{\"iss\":\"{ISS}\",\"AUD\":\"client-a\"}}"),
        format!("{{\"iss\":\"{ISS}\",\"audience\":\"client-a\"}}"),
    ];
    for (n, p) in payload_cases.iter().enumerate() {
        assert_eq!(
            run("conn-a", p, &client("conn-a")).err(),
            Some(PluginError::Claim),
            "payload {n}"
        );
    }
}

#[test]
fn plg_9_connection_mismatch_is_rejected() {
    let payload = format!("{{\"iss\":\"{ISS}\",\"aud\":\"client-a\"}}");
    let r = run("conn-a", &payload, &client("conn-b"));
    assert_eq!(r.err(), Some(PluginError::Claim));
}

#[test]
fn plg_9_aud_outputs_never_show_values() {
    let exp = ConnectionClientId::new(ConnectionId::new("conn-a").unwrap(), "MARK-client").unwrap();
    let payload = format!(
        "{{\"iss\":\"{ISS}\",\"aud\":[\"MARK-client\",\"MARK-other\"],\"sub\":\"MARK-sub\"}}"
    );
    let v = run("conn-a", &payload, &exp).unwrap();
    assert_eq!(format!("{v:?}"), "AudienceVerified(<redacted>)");
    assert!(!format!("{exp:?}").contains("MARK"));
    let bad = format!("{{\"iss\":\"{ISS}\",\"aud\":\"MARK-aud\",\"sub\":\"MARK-sub\"}}");
    let err = run("conn-a", &bad, &exp).unwrap_err();
    assert!(!format!("{err:?}{err}").contains("MARK"));
}

// 複数の `aud` で `azp` が無いものはこの段では通る。拒否は 6/10（`TASK-731`）。(5) の受理には数えない。
#[test]
fn multiple_audiences_are_flagged_for_azp_check() {
    assert!(
        check("[\"client-a\",\"other\"]")
            .unwrap()
            .has_multiple_audiences()
    );
}

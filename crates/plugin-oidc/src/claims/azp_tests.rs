//! `azp` の照合の試験（`PLG-9` の (5)）。失敗の文言にはケースの番号だけを出し、値を出さない（`SECR-23`）。
//! 通っても受理ではない。本体の照合は `TASK-743`。

use fandhe_auth_core::external_assertion::AssertionIssuer;
use fandhe_auth_core::external_login::{ConnectionId, PluginError};

use super::{
    AudienceVerified, AuthorizedPartyVerified, IssuerVerified, audience_verified_for_test,
    verify_id_token_audience, verify_id_token_authorized_party, verify_id_token_issuer,
};
use crate::id_token::{ConnectionClientId, ConnectionIssuer};
use crate::signature::verified_for_test;

const ISS: &str = "https://idp.example.com";

fn client(conn: &str, id: &str) -> ConnectionClientId {
    ConnectionClientId::new(ConnectionId::new(conn).unwrap(), id).unwrap()
}

fn run_with(
    payload: &str,
    aud_exp: &ConnectionClientId,
    azp_exp: &ConnectionClientId,
) -> Result<AuthorizedPartyVerified, PluginError> {
    let issuer = ConnectionIssuer::new(
        ConnectionId::new("conn-a").unwrap(),
        AssertionIssuer::new(ISS).unwrap(),
    );
    let v = verify_id_token_issuer(verified_for_test("conn-a", payload), &issuer).unwrap();
    let v = verify_id_token_audience(v, aud_exp).unwrap();
    verify_id_token_authorized_party(v, azp_exp)
}

fn check(aud: &str, azp: Option<&str>) -> Result<AuthorizedPartyVerified, PluginError> {
    let azp = azp.map_or(String::new(), |a| format!(",\"azp\":{a}"));
    let c = client("conn-a", "client-a");
    run_with(
        &format!("{{\"iss\":\"{ISS}\",\"aud\":{aud}{azp},\"sub\":\"u\"}}"),
        &c,
        &c,
    )
}

#[test]
fn plg_9_5_matching_azp_is_accepted() {
    for n in 0..100 {
        for aud in [
            format!("[\"client-a\",\"other-{n}\"]"),
            format!("[\"other-{n}\",\"client-a\",\"x\"]"),
            format!("[\"x\",\"other-{n}\",\"client-a\"]"),
            "\"client-a\"".to_string(),
        ] {
            let v = check(&aud, Some("\"client-a\"")).unwrap_or_else(|_| panic!("case {n}"));
            assert!(!v.audience_verified().audiences().is_empty(), "case {n}");
        }
        assert!(check("\"client-a\"", None).is_ok(), "case {n}");
    }
    assert!(check("[\"client-a\",\"o\"]", Some("\"\\u0063lient-a\"")).is_ok());
}

#[test]
fn plg_9_5_missing_azp_with_multiple_audiences_is_rejected() {
    for n in 0..100 {
        for aud in [
            format!("[\"client-a\",\"other-{n}\"]"),
            format!("[\"other-{n}\",\"client-a\"]"),
            "[\"client-a\",\"client-a\"]".to_string(),
        ] {
            assert_eq!(
                check(&aud, None).err(),
                Some(PluginError::Claim),
                "case {n}"
            );
        }
    }
}

#[test]
fn plg_9_5_mismatching_azp_is_rejected() {
    let cases = [
        "\"other\"",
        "\"CLIENT-A\"",
        "\" client-a\"",
        "\"client-a \"",
        "\"client-a1\"",
        "\"xclient-a\"",
        "\"clіent-a\"",
        "\"client-a\\n\"",
        "\"client-a\\u0000\"",
        "\"\"",
    ];
    for (n, c) in cases.iter().enumerate() {
        // 複数の aud は PLG-9 (5)。単一の aud は〔提案〕の規則。
        for aud in ["[\"client-a\",\"other\"]", "\"client-a\""] {
            assert_eq!(
                check(aud, Some(c)).err(),
                Some(PluginError::Claim),
                "case {n}"
            );
        }
    }
    for n in 0..100 {
        let a = format!("\"other-{n}\"");
        assert_eq!(
            check(&format!("[\"client-a\",{a}]"), Some(&a)).err(),
            Some(PluginError::Claim),
            "variant {n}"
        );
    }
}

#[test]
fn plg_9_5_mistyped_azp_is_rejected() {
    for (n, c) in [
        "null",
        "1",
        "true",
        "[]",
        "[\"client-a\"]",
        "{}",
        "{\"azp\":\"client-a\"}",
    ]
    .iter()
    .enumerate()
    {
        for aud in ["[\"client-a\",\"other\"]", "\"client-a\""] {
            assert_eq!(
                check(aud, Some(c)).err(),
                Some(PluginError::Claim),
                "case {n}"
            );
        }
    }
}

#[test]
fn plg_9_5_nested_or_renamed_azp_is_not_read() {
    let c = client("conn-a", "client-a");
    for (n, extra) in [
        "\"nested\":{\"azp\":\"client-a\"}",
        "\"AZP\":\"client-a\"",
        "\"azp2\":\"client-a\"",
    ]
    .iter()
    .enumerate()
    {
        let multi = format!("{{\"iss\":\"{ISS}\",\"aud\":[\"client-a\",\"o\"],{extra}}}");
        assert_eq!(
            run_with(&multi, &c, &c).err(),
            Some(PluginError::Claim),
            "multi {n}"
        );
        let single = format!("{{\"iss\":\"{ISS}\",\"aud\":\"client-a\",{extra}}}");
        assert!(run_with(&single, &c, &c).is_ok(), "single {n}");
    }
}

#[test]
fn plg_9_5_duplicate_azp_key_is_invalid_response() {
    let p = format!(
        "{{\"iss\":\"{ISS}\",\"aud\":\"client-a\",\"azp\":\"client-a\",\"azp\":\"client-a\"}}"
    );
    // 前段（iss）が先に重複キーを拒否する。
    let issuer = ConnectionIssuer::new(
        ConnectionId::new("conn-a").unwrap(),
        AssertionIssuer::new(ISS).unwrap(),
    );
    let r = verify_id_token_issuer(verified_for_test("conn-a", &p), &issuer);
    assert_eq!(r.err(), Some(PluginError::InvalidResponse));
}

#[test]
fn plg_9_5_duplicate_azp_is_rejected_by_azp_check_itself() {
    // 前段を通さず azp 照合を直接呼ぶ。重複 azp は InvalidResponse。
    let p = format!(
        "{{\"iss\":\"{ISS}\",\"aud\":\"client-a\",\"azp\":\"client-a\",\"azp\":\"client-b\"}}"
    );
    let v = direct_input(&p);
    let r = verify_id_token_authorized_party(v, &client("conn-a", "client-a"));
    assert_eq!(r.err(), Some(PluginError::InvalidResponse));
}

fn direct_input(payload: &str) -> AudienceVerified {
    audience_verified_for_test(
        IssuerVerified {
            signature: verified_for_test("conn-a", payload),
            issuer: AssertionIssuer::new(ISS).unwrap(),
        },
        vec!["client-a".to_string()],
    )
}

#[test]
fn plg_9_5_escaped_azp_key_is_decoded_for_duplicate_and_lookup() {
    let c = client("conn-a", "client-a");
    // エスケープ付きと素の azp の併存は重複（InvalidResponse）。
    let dup = format!(
        "{{\"iss\":\"{ISS}\",\"aud\":\"client-a\",\"\\u0061zp\":\"client-a\",\"azp\":\"client-a\"}}"
    );
    let r = verify_id_token_authorized_party(direct_input(&dup), &c);
    assert_eq!(r.err(), Some(PluginError::InvalidResponse));
    // エスケープ付き単独でも azp として扱う（不一致は拒否、一致は通る）。
    let bad = format!("{{\"iss\":\"{ISS}\",\"aud\":\"client-a\",\"\\u0061zp\":\"client-b\"}}");
    let r = verify_id_token_authorized_party(direct_input(&bad), &c);
    assert_eq!(r.err(), Some(PluginError::Claim));
    let ok = format!("{{\"iss\":\"{ISS}\",\"aud\":\"client-a\",\"\\u0061zp\":\"client-a\"}}");
    assert!(verify_id_token_authorized_party(direct_input(&ok), &c).is_ok());
}

#[test]
fn plg_9_5_expectation_mismatch_is_rejected() {
    let aud = client("conn-a", "client-a");
    let p = format!("{{\"iss\":\"{ISS}\",\"aud\":\"client-a\",\"azp\":\"client-b\"}}");
    // aud の照合と違う client_id の azp は通さない。
    assert_eq!(
        run_with(&p, &aud, &client("conn-a", "client-b")).err(),
        Some(PluginError::Claim)
    );
    // 接続 ID が違うものも拒否する。
    let p = format!("{{\"iss\":\"{ISS}\",\"aud\":\"client-a\"}}");
    assert_eq!(
        run_with(&p, &aud, &client("conn-b", "client-a")).err(),
        Some(PluginError::Claim)
    );
}

#[test]
fn plg_9_5_outputs_never_show_values() {
    let c = client("conn-a", "MARK-client");
    let ok = format!(
        "{{\"iss\":\"{ISS}\",\"aud\":[\"MARK-client\",\"MARK-o\"],\"azp\":\"MARK-client\",\"sub\":\"MARK-sub\"}}"
    );
    let v = run_with(&ok, &c, &c).unwrap();
    assert_eq!(format!("{v:?}"), "AuthorizedPartyVerified(<redacted>)");
    let bad =
        format!("{{\"iss\":\"{ISS}\",\"aud\":[\"MARK-client\",\"MARK-o\"],\"azp\":\"MARK-azp\"}}");
    let err = run_with(&bad, &c, &c).unwrap_err();
    assert!(!format!("{err:?}{err}").contains("MARK"));
}

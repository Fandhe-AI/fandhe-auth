//! Logout Token の組み立ての試験（`RVPG-7`。〔モック〕）。通っても確定にしない（ACPT-7）。

use super::*;
use crate::dpop::json_shape::top_level_members;

fn parts() -> LogoutTokenClaimParts<'static> {
    LogoutTokenClaimParts {
        iss: "https://issuer.example",
        sub: "user-1",
        aud: "client-a",
        iat: 1_700_000_000,
        exp: 1_700_000_120,
        jti: "jti-1",
        sid: "sid-1",
    }
}

fn names(json: &str) -> Vec<String> {
    let mut v: Vec<String> = top_level_members(json)
        .expect("single object")
        .into_iter()
        .map(|m| m.key)
        .collect();
    v.sort();
    v
}

#[test]
fn builds_with_valid_parts() {
    assert!(LogoutTokenClaims::new(parts()).is_ok());
}

#[test]
fn empty_string_fields_are_rejected() {
    let cases: [fn(&mut LogoutTokenClaimParts<'static>); 5] = [
        |p| p.iss = "",
        |p| p.sub = "",
        |p| p.aud = "",
        |p| p.jti = "",
        |p| p.sid = "",
    ];
    for f in cases {
        let mut p = parts();
        f(&mut p);
        assert_eq!(LogoutTokenClaims::new(p).err(), Some(LogoutTokenBuildError));
    }
}

#[test]
fn exp_not_after_iat_is_rejected() {
    for exp in [1_700_000_000, 1_699_999_999] {
        let mut p = parts();
        p.exp = exp;
        assert!(LogoutTokenClaims::new(p).is_err());
    }
}

#[test]
fn payload_has_exactly_the_eight_members() {
    let json = LogoutTokenClaims::new(parts()).unwrap().to_json_payload();
    assert_eq!(
        names(json.expose()),
        ["aud", "events", "exp", "iat", "iss", "jti", "sid", "sub"]
    );
}

#[test]
fn events_has_the_backchannel_event_with_empty_object() {
    let json = LogoutTokenClaims::new(parts()).unwrap().to_json_payload();
    let members = top_level_members(json.expose()).unwrap();
    let events = members.iter().find(|m| m.key == "events").unwrap();
    assert_eq!(
        events.raw,
        "{\"http://schemas.openid.net/event/backchannel-logout\":{}}"
    );
}

#[test]
fn hostile_values_are_escaped_and_add_no_members() {
    let mut p = parts();
    p.sid = "a\",\"nonce\":\"x\\\n\u{1}";
    p.sub = "\"}";
    let json = LogoutTokenClaims::new(p).unwrap().to_json_payload();
    assert_eq!(
        names(json.expose()),
        ["aud", "events", "exp", "iat", "iss", "jti", "sid", "sub"]
    );
}

#[test]
fn debug_does_not_show_values() {
    let c = LogoutTokenClaims::new(parts()).unwrap();
    let shown = format!("{c:?}");
    assert!(!shown.contains("user-1") && !shown.contains("sid-1"));
}

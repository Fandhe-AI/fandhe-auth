//! Logout Token の組み立ての試験（`RVPG-7`。〔モック〕）。通っても確定にしない（ACPT-7）。

use super::*;
use crate::dpop::json_shape::top_level_members;
use crate::purity_frame::{Generated, config, same_output};
use proptest::prelude::*;

const NOW_MS: i64 = 1_700_000_000_000;

/// 合成の期限の長さ。要求値でも既定値でもない。
fn lifetime(secs: u32) -> LogoutTokenLifetime {
    LogoutTokenLifetime::from_secs(secs).expect("non zero")
}

fn payload_of(claims: &LogoutTokenClaims, now_ms: i64) -> SecretString {
    claims
        .to_json_payload(now_ms, lifetime(120))
        .expect("payload")
}

fn times(json: &str) -> (i128, i128) {
    let members = top_level_members(json).expect("single object");
    let read = |name: &str| -> i128 {
        let m = members.iter().find(|m| m.key == name).expect("member");
        m.raw.parse().expect("integer")
    };
    (read("iat"), read("exp"))
}

fn parts() -> LogoutTokenClaimParts<'static> {
    LogoutTokenClaimParts {
        iss: "https://issuer.example",
        sub: "user-1",
        aud: "client-a",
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
fn zero_lifetime_and_negative_time_are_rejected() {
    assert!(LogoutTokenLifetime::from_secs(0).is_err());
    let claims = LogoutTokenClaims::new(parts()).unwrap();
    for now_ms in [-1, i64::MIN] {
        assert!(claims.to_json_payload(now_ms, lifetime(120)).is_err());
    }
}

/// `RVPG-9`: `iat` は送出の時刻の秒（切り捨て）、`exp` はそこから渡した長さだけ後。
#[test]
fn iat_is_floor_of_send_time_and_exp_adds_lifetime() {
    let claims = LogoutTokenClaims::new(parts()).unwrap();
    for now_ms in [NOW_MS, NOW_MS + 999] {
        let (iat, exp) = times(payload_of(&claims, now_ms).expose());
        assert_eq!((iat, exp), (1_700_000_000, 1_700_000_120));
    }
}

#[test]
fn extreme_times_do_not_panic() {
    let claims = LogoutTokenClaims::new(parts()).unwrap();
    for now_ms in [0, i64::MAX] {
        assert!(claims.to_json_payload(now_ms, lifetime(u32::MAX)).is_ok());
    }
}

proptest! {
    #![proptest_config(config())]

    /// `DPOL-3`・`RVPG-9`: 時刻は引数だけで決まり、作った時点で期限切れにならない。
    #[test]
    fn dpol3_send_times_depend_only_on_arguments(
        g in (0i64.., 1u32..).prop_map(Generated)
    ) {
        let (now_ms, secs) = g.0;
        let claims = LogoutTokenClaims::new(parts()).unwrap();
        let run = || {
            claims
                .to_json_payload(now_ms, lifetime(secs))
                .map(|p| p.expose().to_owned())
        };
        prop_assert!(same_output(run), "payload differs between runs");
        let Ok(json) = run() else {
            return Err(TestCaseError::fail("payload rejected"));
        };
        let (iat, exp) = times(&json);
        let now = i128::from(now_ms);
        prop_assert!(iat * 1000 <= now, "iat is after send time");
        prop_assert!(now < exp * 1000, "already expired");
        prop_assert!(exp - iat == i128::from(secs), "lifetime differs");
    }
}

#[test]
fn payload_has_exactly_the_eight_members() {
    let json = payload_of(&LogoutTokenClaims::new(parts()).unwrap(), NOW_MS);
    assert_eq!(
        names(json.expose()),
        ["aud", "events", "exp", "iat", "iss", "jti", "sid", "sub"]
    );
}

#[test]
fn events_has_the_backchannel_event_with_empty_object() {
    let json = payload_of(&LogoutTokenClaims::new(parts()).unwrap(), NOW_MS);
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
    let json = payload_of(&LogoutTokenClaims::new(p).unwrap(), NOW_MS);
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

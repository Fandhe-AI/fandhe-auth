//! `iat`・`nbf` の検証の試験（`PLG-10`）。失敗の文言にはケースの番号だけを出し、値を出さない（`SECR-23`）。
//! 通っても受理ではない。本体の照合は `TASK-743`。

use fandhe_auth_core::external_assertion::AssertionIssuer;
use fandhe_auth_core::external_login::{ConnectionId, PluginError};

use super::{
    ExpiryVerified, IssuedAtVerified, verify_id_token_audience, verify_id_token_authorized_party,
    verify_id_token_expiry, verify_id_token_issued_at, verify_id_token_issuer,
};
use crate::id_token::{ClockSkewTolerance, ConnectionClientId, ConnectionIssuer};
use crate::signature::verified_for_test;

const ISS: &str = "https://idp.example.com";

fn chain(payload: &str) -> Result<ExpiryVerified, PluginError> {
    let issuer = ConnectionIssuer::new(
        ConnectionId::new("conn-a").unwrap(),
        AssertionIssuer::new(ISS).unwrap(),
    );
    let c = ConnectionClientId::new(ConnectionId::new("conn-a").unwrap(), "client-a").unwrap();
    let v = verify_id_token_issuer(verified_for_test("conn-a", payload), &issuer)?;
    let v = verify_id_token_audience(v, &c)?;
    let v = verify_id_token_authorized_party(v, &c)?;
    verify_id_token_expiry(v, 0)
}

fn check(members: &str, now_ms: i64, tol_secs: i64) -> Result<IssuedAtVerified, PluginError> {
    let payload = format!("{{\"iss\":\"{ISS}\",\"aud\":\"client-a\",\"exp\":4102444800{members}}}");
    let tol = ClockSkewTolerance::from_secs(tol_secs).unwrap();
    verify_id_token_issued_at(chain(&payload)?, now_ms, &tol)
}

fn iat(v: i64, now_ms: i64, tol: i64) -> Result<IssuedAtVerified, PluginError> {
    check(&format!(",\"iat\":{v}"), now_ms, tol)
}

#[test]
fn plg_10_tolerance_range_and_default() {
    assert_eq!(ClockSkewTolerance::default().as_millis(), 60_000);
    assert_eq!(
        ClockSkewTolerance::default(),
        ClockSkewTolerance::from_secs(60).unwrap()
    );
    assert_eq!(ClockSkewTolerance::from_secs(0).unwrap().as_millis(), 0);
    assert_eq!(
        ClockSkewTolerance::from_secs(300).unwrap().as_millis(),
        300_000
    );
    for s in [-1, i64::MIN, 301, i64::MAX] {
        assert!(ClockSkewTolerance::from_secs(s).is_none(), "case {s}");
    }
}

#[test]
fn plg_10_iat_boundary_for_each_tolerance() {
    for tol in [0, 60, 300] {
        for n in 0..100_i64 {
            let now = 1_700_000_000_000 + n * 7;
            // ちょうど許容だけ未来の iat は通り、1 ms でも越えれば拒否する。
            let at_limit = (now + tol * 1000) / 1000;
            let exact_now = at_limit * 1000 - tol * 1000;
            assert!(iat(at_limit, exact_now, tol).is_ok(), "case {tol}/{n}");
            assert_eq!(
                iat(at_limit, exact_now - 1, tol).err(),
                Some(PluginError::Claim),
                "case {tol}/{n}"
            );
        }
    }
}

#[test]
fn plg_10_iat_past_and_present_pass() {
    assert!(iat(1_700_000_000, 1_700_000_000_000, 60).is_ok());
    assert!(iat(0, 1_700_000_000_000, 0).is_ok());
    assert!(iat(-5, 0, 0).is_ok());
}

#[test]
fn plg_10_missing_iat_is_rejected() {
    assert_eq!(check("", 0, 60).err(), Some(PluginError::Claim));
    assert_eq!(
        check(",\"x\":{\"iat\":1}", 0, 60).err(),
        Some(PluginError::Claim)
    );
}

#[test]
fn plg_10_non_integer_iat_and_nbf_are_rejected() {
    for v in [
        "\"1\"",
        "null",
        "true",
        "1.5",
        "1e3",
        "[1]",
        "{}",
        "9223372036854775808",
    ] {
        assert_eq!(
            check(&format!(",\"iat\":{v}"), 10_000, 60).err(),
            Some(PluginError::Claim),
            "iat {v}"
        );
        assert_eq!(
            check(&format!(",\"iat\":1,\"nbf\":{v}"), 10_000, 60).err(),
            Some(PluginError::Claim),
            "nbf {v}"
        );
    }
    for v in ["01", "+1"] {
        assert!(check(&format!(",\"iat\":{v}"), 0, 60).is_err());
    }
}

#[test]
fn plg_10_nbf_absent_passes_and_present_is_bounded() {
    assert!(check(",\"iat\":1", 1_000, 60).is_ok());
    for tol in [0, 60, 300] {
        let now = 1_000_000_i64;
        let ok = now / 1000 + tol;
        assert!(check(&format!(",\"iat\":1,\"nbf\":{ok}"), now, tol).is_ok());
        assert_eq!(
            check(&format!(",\"iat\":1,\"nbf\":{}", ok + 1), now, tol).err(),
            Some(PluginError::Claim),
            "case {tol}"
        );
        // 1 ms 越えでも拒否する（now を 1 ms 戻す）。
        assert_eq!(
            check(&format!(",\"iat\":1,\"nbf\":{ok}"), now - 1, tol).err(),
            Some(PluginError::Claim),
            "case {tol}"
        );
    }
    assert!(check(",\"iat\":0,\"nbf\":-3", 0, 0).is_ok());
}

#[test]
fn plg_10_duplicate_iat_or_nbf_is_invalid_response() {
    assert_eq!(
        check(",\"iat\":1,\"iat\":2", 0, 60).err(),
        Some(PluginError::InvalidResponse)
    );
    assert_eq!(
        check(",\"iat\":1,\"nbf\":1,\"nbf\":2", 0, 60).err(),
        Some(PluginError::InvalidResponse)
    );
}

#[test]
fn plg_10_extreme_values_do_not_overflow() {
    assert!(iat(i64::MIN, i64::MAX, 300).is_ok());
    assert_eq!(iat(i64::MAX, i64::MIN, 0).err(), Some(PluginError::Claim));
    assert_eq!(iat(i64::MAX, i64::MAX, 300).err(), Some(PluginError::Claim));
    assert!(iat(0, i64::MIN, 0).is_err());
    assert_eq!(
        check(&format!(",\"iat\":0,\"nbf\":{}", i64::MAX), 0, 300).err(),
        Some(PluginError::Claim)
    );
}

#[test]
fn plg_10_exp_gets_no_tolerance() {
    // 許容 300 秒でも exp ちょうどは前段で拒否される。
    let payload = format!("{{\"iss\":\"{ISS}\",\"aud\":\"client-a\",\"exp\":100,\"iat\":1}}");
    let issuer = ConnectionIssuer::new(
        ConnectionId::new("conn-a").unwrap(),
        AssertionIssuer::new(ISS).unwrap(),
    );
    let c = ConnectionClientId::new(ConnectionId::new("conn-a").unwrap(), "client-a").unwrap();
    let v = verify_id_token_issuer(verified_for_test("conn-a", &payload), &issuer).unwrap();
    let v = verify_id_token_audience(v, &c).unwrap();
    let v = verify_id_token_authorized_party(v, &c).unwrap();
    assert_eq!(
        verify_id_token_expiry(v, 100_000).err(),
        Some(PluginError::Claim)
    );
}

#[test]
fn plg_10_issued_at_debug_is_redacted() {
    let v = iat(1, 1_000, 60).unwrap();
    assert_eq!(format!("{v:?}"), "IssuedAtVerified(<redacted>)");
    let _ = v.expiry_verified();
}

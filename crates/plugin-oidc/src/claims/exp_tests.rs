//! `exp` の検証の試験（`PLG-10`・`AUDB-16`）。失敗の文言にはケースの番号だけを出し、値を出さない（`SECR-23`）。
//! 通っても受理ではない。本体の照合は `TASK-743`。

use fandhe_auth_core::external_assertion::AssertionIssuer;
use fandhe_auth_core::external_login::{ConnectionId, PluginError};

use super::{
    AuthorizedPartyVerified, ExpiryVerified, verify_id_token_audience,
    verify_id_token_authorized_party, verify_id_token_expiry, verify_id_token_issuer,
};
use crate::id_token::{ConnectionClientId, ConnectionIssuer};
use crate::signature::verified_for_test;

const ISS: &str = "https://idp.example.com";

fn chain(payload: &str) -> Result<AuthorizedPartyVerified, PluginError> {
    let issuer = ConnectionIssuer::new(
        ConnectionId::new("conn-a").unwrap(),
        AssertionIssuer::new(ISS).unwrap(),
    );
    let c = ConnectionClientId::new(ConnectionId::new("conn-a").unwrap(), "client-a").unwrap();
    let v = verify_id_token_issuer(verified_for_test("conn-a", payload), &issuer)?;
    let v = verify_id_token_audience(v, &c)?;
    verify_id_token_authorized_party(v, &c)
}

fn check(exp_member: &str, now_ms: i64) -> Result<ExpiryVerified, PluginError> {
    let payload = format!("{{\"iss\":\"{ISS}\",\"aud\":\"client-a\"{exp_member},\"sub\":\"u\"}}");
    verify_id_token_expiry(chain(&payload)?, now_ms)
}

fn at(exp: i64, now_ms: i64) -> Result<ExpiryVerified, PluginError> {
    check(&format!(",\"exp\":{exp}"), now_ms)
}

#[test]
fn plg_10_exp_boundary_three_points() {
    for n in 0..100_i64 {
        let exp = 1_700_000_000 + n;
        let ms = exp * 1000;
        assert!(at(exp, ms - 1).is_ok(), "case {n}");
        assert_eq!(at(exp, ms).err(), Some(PluginError::Claim), "case {n}");
        assert_eq!(at(exp, ms + 1).err(), Some(PluginError::Claim), "case {n}");
    }
}

#[test]
fn plg_10_exp_has_no_skew() {
    let exp = 1_700_000_000_i64;
    assert!(at(exp, exp * 1000 - 60_000).is_ok());
    for d in [0, 1, 1_000, 30_000, 59_999, 60_000, 300_000] {
        assert_eq!(
            at(exp, exp * 1000 + d).err(),
            Some(PluginError::Claim),
            "case {d}"
        );
    }
}

#[test]
fn plg_10_missing_exp_is_rejected() {
    for n in 0..100 {
        let payload = format!("{{\"sub\":\"u{n}\",\"aud\":\"client-a\",\"iss\":\"{ISS}\"}}");
        let v = chain(&payload).unwrap();
        assert_eq!(
            verify_id_token_expiry(v, 0).err(),
            Some(PluginError::Claim),
            "case {n}"
        );
    }
    // 入れ子の exp は最上位ではない。
    let nested = format!("{{\"iss\":\"{ISS}\",\"aud\":\"client-a\",\"x\":{{\"exp\":4102444800}}}}");
    assert_eq!(
        verify_id_token_expiry(chain(&nested).unwrap(), 0).err(),
        Some(PluginError::Claim)
    );
}

#[test]
fn plg_10_non_integer_exp_is_rejected() {
    for (n, v) in [
        "\"4102444800\"",
        "null",
        "true",
        "false",
        "4102444800.5",
        "4102444800.0",
        "4.1024448e9",
        "1e10",
        "[4102444800]",
        "{}",
        "04102444800",
        "+4102444800",
        "9223372036854775808",
        "-9223372036854775809",
        "\"\"",
    ]
    .iter()
    .enumerate()
    {
        // 文法として不正な字句は前段の走査で `InvalidResponse`、文法として正しい非整数は `Claim`。どちらも受理しない。
        assert!(check(&format!(",\"exp\":{v}"), 0).is_err(), "case {n}");
    }
    for v in [
        "\"4102444800\"",
        "null",
        "true",
        "4102444800.5",
        "1e10",
        "[1]",
        "{}",
        "9223372036854775808",
    ] {
        assert_eq!(
            check(&format!(",\"exp\":{v}"), 0).err(),
            Some(PluginError::Claim),
            "{v}"
        );
    }
}

#[test]
fn plg_10_duplicate_exp_is_invalid_response() {
    let payload =
        format!("{{\"iss\":\"{ISS}\",\"aud\":\"client-a\",\"exp\":4102444800,\"exp\":1}}");
    assert_eq!(chain(&payload).err(), Some(PluginError::InvalidResponse));
}

#[test]
fn plg_10_escaped_exp_name_is_read_as_exp() {
    assert!(check(",\"\\u0065xp\":4102444800", 0).is_ok());
    assert_eq!(
        check(",\"\\u0065xp\":100", 100_000).err(),
        Some(PluginError::Claim)
    );
}

#[test]
fn plg_10_extreme_values_do_not_overflow() {
    assert!(at(i64::MAX, i64::MAX).is_ok());
    assert_eq!(at(i64::MIN, i64::MIN).err(), Some(PluginError::Claim));
    assert_eq!(at(i64::MIN, 0).err(), Some(PluginError::Claim));
    assert_eq!(at(0, 0).err(), Some(PluginError::Claim));
    assert!(at(0, -1).is_ok());
    assert_eq!(at(-1, -1000).err(), Some(PluginError::Claim));
    assert_eq!(at(1, i64::MAX).err(), Some(PluginError::Claim));
}

#[test]
fn plg_10_debug_is_redacted() {
    let v = at(4_102_444_800, 0).unwrap();
    let s = format!("{v:?}");
    assert_eq!(s, "ExpiryVerified(<redacted>)");
    assert!(
        !v.authorized_party_verified()
            .audience_verified()
            .has_multiple_audiences()
    );
}

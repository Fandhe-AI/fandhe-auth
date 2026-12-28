//! `auth_time` の読み取りの試験（`PLG-39`・TASK-746）。失敗の文言にはケースの番号だけを出し、値を出さない（`SECR-23`）。
//! 時刻の新しさの判定はここでは行わない（#7171）。

use fandhe_auth_core::external_assertion::AssertionIssuer;
use fandhe_auth_core::external_login::{ConnectionId, PluginError};

use super::{
    verify_id_token_audience, verify_id_token_authorized_party, verify_id_token_expiry,
    verify_id_token_issued_at, verify_id_token_issuer,
};
use crate::id_token::{ClockSkewTolerance, ConnectionClientId, ConnectionIssuer};
use crate::signature::verified_for_test;

const ISS: &str = "https://idp.example.com";

/// 全段を通し、読み取った `auth_time`（秒）を返す。`members` は追加の claim。
fn read(members: &str) -> Result<Option<i64>, PluginError> {
    let payload =
        format!("{{\"iss\":\"{ISS}\",\"aud\":\"client-a\",\"exp\":4102444800,\"iat\":1{members}}}");
    let id = || ConnectionId::new("conn-a").unwrap();
    let issuer = ConnectionIssuer::new(id(), AssertionIssuer::new(ISS).unwrap());
    let client = ConnectionClientId::new(id(), "client-a").unwrap();
    let v = verify_id_token_issuer(verified_for_test("conn-a", &payload), &issuer)?;
    let v = verify_id_token_audience(v, &client)?;
    let v = verify_id_token_authorized_party(v, &client)?;
    let v = verify_id_token_expiry(v, 10_000)?;
    let tolerance = ClockSkewTolerance::default();
    verify_id_token_issued_at(v, 10_000, &tolerance).map(|v| v.auth_time_unix_secs())
}

#[test]
fn plg_39_auth_time_is_read_as_seconds() {
    let max = i64::MAX / 1000;
    // 未来の値もここでは運ぶだけで、判定しない。
    for (n, secs) in [0, 1, 1_700_000_000, max].into_iter().enumerate() {
        assert_eq!(
            read(&format!(",\"auth_time\":{secs}")),
            Ok(Some(secs)),
            "case {n}"
        );
    }
}

#[test]
fn plg_39_absent_auth_time_is_unknown() {
    assert_eq!(read(""), Ok(None));
    // 入れ子の同じ名前は読まない。
    assert_eq!(read(",\"x\":{\"auth_time\":5}"), Ok(None));
}

#[test]
fn plg_39_malformed_or_out_of_range_auth_time_rejects_the_token() {
    let over = (i64::MAX / 1000 + 1).to_string();
    let cases = [
        "\"5\"",
        "null",
        "true",
        "false",
        "1.5",
        "5.0",
        "1e3",
        "[5]",
        "{}",
        "-1",
        "-9223372036854775808",
        over.as_str(),
        "9223372036854775807",
        "9223372036854775808",
    ];
    for (n, v) in cases.into_iter().enumerate() {
        assert_eq!(
            read(&format!(",\"auth_time\":{v}")),
            Err(PluginError::Claim),
            "case {n}"
        );
    }
}

#[test]
fn plg_39_duplicate_auth_time_is_invalid_response() {
    assert_eq!(
        read(",\"auth_time\":5,\"auth_time\":6"),
        Err(PluginError::InvalidResponse)
    );
}

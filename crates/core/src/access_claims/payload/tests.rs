//! 直列化の試験（CLM-1・CLM-2・CLM-3。#452）。〔モック〕で確定の根拠にしない（ACPT-7）。値は合成で、assert に値を出さない（SECR-23）。

use super::super::{AccessTokenClaimParts, AccessTokenClaims};
use super::write_json_string;

const FIXTURE: &str = include_str!("../fixtures/rp_presentation_payload.json");
const ISS: &str = "https://issuer.example.test";

/// 試験側で独立に持つ 9 + 4 の名前。
fn expected_names() -> Vec<String> {
    let mut v: Vec<String> = [
        "iss",
        "sub",
        "aud",
        "iat",
        "exp",
        "jti",
        "sid",
        "client_id",
        "scope",
        "auth_time",
        "acr",
        "amr",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    v.push(format!("{ISS}/claims/auth_event_id"));
    v
}

fn build(iss: &str, sub: &str) -> AccessTokenClaims {
    AccessTokenClaims::new(AccessTokenClaimParts {
        iss,
        sub,
        aud: &["rs-value-a"],
        iat: 1_700_000_111,
        exp: 1_700_000_999,
        jti: "jti-value-q2",
        sid: "sid-value-q3",
        client_id: "client-value-q4",
        scope: "scope-value-q5",
        auth_time: 1_700_000_050,
        acr: "acr-value-q8",
        amr: &["amr-value-q9"],
        auth_event_id: "event-value-q10",
    })
    .expect("build")
}

fn escaped(s: &str) -> String {
    let mut o = String::new();
    write_json_string(&mut o, s);
    o
}

/// CLM-1・CLM-2: 固定入力の出力が rp-stub の試験が読む fixture とバイトで一致する。
#[test]
fn payload_matches_fixture_bytes() {
    let payload = build(ISS, "subject-value-q1").to_json_payload();
    assert_eq!(FIXTURE.strip_suffix('\n'), Some(payload.expose()));
}

/// CLM-1・CLM-2・CLM-3: 名前の並びは 9 + 4 で、禁止パターンに当たる名前は無い。
#[test]
fn names_are_nine_plus_four_in_order() {
    let claims = build(ISS, "subject-value-q1");
    let names: Vec<&str> = claims.claim_names().to_vec();
    assert_eq!(names, expected_names());
    assert!(
        !names
            .iter()
            .any(|n| super::super::is_forbidden_claim_name(n))
    );
}

#[test]
fn escape_rules() {
    assert_eq!(escaped("a\"b"), r#""a\"b""#);
    assert_eq!(escaped("a\\b"), r#""a\\b""#);
    assert_eq!(escaped("\n\t\r\u{8}\u{c}"), r#""\n\t\r\b\f""#);
    assert_eq!(escaped("\u{0}\u{1f}"), r#""\u0000\u001f""#);
    assert_eq!(escaped("\u{7f}日本"), "\"\u{7f}日本\"");
}

/// キーを足そうとする値は 1 つの値の中に閉じ、キーは増えない（OWASP A03）。
#[test]
fn injection_in_value_stays_inside_the_value() {
    let sub = "x\",\"role\":\"admin";
    let payload = build(ISS, sub).to_json_payload();
    let p = payload.expose();
    assert!(p.contains(&format!("\"sub\":{}", escaped(sub))));
    // エスケープされていない `":` はキーの閉じだけで、13 個。
    let key_closes = p
        .match_indices("\":")
        .filter(|(i, _)| !p[..*i].ends_with('\\'))
        .count();
    assert_eq!(key_closes, 13);
}

/// 陽性対照: エスケープを外すと同じ検出が破れる。
#[test]
fn injection_check_detects_missing_escape() {
    let naive = format!("{{\"sub\":\"{}\"}}", "x\",\"role\":\"admin");
    let key_closes = naive
        .match_indices("\":")
        .filter(|(i, _)| !naive[..*i].ends_with('\\'))
        .count();
    assert!(key_closes > 1);
}

/// `iss` 由来の名前も同じ規則でエスケープする。
#[test]
fn claim_name_from_iss_is_escaped() {
    let iss = "https://i.example.test/a\"b";
    let payload = build(iss, "subject-value-q1").to_json_payload();
    assert!(
        payload
            .expose()
            .contains(&escaped(&format!("{iss}/claims/auth_event_id")))
    );
}

//! Logout Token の組み立ての試験（`RVPG-7`。〔モック〕）。通っても確定にしない（ACPT-7）。

use super::*;
use crate::auth_config::AuthConfig;
use crate::db_contract::OutboxJti;
use crate::dpop::json_shape::{decode_string, top_level_members};
use crate::purity_frame::{Generated, config, same_output};
use proptest::prelude::*;
use std::sync::LazyLock;
use std::time::Duration;

const NOW_MS: i64 = 1_700_000_000_000;
static JTI: LazyLock<OutboxJti> = LazyLock::new(|| OutboxJti::new(b"jti-1".to_vec()).expect("jti"));

/// 既定の許容幅のまま、期限の長さだけを変えた設定から作る。
fn lifetime(secs: u64) -> LogoutTokenLifetime {
    let config = AuthConfig::new().with_logout_token_lifetime(Duration::from_secs(secs));
    LogoutTokenLifetime::from_config(&config).expect("accepted")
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
        jti: &JTI,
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
    let cases: [fn(&mut LogoutTokenClaimParts<'static>); 4] = [
        |p| p.iss = "",
        |p| p.sub = "",
        |p| p.aud = "",
        |p| p.sid = "",
    ];
    for f in cases {
        let mut p = parts();
        f(&mut p);
        assert_eq!(LogoutTokenClaims::new(p).err(), Some(LogoutTokenBuildError));
    }
}

/// 指定のバイト列の `jti` で組み立て、ペイロードから読み戻す。
fn jti_claim_of(bytes: &[u8]) -> String {
    let jti = OutboxJti::new(bytes.to_vec()).expect("jti");
    let claims = LogoutTokenClaims::new(LogoutTokenClaimParts {
        jti: &jti,
        ..parts()
    })
    .unwrap();
    let json = payload_of(&claims, NOW_MS);
    let members = top_level_members(json.expose()).unwrap();
    let raw = members.iter().find(|m| m.key == "jti").unwrap().raw;
    decode_string(raw).expect("jti")
}

/// `RVPG-8`: 同じバイト列からは同じ `jti` になり、違うバイト列は区別される。
#[test]
fn rvpg8_jti_claim_is_determined_by_the_outbox_jti() {
    assert!(jti_claim_of(b"jti-1") == "anRpLTE", "fixed spelling");
    assert!(jti_claim_of(b"jti-1") == jti_claim_of(b"jti-1"), "same");
    assert!(jti_claim_of(b"jti-1") != jti_claim_of(b"jti-2"), "distinct");
}

/// パディングありの base64 で `+`・`/` になるバイト列と引用符も、base64url の文字だけになる。
#[test]
fn jti_claim_uses_only_the_base64url_alphabet() {
    assert!(jti_claim_of(&[0xfb, 0xff, 0x22]) == "-_8i", "url safe");
    let all: Vec<u8> = (0..=u8::MAX).collect();
    assert!(
        jti_claim_of(&all)
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
        "alphabet"
    );
}

#[test]
fn negative_time_is_rejected() {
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
        assert!(claims.to_json_payload(now_ms, lifetime(120)).is_ok());
    }
}

proptest! {
    #![proptest_config(config())]

    /// `DPOL-3`・`RVPG-9`: 時刻は引数だけで決まり、作った時点で期限切れにならない。
    #[test]
    fn dpol3_send_times_depend_only_on_arguments(
        g in (0i64.., 10u64..=120).prop_map(Generated)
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

/// ペイロードの `events` の値の JSON テキスト。
fn events_of(json: &str) -> &str {
    let members = top_level_members(json).expect("single object");
    members
        .iter()
        .find(|m| m.key == "events")
        .expect("events")
        .raw
}

/// `RVPG-13`: 標準のメンバーと独自のメンバー 1 つで、値はどちらも空の object。〔モック〕
#[test]
fn events_has_the_backchannel_and_session_revoked_events_with_empty_objects() {
    let json = payload_of(&LogoutTokenClaims::new(parts()).unwrap(), NOW_MS);
    assert_eq!(
        events_of(json.expose()),
        "{\"http://schemas.openid.net/event/backchannel-logout\":{},\
        \"https://issuer.example/event/session-revoked\":{}}"
    );
}

/// `RVPG-13`・`DPOL-48`: 独自の名前は `iss` の下に作り、最上位の独自のクレームは増えない。〔モック〕
#[test]
fn rvpg13_own_event_name_follows_the_issuer() {
    let cases = [
        (
            "https://issuer.example",
            "https://issuer.example/event/session-revoked",
        ),
        (
            "https://other.example/tenant",
            "https://other.example/tenant/event/session-revoked",
        ),
    ];
    for (iss, expected) in cases {
        let p = LogoutTokenClaimParts { iss, ..parts() };
        let json = payload_of(&LogoutTokenClaims::new(p).unwrap(), NOW_MS);
        assert_eq!(
            names(json.expose()),
            ["aud", "events", "exp", "iat", "iss", "jti", "sid", "sub"]
        );
        assert_eq!(
            names(events_of(json.expose())),
            [
                "http://schemas.openid.net/event/backchannel-logout",
                expected
            ]
        );
    }
}

/// 末尾が `/` の `iss` は補正せずに拒否する。
#[test]
fn issuer_with_trailing_slash_is_rejected() {
    for iss in ["https://issuer.example/", "https://issuer.example/tenant/"] {
        let p = LogoutTokenClaimParts { iss, ..parts() };
        assert_eq!(LogoutTokenClaims::new(p).err(), Some(LogoutTokenBuildError));
    }
}

/// `iss` はメンバー名の一部になるので、引用符などを含んでもメンバーは増えない。
#[test]
fn hostile_issuer_adds_no_members() {
    let iss = "a\":{}},\"nonce\":\"x\\\n\u{1}";
    let p = LogoutTokenClaimParts { iss, ..parts() };
    let json = payload_of(&LogoutTokenClaims::new(p).unwrap(), NOW_MS);
    assert_eq!(
        names(json.expose()),
        ["aud", "events", "exp", "iat", "iss", "jti", "sid", "sub"]
    );
    let events = names(events_of(json.expose()));
    assert_eq!(events.len(), 2);
    let own = format!("{iss}/event/session-revoked");
    assert!(events.contains(&own), "own event name");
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

/// 期限と許容幅を設定して検査する。`None` は既定のまま。
fn check(
    lifetime: Option<Duration>,
    skew: Option<Duration>,
) -> Result<u64, LogoutTokenLifetimeError> {
    let mut config = AuthConfig::new();
    if let Some(value) = lifetime {
        config = config.with_logout_token_lifetime(value);
    }
    if let Some(value) = skew {
        config = config.with_logout_receiver_clock_skew(value);
    }
    LogoutTokenLifetime::from_config(&config).map(|l| l.0)
}

fn secs(value: u64) -> Option<Duration> {
    Some(Duration::from_secs(value))
}

fn millis(value: u64) -> Option<Duration> {
    Some(Duration::from_millis(value))
}

/// `RVPG-9`: 既定は 120 秒で、短くする側だけを受ける。〔モック〕
#[test]
fn rvpg9_lifetime_is_120_by_default_and_only_shortens() {
    use LogoutTokenLifetimeError::{NotWholeSeconds, TooLong, TooShort};
    assert_eq!(check(None, None), Ok(120));
    assert_eq!(check(secs(120), None), Ok(120));
    assert_eq!(check(secs(121), None), Err(TooLong));
    assert_eq!(check(millis(120_500), None), Err(TooLong));
    assert_eq!(check(Some(Duration::MAX), None), Err(TooLong));
    assert_eq!(check(secs(10), None), Ok(10));
    assert_eq!(check(secs(9), None), Err(TooShort));
    assert_eq!(check(secs(0), None), Err(TooShort));
    assert_eq!(check(millis(10_500), None), Err(NotWholeSeconds));
}

/// `RVPG-9`・`CLM-20`: 許容幅は 5 秒以上で、期限は許容幅の 2 倍以上。〔モック〕
#[test]
fn rvpg9_receiver_skew_bounds_the_lifetime() {
    use LogoutTokenLifetimeError::{ReceiverSkewTooShort, TooShort};
    assert_eq!(check(None, millis(4_999)), Err(ReceiverSkewTooShort));
    assert_eq!(check(None, secs(0)), Err(ReceiverSkewTooShort));
    assert_eq!(check(secs(12), secs(6)), Ok(12));
    assert_eq!(check(secs(11), secs(6)), Err(TooShort));
    assert_eq!(check(secs(11), millis(5_501)), Err(TooShort));
    assert_eq!(check(None, secs(60)), Ok(120));
    assert_eq!(check(None, millis(60_001)), Err(TooShort));
    assert_eq!(check(None, Some(Duration::MAX)), Err(TooShort));
}

#[test]
fn lifetime_error_does_not_show_values() {
    let cases = [
        check(secs(987_654), None),
        check(None, millis(4_321)),
        check(millis(10_987), None),
        check(None, secs(876_543)),
    ];
    for case in cases {
        let error = case.expect_err("rejected");
        let shown = format!("{error:?} {error}");
        assert!(!shown.chars().any(|c| c.is_ascii_digit()), "value shown");
    }
}

/// 最上位か `events` のメンバー名に PoC の仮の接頭辞があるか。`iss` の後ろに付く形も見る。
fn has_poc_member_name(json: &str) -> bool {
    names(json)
        .into_iter()
        .chain(names(events_of(json)))
        .any(|n| n.to_ascii_lowercase().contains("urn:fandhe:poc"))
}

/// `RVPG-13`: 発行するペイロードに PoC の仮の名前が無い。〔モック〕
#[test]
fn rvpg13_issued_notice_has_no_poc_names() {
    for iss in ["https://issuer.example", "https://other.example/tenant"] {
        let p = LogoutTokenClaimParts { iss, ..parts() };
        let json = payload_of(&LogoutTokenClaims::new(p).unwrap(), NOW_MS);
        assert!(!has_poc_member_name(json.expose()), "PoC member name");
        assert!(
            !json
                .expose()
                .to_ascii_lowercase()
                .contains("urn:fandhe:poc"),
            "PoC name in payload"
        );
    }
}

/// `RVPG-13`: 独自のイベント名は標準のイベント名と別のメンバーになる。重複があれば [`names`] が落ちる。〔モック〕
#[test]
fn rvpg13_own_event_does_not_collide_with_the_standard_event() {
    const STANDARD: &str = "http://schemas.openid.net/event/backchannel-logout";
    let json = payload_of(&LogoutTokenClaims::new(parts()).unwrap(), NOW_MS);
    let events = names(events_of(json.expose()));
    assert!(events.len() == 2, "member count");
    assert!(events[0] != events[1], "distinct");
    let own: Vec<&str> = events
        .iter()
        .map(String::as_str)
        .filter(|n| *n != STANDARD)
        .collect();
    assert!(
        own == ["https://issuer.example/event/session-revoked"],
        "own event name"
    );
}

#[test]
fn rvpg13_poc_name_detector_finds_a_poc_member() {
    for json in [
        r#"{"events":{"urn:fandhe:poc:made-up":{}}}"#,
        r#"{"events":{"https://issuer.example/URN:Fandhe:PoC:made-up":{}}}"#,
        r#"{"urn:fandhe:poc:made-up":1,"events":{}}"#,
    ] {
        assert!(has_poc_member_name(json), "not detected");
    }
    assert!(!has_poc_member_name(r#"{"events":{"made-up":{}}}"#));
}

/// `RVPG-13`: 発行するイベント名は、スキームの後ろに `//` を持たない。〔モック〕
#[test]
fn rvpg13_issued_event_names_have_no_double_slash() {
    let issuers = [
        "https://issuer.example",
        "https://other.example/tenant",
        "http://localhost:8080",
    ];
    for iss in issuers {
        let p = LogoutTokenClaimParts { iss, ..parts() };
        let json = payload_of(&LogoutTokenClaims::new(p).unwrap(), NOW_MS);
        for name in names(events_of(json.expose())) {
            let (_, rest) = name.split_once("://").expect("scheme");
            assert!(
                !rest.starts_with('/') && !rest.contains("//"),
                "double slash in event name"
            );
        }
    }
}

/// `RVPG-13`: パスに `//` ができる `iss` は補正せずに拒否する。
#[test]
fn issuer_with_double_slash_in_path_is_rejected() {
    for iss in [
        "https://issuer.example/a//b",
        "https://issuer.example//tenant",
    ] {
        let p = LogoutTokenClaimParts { iss, ..parts() };
        assert_eq!(LogoutTokenClaims::new(p).err(), Some(LogoutTokenBuildError));
    }
}

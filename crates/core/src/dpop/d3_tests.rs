//! D3 の試験（AGCR-13）。生成は決定的で、依存を足さない。
//!
//! 長さの上限と `jti` の上限は `limits` に宣言した初期値から取る（AGCR-26・D-2026-10-17-33 の (2)）。
//! 本番の定数ではない。陽性対照は D3 を通るところまで。D1〜D6 の通しは `front_half_tests`、proof の受理は TASK-427 以降の持ち分。

use super::claims::check_required_claims;
use super::compact::{check_compact_jwt, check_header_count};
use super::test_support::{MAX, MAX_JTI, jwt};
use super::{DpopCheck, DpopError};

const HEADER: &str = r#"{"typ":"dpop+jwt","alg":"ES256"}"#;
const GOOD: [(&str, &str); 4] = [
    ("jti", r#""id-1""#),
    ("htm", r#""POST""#),
    ("htu", r#""https://example.test/token""#),
    ("iat", "1700000000"),
];
const EXTRA: [&str; 4] = [
    "",
    r#","ath":"x""#,
    r#","nonce":"n","x":{"y":[1,2]}"#,
    r#","z":{"jti":"a","htm":"b","htu":"c","iat":1}"#,
];

/// D1→D2→D3 の順に流す。D1・D2 は通ることを前提にする。
fn run_d3(payload: &str, max_jti: usize) -> Result<(), DpopError> {
    let v = jwt(HEADER.as_bytes(), payload.as_bytes(), b"sig");
    let one: [&[u8]; 1] = [v.as_bytes()];
    let value = check_header_count(&one).expect("D1");
    let proof = check_compact_jwt(value, MAX).expect("D2");
    check_required_claims(&proof, max_jti).map(|_| ())
}

/// `claims` のうち `overrides` で値を替えた payload。`skip` のクレームは省く。
fn payload(i: usize, skip: Option<&str>, overrides: &[(&str, &str)], nest: bool) -> String {
    let mut parts: Vec<String> = GOOD
        .iter()
        .filter(|(k, _)| Some(*k) != skip)
        .map(|(k, v)| {
            let v = overrides.iter().find(|(ok, _)| ok == k).map_or(*v, |o| o.1);
            format!("\"{k}\":{v}")
        })
        .collect();
    if nest && let Some(s) = skip {
        parts.push(format!(r#""n":{{"{s}":"x"}}"#));
    }
    let rot = i % parts.len();
    parts.rotate_left(rot);
    let sp = if i.is_multiple_of(2) { "" } else { " " };
    format!(
        "{{{sp}{}{sp}{}}}",
        parts.join(&format!(",{sp}")),
        EXTRA[i % 4]
    )
}

fn assert_d3_rejected(p: &str, max_jti: usize) {
    let err = run_d3(p, max_jti).unwrap_err();
    assert_eq!(err, DpopError::RequiredClaims, "{p}");
    assert_eq!(err.check(), DpopCheck::RequiredClaims);
}

#[test]
fn agcr_13_positive_control_passes_d3_100_times() {
    const IATS: [&str; 5] = [
        "0",
        "-5",
        "9223372036854775807",
        "-9223372036854775808",
        "1700000000",
    ];
    for i in 0..100 {
        let iat = IATS[i % IATS.len()];
        let p = payload(i, None, &[("iat", iat)], false);
        let v = jwt(HEADER.as_bytes(), p.as_bytes(), b"s");
        let proof = check_compact_jwt(v.as_bytes(), MAX).unwrap();
        let c = check_required_claims(&proof, MAX_JTI).unwrap();
        assert_eq!(c.jti(), "id-1");
        assert_eq!(c.htm(), "POST");
        assert_eq!(c.htu(), "https://example.test/token");
        assert_eq!(c.iat(), iat.parse::<i64>().unwrap());
    }
    // キー名をエスケープで書いても同じ名前として読む。
    let p = r#"{"\u006ati":"a","h\u0074m":"b","htu":"c","\u0069at":1}"#;
    assert!(run_d3(p, MAX_JTI).is_ok());
}

#[test]
fn agcr_13_missing_claims_are_rejected_100_times() {
    for name in ["jti", "htm", "htu", "iat"] {
        for i in 0..100 {
            // 一部の件は、欠けたクレームを入れ子の中にだけ置く。
            let p = payload(i, Some(name), &[], i.is_multiple_of(3));
            assert_d3_rejected(&p, MAX_JTI);
        }
    }
}

#[test]
fn agcr_13_wrong_type_string_claims_are_rejected_100_times() {
    const BAD: [&str; 6] = ["1", "null", "true", "false", r#"["POST"]"#, r#"{"a":"b"}"#];
    for name in ["jti", "htm", "htu"] {
        for i in 0..100 {
            let p = payload(i, None, &[(name, BAD[i % BAD.len()])], false);
            assert_d3_rejected(&p, MAX_JTI);
        }
    }
}

#[test]
fn agcr_13_wrong_type_iat_is_rejected_100_times() {
    const BAD: [&str; 14] = [
        r#""1700000000""#,
        "1.5",
        "1.0",
        "1e9",
        "1E3",
        "-1.5",
        "null",
        "true",
        "false",
        "[1]",
        r#"{"a":1}"#,
        "9223372036854775808",
        "-9223372036854775809",
        "1e-1",
    ];
    for i in 0..100 {
        let p = payload(i, None, &[("iat", BAD[i % BAD.len()])], false);
        assert_d3_rejected(&p, MAX_JTI);
    }
}

#[test]
fn agcr_13_over_long_jti_is_rejected_100_times() {
    for i in 0..100 {
        let n = 129 + i;
        let jti = match i % 3 {
            0 => "a".repeat(n),
            // 復号した後の長さで数える（A 形のエスケープ）。
            1 => "\\u0041".repeat(n),
            _ => "é".repeat(n / 2 + 1),
        };
        let p = payload(i, None, &[("jti", &format!("\"{jti}\""))], false);
        assert_d3_rejected(&p, MAX_JTI);
    }
}

#[test]
fn agcr_13_jti_length_boundary() {
    let at = |n: usize| {
        payload(
            0,
            None,
            &[("jti", &format!("\"{}\"", "a".repeat(n)))],
            false,
        )
    };
    assert!(run_d3(&at(MAX_JTI), MAX_JTI).is_ok());
    assert_d3_rejected(&at(MAX_JTI + 1), MAX_JTI);
    assert_d3_rejected(&at(MAX_JTI), MAX_JTI - 1);
    let esc = payload(
        0,
        None,
        &[("jti", &format!("\"{}\"", "\\u0041".repeat(MAX_JTI)))],
        false,
    );
    assert!(run_d3(&esc, MAX_JTI).is_ok());
    // 上限の半分の文字数の 2 バイト文字は上限ちょうどのバイトで通り、1 文字多いと拒否される。
    assert_eq!(MAX_JTI % 2, 0);
    let two = |n: usize| {
        payload(
            0,
            None,
            &[("jti", &format!("\"{}\"", "é".repeat(n)))],
            false,
        )
    };
    assert!(run_d3(&two(MAX_JTI / 2), MAX_JTI).is_ok());
    assert_d3_rejected(&two(MAX_JTI / 2 + 1), MAX_JTI);
}

#[test]
fn agcr_13_empty_jti_is_rejected() {
    assert_d3_rejected(&payload(0, None, &[("jti", r#""""#)], false), MAX_JTI);
}

#[test]
fn agcr_27_claims_debug_and_d3_errors_carry_no_input() {
    let marker = "jti-marker-value";
    let p = payload(0, None, &[("jti", &format!("\"{marker}\""))], false);
    let v = jwt(HEADER.as_bytes(), p.as_bytes(), b"s");
    let proof = check_compact_jwt(v.as_bytes(), MAX).unwrap();
    let c = check_required_claims(&proof, MAX_JTI).unwrap();
    assert_eq!(format!("{c:?}"), "ProofClaims(..)");
    let err = check_required_claims(&proof, 4).unwrap_err();
    for text in [format!("{err}"), format!("{err:?}")] {
        assert!(!text.contains(marker), "{text}");
    }
}

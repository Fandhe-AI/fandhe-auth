//! D5 の試験（AGCR-15）。生成は決定的で、依存を足さない。
//!
//! 長さの上限 4096 は試験側で渡す値で、本番の定数ではない（TASK-428）。
//! 署名の長さの検査を D5 に置く区分は提案で、人の確認待ち（TASK-431・AGCR-29。PoC-9 は D7 に分類）。

use super::compact::{check_compact_jwt, check_header_count};
use super::header::{ES256_SIGNATURE_LEN, check_alg, check_typ};
use super::test_support::jwt;
use super::{DpopCheck, DpopError};

const MAX: usize = 4096;
const PAYLOAD: &str =
    r#"{"jti":"id-1","htm":"POST","htu":"https://example.test/t","iat":1700000000}"#;
const EXTRA: [&str; 4] = [
    "",
    r#""typ":"dpop+jwt""#,
    r#""jwk":{"alg":"none","kty":"EC"}"#,
    r#""x":{"alg":"ES256"},"y":[1,2]"#,
];

fn sig(i: usize, len: usize) -> Vec<u8> {
    (0..len).map(|k| ((i * 7 + k * 13) % 251) as u8).collect()
}

/// D1→D2→D5 の順に流す。署名は `sig_bytes` の長さのバイト列を渡す。
fn run_d5(header: &str, sig_bytes: &[u8]) -> Result<[u8; ES256_SIGNATURE_LEN], DpopError> {
    let v = jwt(header.as_bytes(), PAYLOAD.as_bytes(), sig_bytes);
    let one: [&[u8]; 1] = [v.as_bytes()];
    let value = check_header_count(&one).expect("D1");
    let proof = check_compact_jwt(value, MAX).expect("D2");
    check_alg(&proof).copied()
}

/// `alg` のメンバー（`None` なら省く）に余分なメンバーを混ぜたヘッダ。並びと空白は `i` で変える。
fn header(i: usize, alg: Option<&str>, extra_first: bool) -> String {
    let sp = if i.is_multiple_of(2) { "" } else { " " };
    let mut parts: Vec<String> = Vec::new();
    if let Some(a) = alg {
        parts.push(format!("\"alg\":{sp}{a}"));
    }
    let extra = EXTRA[i % 4];
    if !extra.is_empty() {
        parts.push(extra.to_string());
    }
    if parts.is_empty() {
        return format!("{{{sp}}}");
    }
    if extra_first {
        parts.reverse();
    }
    format!("{{{sp}{}{sp}}}", parts.join(&format!(",{sp}")))
}

fn assert_d5_rejected(h: &str, s: &[u8]) {
    let err = run_d5(h, s).unwrap_err();
    assert_eq!(err, DpopError::Alg, "{h}");
    assert_eq!(err.check(), DpopCheck::Alg);
}

#[test]
fn agcr_15_positive_control_passes_d5_100_times() {
    for i in 0..100 {
        let h = header(i, Some(r#""ES256""#), i % 3 == 0);
        let s = sig(i, 64);
        let got = run_d5(&h, &s).unwrap_or_else(|e| panic!("{h}: {e:?}"));
        assert_eq!(got.as_slice(), s.as_slice());
        let v = jwt(h.as_bytes(), PAYLOAD.as_bytes(), &s);
        let proof = check_compact_jwt(v.as_bytes(), MAX).unwrap();
        // D4 は `typ` を要るので、`typ` を持つヘッダだけ重ねて確かめる。
        if i % 4 == 1 {
            check_typ(&proof).unwrap();
        }
    }
}

#[test]
fn agcr_15_other_algs_are_rejected_100_times() {
    const VALUES: [&str; 30] = [
        r#""none""#,
        r#""HS256""#,
        r#""RS256""#,
        r#""ES384""#,
        r#""es256""#,
        r#""""#,
        r#""HS384""#,
        r#""HS512""#,
        r#""RS384""#,
        r#""RS512""#,
        r#""PS256""#,
        r#""ES512""#,
        r#""ES256K""#,
        r#""EdDSA""#,
        r#""Ed25519""#,
        r#""None""#,
        r#""NONE""#,
        r#""Es256""#,
        r#""eS256""#,
        r#"" ES256""#,
        r#""ES256 ""#,
        r#""ES256\u0000""#,
        r#""ES256\n""#,
        r#""ＥＳ256""#,
        "null",
        "256",
        "true",
        "false",
        r#"["ES256"]"#,
        r#"{"alg":"ES256"}"#,
    ];
    for i in 0..100 {
        let h = header(i, Some(VALUES[i % VALUES.len()]), i % 3 == 0);
        assert_d5_rejected(&h, &sig(i, 64));
    }
}

#[test]
fn agcr_15_none_with_empty_signature_stops_at_d2() {
    for i in 0..100 {
        let h = header(i, Some(r#""none""#), i % 3 == 0);
        let v = format!(
            "{}.{}.",
            super::test_support::enc(h.as_bytes()),
            super::test_support::enc(PAYLOAD.as_bytes())
        );
        assert_eq!(
            check_compact_jwt(v.as_bytes(), MAX).unwrap_err(),
            DpopError::MalformedJwt
        );
    }
}

#[test]
fn agcr_15_missing_alg_is_rejected_100_times() {
    const KEYS: [&str; 5] = ["Alg", "ALG", "alg ", "al", "algorithm"];
    for i in 0..100 {
        let h = match i % 4 {
            0 => header(i, None, false),
            1 => format!(r#"{{"{}":"ES256"}}"#, KEYS[i % KEYS.len()]),
            2 => r#"{"typ":"dpop+jwt","n":{"alg":"ES256"}}"#.to_string(),
            _ => format!(
                r#"{{"jwk":{{"alg":"ES256"}},"{}":"ES256"}}"#,
                KEYS[i % KEYS.len()]
            ),
        };
        assert_d5_rejected(&h, &sig(i, 64));
    }
}

#[test]
fn agcr_15_escaped_alg_is_decoded_before_comparison() {
    // `\u0045` は `E`、`\u0061` は `a`。エスケープを解いてから比べるので通る。
    let s = sig(0, 64);
    run_d5(r#"{"alg":"\u0045S256"}"#, &s).unwrap();
    run_d5(r#"{"\u0061lg":"ES256"}"#, &s).unwrap();
    for h in [
        r#"{"alg":"ES256\u0000"}"#,
        r#"{"alg":"es256"}"#,
        r#"{"alg\u0000":"ES256"}"#,
        r#"{"alg":"none"}"#,
    ] {
        assert_d5_rejected(h, &s);
    }
}

#[test]
fn agcr_15_duplicate_alg_never_reaches_d5() {
    for h in [
        r#"{"alg":"ES256","alg":"none"}"#,
        r#"{"alg":"none","alg":"ES256"}"#,
    ] {
        let v = jwt(h.as_bytes(), PAYLOAD.as_bytes(), &sig(0, 64));
        assert_eq!(
            check_compact_jwt(v.as_bytes(), MAX).unwrap_err(),
            DpopError::MalformedJwt
        );
    }
}

#[test]
fn agcr_15_signature_length_other_than_64_is_rejected() {
    let mut n = 0;
    for len in (1..=101usize).filter(|l| *l != 64) {
        n += 1;
        assert_d5_rejected(
            &header(len, Some(r#""ES256""#), len % 3 == 0),
            &sig(len, len),
        );
    }
    assert_eq!(n, 100);
    for len in [96usize, 128, 132] {
        assert_d5_rejected(r#"{"alg":"ES256"}"#, &sig(len, len));
    }
}

#[test]
fn agcr_27_d5_error_carries_no_input() {
    const MARK: &str = "SENTINEL-ALG-VALUE";
    let err = run_d5(&format!(r#"{{"alg":"{MARK}"}}"#), &sig(0, 64)).unwrap_err();
    assert!(!format!("{err}").contains(MARK));
    assert!(!format!("{err:?}").contains(MARK));
}

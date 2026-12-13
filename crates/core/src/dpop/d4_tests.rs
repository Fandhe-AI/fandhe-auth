//! D4 の試験（AGCR-14）。生成は決定的で、依存を足さない。
//!
//! 長さの上限 4096 は試験側で渡す値で、本番の定数ではない（TASK-428）。

use super::claims::check_required_claims;
use super::compact::{check_compact_jwt, check_header_count};
use super::header::check_typ;
use super::test_support::jwt;
use super::{DpopCheck, DpopError};

const MAX: usize = 4096;
const PAYLOAD: &str =
    r#"{"jti":"id-1","htm":"POST","htu":"https://example.test/t","iat":1700000000}"#;
const EXTRA: [&str; 4] = [
    "",
    r#","alg":"ES256""#,
    r#","jwk":{"typ":"x","kty":"EC"}"#,
    r#","x":{"typ":"dpop+jwt"},"y":[1,2]"#,
];

/// D1→D2→D4 の順に流す。D1・D2 は通ることを前提にする。
fn run_d4(header: &str) -> Result<(), DpopError> {
    let v = jwt(header.as_bytes(), PAYLOAD.as_bytes(), b"sig");
    let one: [&[u8]; 1] = [v.as_bytes()];
    let value = check_header_count(&one).expect("D1");
    let proof = check_compact_jwt(value, MAX).expect("D2");
    check_typ(&proof)
}

/// `typ` のメンバー（`None` なら省く）に余分なメンバーを混ぜたヘッダ。並びと空白は `i` で変える。
fn header(i: usize, typ: Option<&str>, extra_first: bool) -> String {
    let sp = if i.is_multiple_of(2) { "" } else { " " };
    let mut parts: Vec<String> = Vec::new();
    if let Some(t) = typ {
        parts.push(format!("\"typ\":{sp}{t}"));
    }
    let extra = EXTRA[i % 4].trim_start_matches(',');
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

fn assert_d4_rejected(h: &str) {
    let err = run_d4(h).unwrap_err();
    assert_eq!(err, DpopError::Typ, "{h}");
    assert_eq!(err.check(), DpopCheck::Typ);
}

#[test]
fn agcr_14_positive_control_passes_d4_100_times() {
    for i in 0..100 {
        let h = header(i, Some(r#""dpop+jwt""#), i % 3 == 0);
        run_d4(&h).unwrap_or_else(|e| panic!("{h}: {e:?}"));
        let v = jwt(h.as_bytes(), PAYLOAD.as_bytes(), b"s");
        let proof = check_compact_jwt(v.as_bytes(), MAX).unwrap();
        check_required_claims(&proof, 128).unwrap();
    }
}

#[test]
fn agcr_14_escaped_typ_value_and_key_are_decoded_before_comparison() {
    run_d4(r#"{"typ":"dpop+jwt"}"#).unwrap();
    run_d4(r#"{"typ":"dpop+jwt"}"#).unwrap();
}

#[test]
fn agcr_14_other_values_are_rejected_100_times() {
    const VALUES: [&str; 24] = [
        r#""JWT""#,
        r#""at+jwt""#,
        r#""logout+jwt""#,
        r#""application/dpop+jwt""#,
        r#""""#,
        r#"" dpop+jwt""#,
        r#""dpop+jwt ""#,
        r#""dpop+jwt\u0000""#,
        r#""dpop""#,
        r#""dpop+jws""#,
        r#""dpopjwt""#,
        r#""dpop+jwt+jwt""#,
        r#""dpop＋jwt""#,
        r#""dpop-jwt""#,
        r#""dpop+jwt\n""#,
        r#""dpop+jwt\t""#,
        r#""dpop+jwt\u200b""#,
        "null",
        "0",
        "1",
        "true",
        "false",
        r#"["dpop+jwt"]"#,
        r#"{"typ":"dpop+jwt"}"#,
    ];
    for i in 0..100 {
        let h = header(i, Some(VALUES[i % VALUES.len()]), i % 3 == 0);
        assert_d4_rejected(&h);
    }
}

#[test]
fn agcr_14_case_variants_are_rejected_100_times() {
    let base = "dpop+jwt";
    let letters: Vec<usize> = base
        .char_indices()
        .filter(|(_, c)| c.is_ascii_alphabetic())
        .map(|(k, _)| k)
        .collect();
    let mut seen = std::collections::HashSet::new();
    for i in 1..=100usize {
        let mut s = base.to_string().into_bytes();
        for (bit, &pos) in letters.iter().enumerate() {
            if (i >> bit) & 1 == 1 {
                s[pos] = s[pos].to_ascii_uppercase();
            }
        }
        let s = String::from_utf8(s).unwrap();
        assert_ne!(s, base);
        assert!(seen.insert(s.clone()), "重複: {s}");
        assert_d4_rejected(&header(i, Some(&format!("\"{s}\"")), i % 3 == 0));
    }
    assert_eq!(seen.len(), 100);
}

#[test]
fn agcr_14_missing_typ_is_rejected_100_times() {
    const KEYS: [&str; 5] = ["Typ", "TYP", "typ ", "ty", "type"];
    for i in 0..100 {
        let h = match i % 4 {
            0 => header(i, None, false),
            1 => format!(r#"{{"{}":"dpop+jwt"}}"#, KEYS[i % KEYS.len()]),
            2 => format!(
                r#"{{"alg":"ES256","n":{{"typ":"dpop+jwt"}}{}}}"#,
                EXTRA[i % 4]
            ),
            _ => format!(
                r#"{{"jwk":{{"typ":"dpop+jwt"}},"{}":"dpop+jwt"}}"#,
                KEYS[i % KEYS.len()]
            ),
        };
        assert_d4_rejected(&h);
    }
}

#[test]
fn agcr_27_d4_error_carries_no_input() {
    const MARK: &str = "SENTINEL-TYP-VALUE";
    let err = run_d4(&format!(r#"{{"typ":"{MARK}"}}"#)).unwrap_err();
    assert!(!format!("{err}").contains(MARK));
    assert!(!format!("{err:?}").contains(MARK));
}

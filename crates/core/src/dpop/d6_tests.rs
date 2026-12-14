//! D6 の試験（AGCR-16 の鍵の形）。生成は決定的で、依存を足さない。
//!
//! 長さの上限 4096 は試験側で渡す値で、本番の定数ではない（TASK-428）。座標は曲線上の点ではない（D7 の範囲）。
//! 秘密成分の値は短い値にする（`secret-scan` の `jwk-private` を避ける）。

use super::compact::{check_compact_jwt, check_header_count};
use super::header::{check_alg, check_typ};
use super::jwk::{EC_COORD_LEN, ProofKey, check_jwk};
use super::test_support::{enc, jwt};
use super::{DpopCheck, DpopError};

const MAX: usize = 4096;
const PAYLOAD: &str =
    r#"{"jti":"id-1","htm":"POST","htu":"https://example.test/t","iat":1700000000}"#;
const SECRET_NAMES: [&str; 8] = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

pub(super) fn coord(i: usize, tag: usize) -> Vec<u8> {
    (0..EC_COORD_LEN)
        .map(|k| ((i * 7 + k * 13 + tag * 31) % 251) as u8)
        .collect()
}

pub(super) fn run_d6(header: &str) -> Result<ProofKey, DpopError> {
    let v = jwt(header.as_bytes(), PAYLOAD.as_bytes(), &[1u8; 64]);
    let one: [&[u8]; 1] = [v.as_bytes()];
    let value = check_header_count(&one).expect("D1");
    let proof = check_compact_jwt(value, MAX).expect("D2");
    check_jwk(&proof)
}

pub(super) fn header_with(jwk: &str) -> String {
    format!(r#"{{"typ":"dpop+jwt","alg":"ES256","jwk":{jwk}}}"#)
}

pub(super) fn jwk_with(i: usize, kty: &str, crv: &str, x: &str, y: &str, extra: &str) -> String {
    let sp = if i.is_multiple_of(2) { "" } else { " " };
    let mut parts = vec![
        format!("\"kty\":{sp}{kty}"),
        format!("\"crv\":{sp}{crv}"),
        format!("\"x\":{sp}{x}"),
        format!("\"y\":{sp}{y}"),
    ];
    if !extra.is_empty() {
        parts.push(extra.to_string());
    }
    if i.is_multiple_of(3) {
        parts.reverse();
    }
    format!("{{{sp}{}{sp}}}", parts.join(&format!(",{sp}")))
}

pub(super) fn q(s: &str) -> String {
    format!("\"{s}\"")
}

pub(super) fn good(i: usize) -> String {
    jwk_with(
        i,
        "\"EC\"",
        "\"P-256\"",
        &q(&enc(&coord(i, 0))),
        &q(&enc(&coord(i, 1))),
        "",
    )
}

fn assert_rejected(jwk: &str) {
    let err = run_d6(&header_with(jwk)).unwrap_err();
    assert_eq!(err, DpopError::Jwk, "{jwk}");
    assert_eq!(err.check(), DpopCheck::Jwk);
}

#[test]
fn agcr_16_positive_control_passes_100_times() {
    const EXTRA: [&str; 4] = [
        "",
        r#""kid":"k-1""#,
        r#""use":"sig","alg":"ES256""#,
        r#""n":{"a":[1]}"#,
    ];
    for i in 0..100 {
        let jwk = jwk_with(
            i,
            "\"EC\"",
            "\"P-256\"",
            &q(&enc(&coord(i, 0))),
            &q(&enc(&coord(i, 1))),
            EXTRA[i % 4],
        );
        let h = header_with(&jwk);
        let key = run_d6(&h).unwrap_or_else(|e| panic!("{h}: {e:?}"));
        assert_eq!(key.x().as_slice(), coord(i, 0).as_slice());
        assert_eq!(key.y().as_slice(), coord(i, 1).as_slice());
        let v = jwt(h.as_bytes(), PAYLOAD.as_bytes(), &[1u8; 64]);
        let proof = check_compact_jwt(v.as_bytes(), MAX).unwrap();
        check_typ(&proof).unwrap();
        check_alg(&proof).unwrap();
    }
}

#[test]
fn agcr_16_wrong_coordinate_length_is_rejected_100_times() {
    let ok = enc(&coord(0, 1));
    for len in (1..=101usize).filter(|l| *l != EC_COORD_LEN) {
        let bad = enc(&coord(len, 2)
            .iter()
            .cycle()
            .take(len)
            .copied()
            .collect::<Vec<_>>());
        assert_rejected(&jwk_with(len, "\"EC\"", "\"P-256\"", &q(&bad), &q(&ok), ""));
        assert_rejected(&jwk_with(len, "\"EC\"", "\"P-256\"", &q(&ok), &q(&bad), ""));
    }
    for jwk in [
        jwk_with(0, "\"EC\"", "\"P-256\"", "\"\"", &q(&ok), ""),
        jwk_with(0, "\"EC\"", "\"P-256\"", &q(&ok), "\"\"", ""),
    ] {
        assert_rejected(&jwk);
    }
}

#[test]
fn agcr_16_secret_members_are_rejected_100_times() {
    const VALUES: [&str; 7] = [
        r#""AAAA""#,
        r#""""#,
        "null",
        "1",
        "[1]",
        r#"{"a":1}"#,
        "true",
    ];
    let mut n = 0;
    for name in SECRET_NAMES {
        for value in VALUES {
            for first in [true, false] {
                n += 1;
                let m = format!("\"{name}\":{value}");
                let (x, y) = (q(&enc(&coord(n, 0))), q(&enc(&coord(n, 1))));
                let jwk = if first {
                    format!(r#"{{{m},"kty":"EC","crv":"P-256","x":{x},"y":{y}}}"#)
                } else {
                    format!(r#"{{"kty":"EC","crv":"P-256","x":{x},"y":{y},{m}}}"#)
                };
                assert_rejected(&jwk);
            }
        }
    }
    assert!(n >= 100);
}

#[test]
fn agcr_16_escaped_secret_member_name_is_rejected() {
    for name in ["\\u0064", "\\u0071", "\\u0064p", "\\u006b", "\\u006fth"] {
        let (x, y) = (q(&enc(&coord(1, 0))), q(&enc(&coord(1, 1))));
        assert_rejected(&format!(
            r#"{{"kty":"EC","crv":"P-256","x":{x},"y":{y},"{name}":"AAAA"}}"#
        ));
    }
}

#[test]
fn agcr_16_kty_and_crv_must_match_exactly() {
    const KTY: [&str; 10] = [
        r#""RSA""#,
        r#""OKP""#,
        r#""oct""#,
        r#""ec""#,
        r#"" EC""#,
        r#""EC ""#,
        "null",
        "1",
        r#"["EC"]"#,
        r#""""#,
    ];
    const CRV: [&str; 12] = [
        r#""P-384""#,
        r#""P-521""#,
        r#""secp256k1""#,
        r#""p-256""#,
        r#""P-256 ""#,
        r#"" P-256""#,
        r#""P256""#,
        r#""Ed25519""#,
        "null",
        "256",
        r#"["P-256"]"#,
        r#""""#,
    ];
    let (x, y) = (q(&enc(&coord(1, 0))), q(&enc(&coord(1, 1))));
    for (i, k) in KTY.iter().enumerate() {
        assert_rejected(&jwk_with(i, k, "\"P-256\"", &x, &y, ""));
    }
    for (i, c) in CRV.iter().enumerate() {
        assert_rejected(&jwk_with(i, "\"EC\"", c, &x, &y, ""));
    }
    for jwk in [
        format!(r#"{{"crv":"P-256","x":{x},"y":{y}}}"#),
        format!(r#"{{"kty":"EC","x":{x},"y":{y}}}"#),
        format!(r#"{{"KTY":"EC","crv":"P-256","x":{x},"y":{y}}}"#),
    ] {
        assert_rejected(&jwk);
    }
}

#[test]
fn agcr_16_missing_or_mistyped_coordinates_are_rejected() {
    let ok = q(&enc(&coord(1, 1)));
    for bad in ["null", "1", "[1]", r#"{"a":1}"#, "true"] {
        assert_rejected(&jwk_with(0, "\"EC\"", "\"P-256\"", bad, &ok, ""));
        assert_rejected(&jwk_with(0, "\"EC\"", "\"P-256\"", &ok, bad, ""));
    }
    for jwk in [
        format!(r#"{{"kty":"EC","crv":"P-256","y":{ok}}}"#),
        format!(r#"{{"kty":"EC","crv":"P-256","x":{ok}}}"#),
        format!(r#"{{"kty":"EC","crv":"P-256","X":{ok},"y":{ok}}}"#),
        format!(r#"{{"kty":"EC","crv":"P-256","x":{ok},"Y":{ok}}}"#),
    ] {
        assert_rejected(&jwk);
    }
}

#[test]
fn agcr_16_missing_or_mistyped_jwk_is_rejected() {
    let key = good(1);
    for h in [
        r#"{"typ":"dpop+jwt","alg":"ES256"}"#.to_string(),
        r#"{"JWK":{}}"#.to_string(),
        format!(r#"{{"jwks":{key}}}"#),
        format!(r#"{{"n":{{"jwk":{key}}}}}"#),
        format!(r#"{{"typ":{key},"alg":{key}}}"#),
    ] {
        assert_eq!(run_d6(&h).unwrap_err(), DpopError::Jwk, "{h}");
    }
    for v in [
        r#""EC""#,
        "[]",
        "null",
        "1",
        "true",
        "{}",
        r#"[{"kty":"EC"}]"#,
    ] {
        assert_rejected(v);
    }
}

#[test]
fn agcr_16_members_outside_jwk_cannot_substitute() {
    let (x, y) = (q(&enc(&coord(1, 0))), q(&enc(&coord(1, 1))));
    for h in [
        format!(r#"{{"kty":"EC","crv":"P-256","x":{x},"y":{y},"jwk":{{}}}}"#),
        format!(
            r#"{{"kty":"EC","crv":"P-256","x":{x},"y":{y},"jwk":{{"n":{{"kty":"EC","crv":"P-256","x":{x},"y":{y}}}}}}}"#
        ),
    ] {
        assert_eq!(run_d6(&h).unwrap_err(), DpopError::Jwk, "{h}");
    }
}

const REF_NAMES: [&str; 3] = ["jku", "x5u", "x5c"];
const REF_VALUES: [&str; 8] = [
    r#""https://example.invalid/k""#,
    r#""""#,
    "null",
    "1",
    "true",
    r#"["AAAA"]"#,
    "[]",
    r#"{"a":1}"#,
];

// SIGN-16: 参照ヘッダは種類ごとに 100 件以上、値・位置・空白を変えて全て拒否する。
#[test]
fn sign_16_key_reference_headers_are_rejected_100_times_each() {
    for name in REF_NAMES {
        let mut n = 0;
        for (vi, value) in REF_VALUES.iter().enumerate() {
            for pos in 0..3 {
                for sp in ["", " "] {
                    for k in 0..3 {
                        n += 1;
                        let m = format!("\"{name}\"{sp}:{sp}{value}");
                        let jwk = format!("\"jwk\":{}", good(vi * 10 + pos + k));
                        let a = r#""typ":"dpop+jwt""#.to_string();
                        let b = r#""alg":"ES256""#.to_string();
                        let parts = match pos {
                            0 => [m, a, b, jwk],
                            1 => [a, m, b, jwk],
                            _ => [a, b, jwk, m],
                        };
                        let h = format!("{{{}}}", parts.join(&format!(",{sp}")));
                        assert_eq!(run_d6(&h).unwrap_err(), DpopError::Jwk, "{h}");
                    }
                }
            }
        }
        assert!(n >= 100, "{name}: {n}");
    }
}

#[test]
fn sign_16_escaped_and_combined_reference_names_are_rejected() {
    let key = good(2);
    for h in [
        format!(r#"{{"jku":"x","jwk":{key}}}"#),
        format!(r#"{{"x5u":"x","jwk":{key}}}"#),
        format!(r#"{{"x5c":[],"jwk":{key}}}"#),
        format!(r#"{{"jku":"a","x5u":"b","jwk":{key}}}"#),
        format!(r#"{{"jku":"a","x5u":"b","x5c":[],"jwk":{key}}}"#),
        format!(r#"{{"jwk":{key},"x5c":["AAAA"],"jku":"a"}}"#),
        // 最上位ヘッダ名の \u エスケープ（復元して拒否する）。
        format!(r#"{{"\u006aku":"x","jwk":{key}}}"#),
        format!(r#"{{"x5\u0075":"x","jwk":{key}}}"#),
        format!(r#"{{"x5\u0063":[],"jwk":{key}}}"#),
        format!(r#"{{"jwk":{key},"\u006aku":"a"}}"#),
    ] {
        assert_eq!(run_d6(&h).unwrap_err(), DpopError::Jwk, "{h}");
    }
}

// 安全側の追加（採否は人の確認待ち。TASK-431・AGCR-29）: jwk の中の参照メンバーも拒否する。
#[test]
fn sign_16_reference_members_inside_jwk_are_rejected_100_times() {
    let (x, y) = (q(&enc(&coord(1, 0))), q(&enc(&coord(1, 1))));
    let mut n = 0;
    for name in ["jku", "x5u", "x5c", "\\u006aku", "x5\\u0075", "x5\\u0063"] {
        for value in REF_VALUES {
            for first in [true, false] {
                for sp in ["", " "] {
                    n += 1;
                    let m = format!("\"{name}\"{sp}:{sp}{value}");
                    let jwk = if first {
                        format!(r#"{{{m},"kty":"EC","crv":"P-256","x":{x},"y":{y}}}"#)
                    } else {
                        format!(r#"{{"kty":"EC","crv":"P-256","x":{x},"y":{y},{m}}}"#)
                    };
                    assert_rejected(&jwk);
                }
            }
        }
    }
    assert!(n >= 100);
}

// 陽性対照: 参照メンバーを除いた同じ組み立ては通る。
#[test]
fn sign_16_same_shape_without_reference_members_passes() {
    for i in 0..20 {
        let h = header_with(&good(i));
        assert!(run_d6(&h).is_ok(), "{h}");
    }
}

// SIGN-16: jku・x5u・x5c を持つヘッダは、jwk が正しくても拒否する。
#[test]
fn sign_16_key_reference_header_members_are_rejected() {
    for extra in [
        r#""jku":"https://example.invalid/jwks""#,
        r#""x5u":"https://example.invalid/cert""#,
        r#""x5c":["AAAA"]"#,
        r#""x5c":[]"#,
    ] {
        let h = format!(
            r#"{{"typ":"dpop+jwt","alg":"ES256",{extra},"jwk":{}}}"#,
            good(1)
        );
        assert_eq!(run_d6(&h).unwrap_err(), DpopError::Jwk, "{h}");
    }
}

#[test]
fn agcr_16_non_canonical_coordinate_encodings_are_rejected() {
    let raw = coord(3, 0);
    let ok = enc(&raw);
    assert_eq!(ok.len(), 43);
    // 末尾の文字の下位 2 ビットは余りで、0 でなければ正準でない。
    let last = ok.chars().last().unwrap();
    let idx = super::test_support::ALPHABET
        .iter()
        .position(|b| char::from(*b) == last)
        .unwrap();
    let tweaked = char::from(super::test_support::ALPHABET[idx | 1]);
    let mut variants = vec![
        format!("{ok}="),
        format!("{ok}\\n"),
        format!(" {ok}"),
        format!("{}+", &ok[..42]),
        format!("{}/", &ok[..42]),
        ok.replace(&ok[3..4], "+"),
    ];
    if tweaked != last {
        variants.push(format!("{}{tweaked}", &ok[..42]));
    }
    let other = q(&enc(&coord(3, 1)));
    for v in variants {
        assert_rejected(&jwk_with(0, "\"EC\"", "\"P-256\"", &q(&v), &other, ""));
        assert_rejected(&jwk_with(0, "\"EC\"", "\"P-256\"", &other, &q(&v), ""));
    }
}

#[test]
fn agcr_16_duplicate_members_inside_jwk_are_rejected() {
    let (x, y) = (q(&enc(&coord(1, 0))), q(&enc(&coord(1, 1))));
    for jwk in [
        format!(r#"{{"kty":"EC","crv":"P-256","crv":"P-384","x":{x},"y":{y}}}"#),
        format!(r#"{{"kty":"EC","crv":"P-256","x":{x},"x":{x},"y":{y}}}"#),
        format!(r#"{{"kty":"EC","crv":"P-256","crv":"P-256","x":{x},"y":{y}}}"#),
        format!(r#"{{"kty":"EC","kty":"EC","crv":"P-256","x":{x},"y":{y}}}"#),
    ] {
        assert_rejected(&jwk);
    }
}

#[test]
fn agcr_27_d6_error_and_key_carry_no_input() {
    const MARK: &str = "SENTINEL-JWK-VALUE";
    let err = run_d6(&header_with(&format!(r#"{{"kty":"{MARK}"}}"#))).unwrap_err();
    assert!(!format!("{err}").contains(MARK));
    assert!(!format!("{err:?}").contains(MARK));
    let key = run_d6(&header_with(&good(1))).unwrap();
    assert_eq!(format!("{key:?}"), "ProofKey(..)");
}

//! thumbprint の試験（AGCR-16）。SHA-256 の実物は通さず、正準の入力と符号化を確かめる。
//! 暗号の実装を試験にも置かない（DPOL-47）。口の stub は既知の入力にだけ既知の結果を返す。

use core::cell::RefCell;

use super::d6_tests::{coord, header_with, jwk_with, q, run_d6};
use super::jwk::ProofKey;
use super::test_support::enc;
use super::thumbprint::{Sha256Port, canonical_input, key_thumbprint};

// RFC 9449 の例の公開鍵。
const RFC_X: &str = "l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs";
const RFC_Y: &str = "9VE4jf_Ok_o64zbTTlcuNJajHmt6v9TDVrU0CdvGRDA";
const RFC_CANONICAL: &str = r#"{"crv":"P-256","kty":"EC","x":"l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs","y":"9VE4jf_Ok_o64zbTTlcuNJajHmt6v9TDVrU0CdvGRDA"}"#;
const RFC_DIGEST: [u8; 32] = [
    0xd1, 0x97, 0x0e, 0x08, 0xe4, 0x59, 0x35, 0x8c, 0xbe, 0x0d, 0x6a, 0x6a, 0xab, 0x7d, 0x23, 0x67,
    0x22, 0x46, 0x1d, 0x33, 0x74, 0x77, 0x61, 0xe0, 0x94, 0x15, 0x77, 0xba, 0x28, 0x2e, 0x03, 0x82,
];
const RFC_JKT: &str = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I";

struct Recording {
    seen: RefCell<Vec<Vec<u8>>>,
}

impl Recording {
    fn new() -> Self {
        Self {
            seen: RefCell::new(vec![]),
        }
    }
}

impl Sha256Port for Recording {
    fn digest(&self, input: &[u8]) -> [u8; 32] {
        self.seen.borrow_mut().push(input.to_vec());
        if input == RFC_CANONICAL.as_bytes() {
            RFC_DIGEST
        } else {
            [0u8; 32]
        }
    }
}

fn key_from(jwk: &str) -> ProofKey {
    run_d6(&header_with(jwk)).expect("D6")
}

fn rfc_jwk(i: usize, extra: &str) -> String {
    jwk_with(i, "\"EC\"", "\"P-256\"", &q(RFC_X), &q(RFC_Y), extra)
}

#[test]
fn agcr_16_canonical_input_matches_rfc_known_answer() {
    let key = key_from(&rfc_jwk(0, ""));
    assert_eq!(canonical_input(&key), RFC_CANONICAL);
}

#[test]
fn agcr_16_thumbprint_passes_canonical_bytes_to_port_and_encodes_result() {
    let key = key_from(&rfc_jwk(1, ""));
    let port = Recording::new();
    let t = key_thumbprint(&key, &port);
    assert_eq!(
        port.seen.borrow().as_slice(),
        &[RFC_CANONICAL.as_bytes().to_vec()]
    );
    assert_eq!(t.to_base64url(), RFC_JKT);
    assert_eq!(t.to_base64url().len(), 43);
}

#[test]
fn agcr_16_notation_variants_collapse_to_one_canonical_input() {
    const EXTRA: [&str; 5] = [
        "",
        r#""kid":"k-1""#,
        r#""use":"sig","alg":"ES256""#,
        r#""n":{"a":[1]}"#,
        r#""ext":true"#,
    ];
    let mut n = 0;
    for i in 0..120 {
        let mut jwk = rfc_jwk(i, EXTRA[i % EXTRA.len()]);
        if i % 4 == 0 {
            // x の先頭の文字 'l'（U+006C）を \u エスケープで書く（同じ値）。
            jwk = jwk.replacen("\"l8tF", "\"\\u006c8tF", 1);
            assert!(jwk.contains("\\u006c8tF"));
        }
        let key = key_from(&jwk);
        assert_eq!(canonical_input(&key), RFC_CANONICAL, "{jwk}");
        n += 1;
    }
    assert!(n >= 100);
}

#[test]
fn agcr_16_non_canonical_encodings_never_reach_thumbprint() {
    for bad in [
        format!("{RFC_X}="),
        format!(" {RFC_X}"),
        RFC_X.replace('-', "+"),
    ] {
        let jwk = jwk_with(0, "\"EC\"", "\"P-256\"", &q(&bad), &q(RFC_Y), "");
        assert!(run_d6(&header_with(&jwk)).is_err(), "{bad}");
    }
    let bad_y = RFC_Y.replace('_', "/");
    let jwk = jwk_with(0, "\"EC\"", "\"P-256\"", &q(RFC_X), &q(&bad_y), "");
    assert!(run_d6(&header_with(&jwk)).is_err());
}

#[test]
fn agcr_16_distinct_keys_have_distinct_canonical_inputs() {
    let (x, y) = (coord(1, 0), coord(1, 1));
    let make = |x: &[u8], y: &[u8]| {
        let jwk = jwk_with(0, "\"EC\"", "\"P-256\"", &q(&enc(x)), &q(&enc(y)), "");
        canonical_input(&key_from(&jwk))
    };
    let base = make(&x, &y);
    assert_ne!(base, make(&y, &x));
    assert_ne!(base, make(&x, &x));
    assert_ne!(base, make(&y, &y));
    let mut x2 = x.clone();
    x2[31] ^= 1;
    assert_ne!(base, make(&x2, &y));
    let mut y2 = y.clone();
    y2[0] ^= 1;
    assert_ne!(base, make(&x, &y2));
}

#[test]
fn agcr_16_leading_zero_bytes_keep_full_width() {
    let zero = [0u8; 32];
    let jwk = jwk_with(
        0,
        "\"EC\"",
        "\"P-256\"",
        &q(&enc(&zero)),
        &q(&enc(&zero)),
        "",
    );
    let input = canonical_input(&key_from(&jwk));
    assert!(input.contains(&format!("\"x\":\"{}\"", "A".repeat(43))));
    let t = key_thumbprint(&key_from(&jwk), &Recording::new());
    assert_eq!(t.to_base64url().len(), 43);
}

#[test]
fn agcr_27_thumbprint_debug_is_fixed() {
    let t = key_thumbprint(&key_from(&rfc_jwk(0, "")), &Recording::new());
    assert_eq!(format!("{t:?}"), "KeyThumbprint(..)");
}

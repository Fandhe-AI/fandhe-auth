//! `code_challenge` の試験。SHA-256 は試験用の `ring`（本番の暗号 crate の決定ではない）。

use fandhe_auth_secret::SecretString;

use super::{InvalidCodeVerifier, Sha256Port, code_challenge};

struct RingSha256;

impl Sha256Port for RingSha256 {
    fn digest(&self, input: &[u8]) -> [u8; 32] {
        let digest = ring::digest::digest(&ring::digest::SHA256, input);
        digest.as_ref().try_into().expect("SHA-256 is 32 bytes")
    }
}

/// 固定のバイト列を返す口。
struct Fixed;

impl Sha256Port for Fixed {
    fn digest(&self, _: &[u8]) -> [u8; 32] {
        [0xfb; 32]
    }
}

/// 呼ばれてはならない口。
struct Never;

impl Sha256Port for Never {
    fn digest(&self, _: &[u8]) -> [u8; 32] {
        panic!("the port must not be called");
    }
}

fn secret(s: &str) -> SecretString {
    SecretString::new(s)
}

#[test]
fn plg_6_matches_the_rfc_7636_appendix_b_example() {
    let verifier = secret("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");
    let challenge = code_challenge(&verifier, &RingSha256).unwrap();
    assert_eq!(
        challenge.as_str(),
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    );
}

#[test]
fn plg_6_encodes_url_safe_without_padding() {
    let challenge = code_challenge(&secret(&"a".repeat(43)), &Fixed).unwrap();
    assert_eq!(challenge.as_str().len(), 43);
    assert!(challenge.as_str().starts_with("-_v7"));
    assert!(!challenge.as_str().contains(['+', '/', '=']));
}

#[test]
fn plg_6_query_pairs_are_always_s256() {
    let challenge = code_challenge(&secret(&"a".repeat(43)), &Fixed).unwrap();
    assert_eq!(
        challenge.query_pairs(),
        [
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
        ]
    );
}

#[test]
fn plg_6_accepts_the_length_bounds_and_every_unreserved_mark() {
    for verifier in ["a".repeat(43), "Z".repeat(128), "-._~09AZaz".repeat(5)] {
        assert!(code_challenge(&secret(&verifier), &Fixed).is_ok());
    }
}

#[test]
fn plg_6_rejects_malformed_verifiers_without_calling_the_port() {
    let ok = "a".repeat(42);
    let mut bad = vec![String::new(), ok.clone(), "a".repeat(129)];
    bad.extend([" ", "+", "/", "=", "\n", "é"].map(|c| format!("{ok}{c}")));
    for (n, verifier) in bad.iter().enumerate() {
        assert_eq!(
            code_challenge(&secret(verifier), &Never),
            Err(InvalidCodeVerifier),
            "case {n}"
        );
    }
}

#[test]
fn secr_23_error_debug_does_not_show_the_verifier() {
    let verifier = secret("secret value with spaces");
    let e = code_challenge(&verifier, &Never).unwrap_err();
    assert_eq!(format!("{e:?}"), "InvalidCodeVerifier");
}

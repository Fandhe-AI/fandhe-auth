//! `code_challenge` の試験。SHA-256 と乱数は試験用の `ring`（本番の暗号 crate の決定ではない）。
//! `code_verifier` は実行時に生成し、固定値を置かない（`SECR-26`・`SECR-27`）。

use fandhe_auth_secret::SecretString;
use ring::rand::{SecureRandom, SystemRandom};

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

const URL_SAFE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// 実行時に生成する `len` 文字の unreserved の列。
fn random_verifier(len: usize) -> String {
    let mut bytes = vec![0; len];
    SystemRandom::new().fill(&mut bytes).expect("random bytes");
    bytes
        .iter()
        .map(|b| char::from(URL_SAFE[usize::from(b & 63)]))
        .collect()
}

/// 期待値を作る側の base64url（パディングなし）。本体の符号化は流用しない。
fn expected_base64url(input: &[u8]) -> String {
    let mut out = String::new();
    let (mut acc, mut bits) = (0u32, 0);
    for &byte in input {
        acc = (acc << 8) | u32::from(byte);
        bits += 8;
        while bits >= 6 {
            bits -= 6;
            out.push(char::from(URL_SAFE[((acc >> bits) & 63) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(URL_SAFE[((acc << (6 - bits)) & 63) as usize]));
    }
    out
}

#[test]
fn plg_6_challenge_is_base64url_of_sha256_of_the_verifier() {
    let verifier = random_verifier(43);
    let expected = ring::digest::digest(&ring::digest::SHA256, verifier.as_bytes());
    let challenge = code_challenge(&secret(&verifier), &RingSha256).unwrap();
    assert_eq!(challenge.as_str(), expected_base64url(expected.as_ref()));
}

#[test]
fn plg_6_encodes_url_safe_without_padding() {
    let challenge = code_challenge(&secret(&random_verifier(43)), &Fixed).unwrap();
    assert_eq!(challenge.as_str().len(), 43);
    assert!(challenge.as_str().starts_with("-_v7"));
    assert!(!challenge.as_str().contains(['+', '/', '=']));
}

#[test]
fn plg_6_query_pairs_are_always_s256() {
    let challenge = code_challenge(&secret(&random_verifier(43)), &Fixed).unwrap();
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
    let marks = format!("{}-._~09AZaz", random_verifier(33));
    for verifier in [random_verifier(43), random_verifier(128), marks] {
        assert!(code_challenge(&secret(&verifier), &Fixed).is_ok());
    }
}

#[test]
fn plg_6_rejects_malformed_verifiers_without_calling_the_port() {
    let ok = random_verifier(42);
    let mut bad = vec![String::new(), ok.clone(), random_verifier(129)];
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
    let verifier = secret(&format!("{} ", random_verifier(43)));
    let e = code_challenge(&verifier, &Never).unwrap_err();
    assert_eq!(format!("{e:?}"), "InvalidCodeVerifier");
}

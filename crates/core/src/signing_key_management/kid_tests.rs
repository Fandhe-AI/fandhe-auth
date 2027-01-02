//! `kid` の採番（`SIGN-24`・`SIGN-27`）。材料は合成の値で、SHA-256 は試験専用の `ring`。

use std::cell::RefCell;

use super::kid::*;
use super::public_key::*;
use super::test_support::RingSha;
use crate::db_contract::SigningKeyId;
use crate::dpop::base64url;
use crate::dpop::thumbprint::Sha256Port;

/// 口に渡った入力を控える。
#[derive(Default)]
struct Recording(RefCell<Vec<Vec<u8>>>);

impl Sha256Port for Recording {
    fn digest(&self, input: &[u8]) -> [u8; 32] {
        self.0.borrow_mut().push(input.to_vec());
        RingSha.digest(input)
    }
}

fn es_key(x: u8, y: u8) -> SigningPublicKey {
    let mut p = [0x04; 65];
    p[1..33].fill(x);
    p[33..].fill(y);
    SigningPublicKey::es256(p).expect("point")
}

/// `e` は `[1, 0, e_tail]`（65537 以上）。
fn rs_key(n_tail: u8, e_tail: u8) -> SigningPublicKey {
    let mut n = vec![0x80; 384];
    n[383] = n_tail;
    SigningPublicKey::rs256(n, vec![1, 0, e_tail]).expect("rsa")
}

fn kid_of(key: &SigningPublicKey) -> SigningKeyId {
    derive_kid(key, &RingSha).expect("kid")
}

/// 試験の側で組み立てた期待の値。
fn expected(prefix: &str, canonical: &str) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, canonical.as_bytes());
    format!("{prefix}-{}", &base64url::encode(digest.as_ref())[..16])
}

#[test]
fn sign27_es256_kid_hashes_the_canonical_jwk_once() {
    let sha = Recording::default();
    let kid = derive_kid(&es_key(0x11, 0x22), &sha).expect("kid");
    let canonical = format!(
        r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
        base64url::encode(&[0x11; 32]),
        base64url::encode(&[0x22; 32]),
    );
    assert!(*sha.0.borrow() == [canonical.clone().into_bytes()], "input");
    assert!(kid.as_str() == expected("es256", &canonical), "kid");
}

#[test]
fn sign27_rsa_canonical_input_has_the_required_members_in_order() {
    // 短い合成の値。`e` は 65537。
    let canonical = rsa_canonical_input(&[0xfb, 0xff], &[0x01, 0x00, 0x01]);
    assert_eq!(canonical, r#"{"e":"AQAB","kty":"RSA","n":"-_8"}"#);
}

#[test]
fn sign27_rs256_kid_is_derived_from_the_canonical_jwk() {
    let mut n = vec![0x80; 384];
    n[383] = 0x01;
    let canonical = format!(
        r#"{{"e":"{}","kty":"RSA","n":"{}"}}"#,
        base64url::encode(&[0x01, 0x00, 0x03]),
        base64url::encode(&n),
    );
    let sha = Recording::default();
    let kid = derive_kid(&rs_key(0x01, 0x03), &sha).expect("kid");
    assert!(*sha.0.borrow() == [canonical.clone().into_bytes()], "input");
    assert!(kid.as_str() == expected("rs256", &canonical), "kid");
}

#[test]
fn sign27_kid_has_fixed_length_and_url_safe_characters() {
    for (key, prefix) in [(es_key(1, 2), "es256-"), (rs_key(1, 3), "rs256-")] {
        let kid = kid_of(&key);
        assert!(kid.as_str().starts_with(prefix), "prefix");
        assert_eq!(kid.as_str().len(), 22);
        let safe = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_');
        assert!(kid.as_str().bytes().all(safe), "characters");
    }
}

#[test]
fn sign24_same_key_gives_same_kid_and_any_changed_member_gives_another() {
    assert!(kid_of(&es_key(1, 2)) == kid_of(&es_key(1, 2)), "es same");
    assert!(kid_of(&rs_key(1, 3)) == kid_of(&rs_key(1, 3)), "rs same");
    assert!(kid_of(&es_key(1, 2)) != kid_of(&es_key(3, 2)), "x");
    assert!(kid_of(&es_key(1, 2)) != kid_of(&es_key(1, 3)), "y");
    assert!(kid_of(&rs_key(1, 3)) != kid_of(&rs_key(3, 3)), "n");
    assert!(kid_of(&rs_key(1, 3)) != kid_of(&rs_key(1, 5)), "e");
}

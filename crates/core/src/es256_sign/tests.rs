//! SIGN-1（64 バイトの部分）・SIGN-8・SECR-23・AGCR-27 を〔モック〕の範囲で確かめる。
//! 口は試験専用の `ring`（`crates/core/Cargo.toml` の既存の dev-dependency。本番の依存の木に入らない。DPOL-10・K7）で満たす。本番の実装の選びではない（本番の crate は `D-2026-12-17-5`。置き場は保留）。
//! 鍵は実行時に作り、固定値を置かない。

use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED,
    ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair, UnparsedPublicKey,
};

use super::*;

struct RingSigner {
    pair: EcdsaKeyPair,
    pair_asn1: EcdsaKeyPair,
    rng: SystemRandom,
}

impl RingSigner {
    fn new() -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .expect("generate key");
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .expect("load key");
        // SECR-30・SECR-33: PKCS#8 の複製を持たず、生成時に両方の鍵ペアを作って捨てる。
        let pair_asn1 =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
                .expect("load asn1 key");
        Self {
            pair,
            pair_asn1,
            rng,
        }
    }

    fn pair_asn1(&self) -> &EcdsaKeyPair {
        &self.pair_asn1
    }

    fn public(&self) -> Vec<u8> {
        self.pair.public_key().as_ref().to_vec()
    }
}

impl Es256SignPort for RingSigner {
    fn sign_es256(&self, input: &[u8]) -> Result<[u8; ES256_SIGNATURE_LEN], Es256SignPortFailed> {
        let sig = self
            .pair
            .sign(&self.rng, input)
            .map_err(|_| Es256SignPortFailed)?;
        sig.as_ref().try_into().map_err(|_| Es256SignPortFailed)
    }
}

struct Fixed(Result<[u8; ES256_SIGNATURE_LEN], Es256SignPortFailed>);

impl Es256SignPort for Fixed {
    fn sign_es256(&self, _: &[u8]) -> Result<[u8; ES256_SIGNATURE_LEN], Es256SignPortFailed> {
        self.0
    }
}

const INPUTS: [&[u8]; 3] = [b"a", b"header.payload", &[0xff; 300]];

fn verify(public: &[u8], input: &[u8], sig: &[u8]) -> bool {
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, public)
        .verify(input, sig)
        .is_ok()
}

#[test]
fn sign1_signature_is_64_bytes_and_verifies_independently() {
    let signer = RingSigner::new();
    let public = signer.public();
    for input in INPUTS {
        for _ in 0..30 {
            let sig = sign_es256(&signer, input).unwrap();
            assert_eq!(sig.as_bytes().len(), 64);
            assert_eq!(sig.r().len() + sig.s().len(), 64);
            assert!(verify(&public, input, sig.as_bytes()));
        }
    }
}

#[test]
fn sign1_flipped_byte_fails_verification() {
    let signer = RingSigner::new();
    let public = signer.public();
    let sig = sign_es256(&signer, b"x.y").unwrap();
    let mut bad = *sig.as_bytes();
    bad[10] ^= 1;
    assert!(!verify(&public, b"x.y", &bad));
}

#[test]
fn sign1_repeated_signatures_both_verify() {
    let signer = RingSigner::new();
    let public = signer.public();
    let a = sign_es256(&signer, b"x.y").unwrap();
    let b = sign_es256(&signer, b"x.y").unwrap();
    assert!(verify(&public, b"x.y", a.as_bytes()));
    assert!(verify(&public, b"x.y", b.as_bytes()));
}

#[test]
fn sign1_output_is_not_der() {
    let signer = RingSigner::new();
    let public = signer.public();
    let sig = sign_es256(&signer, b"x.y").unwrap();
    assert!(
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &public)
            .verify(b"x.y", sig.as_bytes())
            .is_err()
    );
    // 同じ鍵・入力の ASN.1 署名を 64 バイトに切り詰めても固定形式の検証を通らない。
    let der = signer
        .pair_asn1()
        .sign(&signer.rng, b"x.y")
        .expect("sign asn1");
    assert!(!verify(
        &public,
        b"x.y",
        &der.as_ref()[..ES256_SIGNATURE_LEN]
    ));
}

#[test]
fn sign8_port_failure_is_unavailable() {
    let port = Fixed(Err(Es256SignPortFailed));
    assert_eq!(
        sign_es256(&port, b"x").err(),
        Some(Es256SignError::Unavailable)
    );
}

#[test]
fn sign8_all_zero_r_or_s_is_unavailable() {
    let mut zero_r = [7u8; ES256_SIGNATURE_LEN];
    zero_r[..ES256_SCALAR_LEN].fill(0);
    let mut zero_s = [7u8; ES256_SIGNATURE_LEN];
    zero_s[ES256_SCALAR_LEN..].fill(0);
    for raw in [zero_r, zero_s, [0u8; ES256_SIGNATURE_LEN]] {
        assert_eq!(
            sign_es256(&Fixed(Ok(raw)), b"x").err(),
            Some(Es256SignError::Unavailable)
        );
    }
}

#[test]
fn secr23_agcr27_debug_is_fixed_string() {
    let sig = sign_es256(&Fixed(Ok([0xab; ES256_SIGNATURE_LEN])), b"x").unwrap();
    assert_eq!(format!("{sig:?}"), "Es256Signature(..)");
    assert_eq!(format!("{sig:#?}"), "Es256Signature(..)");
    assert_eq!(
        format!("{:?}", Es256SignError::Unavailable),
        "Es256SignError"
    );
    assert_eq!(format!("{:#?}", Es256SignPortFailed), "Es256SignPortFailed");
}

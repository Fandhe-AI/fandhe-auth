//! SIGN-2・SIGN-3・SIGN-8・SECR-23・AGCR-27 を〔モック〕の範囲で確かめる。
//! 口は試験専用の `aws-lc-rs`（`crates/core/Cargo.toml` の dev-dependency。本番の依存の木に入らない）で満たす。本番の実装の選びではない。
//! 鍵は実行時に作り、固定値を置かない。

use std::cell::Cell;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::{KeyPair, KeySize};
use aws_lc_rs::signature::{RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_SHA256, UnparsedPublicKey};

use super::*;

struct AwsLcRsa {
    pair: KeyPair,
    rng: SystemRandom,
    calls: Cell<usize>,
}

impl AwsLcRsa {
    fn new(size: KeySize) -> Self {
        Self {
            pair: KeyPair::generate(size).expect("generate key"),
            rng: SystemRandom::new(),
            calls: Cell::new(0),
        }
    }

    fn public_der(&self) -> Vec<u8> {
        use aws_lc_rs::signature::KeyPair as _;
        self.pair.public_key().as_ref().to_vec()
    }
}

/// PKCS#1 RSAPublicKey の DER から先頭の INTEGER（modulus）を読み、先頭の 0x00 を除く。試験専用。
fn modulus_from_pkcs1(der: &[u8]) -> Vec<u8> {
    fn len(d: &[u8]) -> (usize, usize) {
        if d[0] < 0x80 {
            (d[0] as usize, 1)
        } else {
            let n = (d[0] & 0x7f) as usize;
            let v = d[1..=n].iter().fold(0usize, |a, b| (a << 8) | *b as usize);
            (v, 1 + n)
        }
    }
    assert_eq!(der[0], 0x30);
    let (_, l) = len(&der[1..]);
    let rest = &der[1 + l..];
    assert_eq!(rest[0], 0x02);
    let (ilen, l) = len(&rest[1..]);
    let int = &rest[1 + l..1 + l + ilen];
    let int = if int[0] == 0 { &int[1..] } else { int };
    int.to_vec()
}

impl Rs256SignPort for AwsLcRsa {
    fn public_modulus(&self) -> Result<Vec<u8>, Rs256SignPortFailed> {
        Ok(modulus_from_pkcs1(&self.public_der()))
    }

    fn sign_rs256(&self, input: &[u8]) -> Result<Vec<u8>, Rs256SignPortFailed> {
        self.calls.set(self.calls.get() + 1);
        let mut buf = vec![0u8; self.pair.public_modulus_len()];
        self.pair
            .sign(&RSA_PKCS1_SHA256, &self.rng, input, &mut buf)
            .map_err(|_| Rs256SignPortFailed)?;
        Ok(buf)
    }
}

/// 合成の modulus と署名の出力を返す口（秘密ではない値の並び）。
struct Synthetic {
    modulus: Result<Vec<u8>, Rs256SignPortFailed>,
    sig: Result<Vec<u8>, Rs256SignPortFailed>,
    calls: Cell<usize>,
}

impl Synthetic {
    fn modulus(modulus: Vec<u8>) -> Self {
        Self {
            modulus: Ok(modulus),
            sig: Err(Rs256SignPortFailed),
            calls: Cell::new(0),
        }
    }
}

impl Rs256SignPort for Synthetic {
    fn public_modulus(&self) -> Result<Vec<u8>, Rs256SignPortFailed> {
        self.modulus.clone()
    }

    fn sign_rs256(&self, _: &[u8]) -> Result<Vec<u8>, Rs256SignPortFailed> {
        self.calls.set(self.calls.get() + 1);
        self.sig.clone()
    }
}

fn modulus_with(first: u8, rest: usize) -> Vec<u8> {
    let mut v = vec![first];
    v.extend(std::iter::repeat_n(0xa5, rest));
    v
}

const INPUTS: [&[u8]; 3] = [b"a", b"header.payload", &[0xff; 300]];

#[test]
fn sign3_rejects_real_2048_bit_key() {
    let port = AwsLcRsa::new(KeySize::Rsa2048);
    assert!(accept_rs256_key(&port).is_err());
    assert_eq!(port.calls.get(), 0);
}

#[test]
fn sign3_accepts_real_3072_bit_key_and_signature_verifies() {
    let port = AwsLcRsa::new(KeySize::Rsa3072);
    let key = accept_rs256_key(&port).unwrap();
    assert_eq!(key.public_modulus().len(), 384);
    assert_eq!(key.public_modulus().len(), port.pair.public_modulus_len());
    let der = port.public_der();
    for input in INPUTS {
        for _ in 0..30 {
            let sig = sign_rs256(&key, input).unwrap();
            assert_eq!(sig.as_bytes().len(), 384);
            UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, &der)
                .verify(input, sig.as_bytes())
                .unwrap();
        }
    }
}

#[test]
fn sign3_flipped_byte_fails_verification() {
    let port = AwsLcRsa::new(KeySize::Rsa3072);
    let key = accept_rs256_key(&port).unwrap();
    let der = port.public_der();
    let mut sig = sign_rs256(&key, b"header.payload")
        .unwrap()
        .as_bytes()
        .to_vec();
    sig[10] ^= 0x01;
    assert!(
        UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, &der)
            .verify(b"header.payload", &sig)
            .is_err()
    );
}

#[test]
fn sign3_modulus_bit_boundary() {
    // 3071 bit
    assert!(accept_rs256_key(&Synthetic::modulus(modulus_with(0x7f, 383))).is_err());
    // 3072 bit
    assert!(accept_rs256_key(&Synthetic::modulus(modulus_with(0x80, 383))).is_ok());
    // 先頭が 0
    assert!(accept_rs256_key(&Synthetic::modulus(modulus_with(0x00, 384))).is_err());
    // 空
    assert!(accept_rs256_key(&Synthetic::modulus(Vec::new())).is_err());
    // 2048 bit
    assert!(accept_rs256_key(&Synthetic::modulus(modulus_with(0xff, 255))).is_err());
    // 3065 bit（384 バイトでも拒否）
    let m = modulus_with(0x01, 383);
    assert_eq!(m.len(), 384);
    assert!(accept_rs256_key(&Synthetic::modulus(m)).is_err());
}

#[test]
fn sign3_modulus_unavailable_is_rejected() {
    let port = Synthetic {
        modulus: Err(Rs256SignPortFailed),
        sig: Err(Rs256SignPortFailed),
        calls: Cell::new(0),
    };
    assert!(accept_rs256_key(&port).is_err());
}

#[test]
fn sign8_port_failure_is_unavailable() {
    let port = Synthetic::modulus(modulus_with(0x80, 383));
    let key = accept_rs256_key(&port).unwrap();
    assert_eq!(
        sign_rs256(&key, b"x").unwrap_err(),
        Rs256SignError::Unavailable
    );
}

#[test]
fn sign8_wrong_length_output_is_unavailable() {
    for n in [383usize, 385, 256, 0] {
        let mut port = Synthetic::modulus(modulus_with(0x80, 383));
        port.sig = Ok(vec![1; n]);
        let key = accept_rs256_key(&port).unwrap();
        assert_eq!(
            sign_rs256(&key, b"x").unwrap_err(),
            Rs256SignError::Unavailable
        );
    }
    let mut port = Synthetic::modulus(modulus_with(0x80, 383));
    port.sig = Ok(vec![1; 384]);
    let key = accept_rs256_key(&port).unwrap();
    assert!(sign_rs256(&key, b"x").is_ok());
}

#[test]
fn sign3_rejected_keys_never_reach_signing() {
    let real = AwsLcRsa::new(KeySize::Rsa2048);
    let synth: Vec<Synthetic> = [
        modulus_with(0x7f, 383),
        modulus_with(0x00, 384),
        modulus_with(0xff, 255),
        Vec::new(),
    ]
    .into_iter()
    .map(Synthetic::modulus)
    .collect();
    assert!(accept_rs256_key(&real).is_err());
    for p in &synth {
        assert!(accept_rs256_key(p).is_err());
    }
    let total: usize = real.calls.get() + synth.iter().map(|p| p.calls.get()).sum::<usize>();
    assert_eq!(total, 0);
}

#[test]
fn secr23_agcr27_debug_is_fixed_string() {
    let port = Synthetic::modulus(modulus_with(0x80, 383));
    let key = accept_rs256_key(&port).unwrap();
    let mut ok = Synthetic::modulus(modulus_with(0x80, 383));
    ok.sig = Ok(vec![7; 384]);
    let key2 = accept_rs256_key(&ok).unwrap();
    let sig = sign_rs256(&key2, b"x").unwrap();
    for (got, want) in [
        (format!("{key:?}"), "Rs256SigningKey(..)"),
        (format!("{key:#?}"), "Rs256SigningKey(..)"),
        (format!("{sig:?}"), "Rs256Signature(..)"),
        (format!("{sig:#?}"), "Rs256Signature(..)"),
        (format!("{:?}", Rs256KeyRejected), "Rs256KeyRejected"),
        (format!("{:#?}", Rs256KeyRejected), "Rs256KeyRejected"),
        (
            format!("{:?}", Rs256SignError::Unavailable),
            "Rs256SignError",
        ),
        (format!("{:#?}", Rs256SignPortFailed), "Rs256SignPortFailed"),
    ] {
        assert_eq!(got, want);
    }
}

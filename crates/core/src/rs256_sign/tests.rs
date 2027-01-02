//! SIGN-2・SIGN-3・SIGN-8・SECR-23・AGCR-27 を〔モック〕の範囲で確かめる。
//! 口は合成の値（秘密ではない並び）で満たし、暗号の依存を core に足さない。実鍵の検証は `jws_verify::generated_key_tests`。
//! TODO(#1192): 本番の口の実装（置き場は DPOL-1・`LIB-15`・`D-2026-12-17-5` の (5)(c) が未決）。

use std::cell::Cell;

use super::*;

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
    // 3073 bit
    assert!(accept_rs256_key(&Synthetic::modulus(modulus_with(0x01, 384))).is_err());
    // 偶数
    let mut even = modulus_with(0x80, 383);
    even[383] = 0xa4;
    assert!(accept_rs256_key(&Synthetic::modulus(even)).is_err());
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
    let synth: Vec<Synthetic> = [
        modulus_with(0x7f, 383),
        modulus_with(0x00, 384),
        modulus_with(0xff, 255),
        Vec::new(),
    ]
    .into_iter()
    .map(Synthetic::modulus)
    .collect();
    for p in &synth {
        assert!(accept_rs256_key(p).is_err());
    }
    let total: usize = synth.iter().map(|p| p.calls.get()).sum::<usize>();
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

#[test]
fn key_keeps_modulus_seen_at_acceptance() {
    // 契約: 口は受理後に鍵を替えない。替えても key の modulus は受理時の値のまま（JWKS の `n` と署名の長さ検査の基準）。
    struct Rotating(Cell<bool>);
    impl Rs256SignPort for Rotating {
        fn public_modulus(&self) -> Result<Vec<u8>, Rs256SignPortFailed> {
            let first = if self.0.get() { 0xff } else { 0x80 };
            Ok(modulus_with(first, 383))
        }
        fn sign_rs256(&self, _: &[u8]) -> Result<Vec<u8>, Rs256SignPortFailed> {
            Ok(vec![1; 384])
        }
    }
    let port = Rotating(Cell::new(false));
    let key = accept_rs256_key(&port).unwrap();
    let before = key.public_modulus().to_vec();
    port.0.set(true);
    assert_eq!(key.public_modulus(), before.as_slice());
}

#[test]
fn sign3_signature_bytes_pass_through_for_each_input() {
    let mut port = Synthetic::modulus(modulus_with(0x80, 383));
    port.sig = Ok(vec![9; 384]);
    let key = accept_rs256_key(&port).unwrap();
    for input in INPUTS {
        let sig = sign_rs256(&key, input).unwrap();
        assert_eq!(sig.as_bytes(), &[9u8; 384][..]);
    }
    assert_eq!(port.calls.get(), INPUTS.len());
}

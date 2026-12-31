//! 公開鍵の型の境界（`SIGN-3`）と、`Debug` が値を出さないこと（`SECR-23`）。材料は合成の値。

use super::public_key::*;
use crate::signing_alg::SigningAlg;

fn point(first: u8, rest: u8) -> [u8; ES256_POINT_LEN] {
    let mut p = [rest; ES256_POINT_LEN];
    p[0] = first;
    p
}

/// ビット長 `bits` の合成の modulus。
fn modulus(bits: usize) -> Vec<u8> {
    let mut v = vec![0xa5; bits.div_ceil(8)];
    v[0] = 1 << ((bits - 1) % 8);
    v
}

#[test]
fn es256_accepts_only_uncompressed_nonzero_points() {
    let key = SigningPublicKey::es256(point(0x04, 0x11)).expect("point");
    assert_eq!(key.alg(), SigningAlg::Es256);
    assert!(matches!(key.view(), PublicKeyView::Es256 { .. }));
    for bad in [point(0x02, 0x11), point(0x00, 0x11), point(0x04, 0x00)] {
        assert_eq!(SigningPublicKey::es256(bad).err(), Some(PublicKeyRejected));
    }
}

#[test]
fn sign3_rs256_accepts_3072_bits_and_rejects_shorter_or_malformed() {
    let e = vec![0x01, 0x00, 0x01];
    let key = SigningPublicKey::rs256(modulus(3072), e.clone()).expect("3072");
    assert_eq!(key.alg(), SigningAlg::Rs256);
    let mut leading_zero = vec![0];
    leading_zero.extend(modulus(3072));
    for bad in [Vec::new(), leading_zero, modulus(3071), modulus(2048)] {
        assert!(SigningPublicKey::rs256(bad, e.clone()).is_err());
    }
    for bad in [Vec::new(), vec![0x00, 0x01]] {
        assert!(SigningPublicKey::rs256(modulus(3072), bad).is_err());
    }
}

#[test]
fn secr23_debug_does_not_show_key_material() {
    let es = SigningPublicKey::es256(point(0x04, 0x11)).expect("point");
    let rs = SigningPublicKey::rs256(modulus(3072), vec![0x03]).expect("rsa");
    assert_eq!(format!("{es:?}"), "SigningPublicKey(..)");
    assert_eq!(format!("{rs:?}"), "SigningPublicKey(..)");
    assert_eq!(format!("{PublicKeyRejected:?}"), "PublicKeyRejected");
}

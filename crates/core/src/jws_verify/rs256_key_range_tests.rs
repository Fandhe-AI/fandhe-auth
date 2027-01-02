//! RS256 の公開鍵の受け入れの範囲を、作る側・検証側・署名側で同じ表で確かめる（SIGN-2・SIGN-3・DPOL-47）。
//! 材料は合成の値。各負例は条件を 1 つだけ破る。失敗の表示は例の名前だけ（SECR-23）。

use super::signature_stage::*;
use crate::jws_issue::test_support::kid;
use crate::rs256_sign::{Rs256SignPort, Rs256SignPortFailed, accept_rs256_key};
use crate::signing_key_management::public_key::SigningPublicKey;

/// ビット長 `bits` の奇数の合成の modulus。
fn modulus(bits: usize) -> Vec<u8> {
    let mut v = vec![0xa5; bits.div_ceil(8)];
    v[0] = 1 << ((bits - 1) % 8);
    if let Some(last) = v.last_mut() {
        *last |= 1;
    }
    v
}

fn moduli() -> Vec<(&'static str, Vec<u8>, bool)> {
    let mut leading_zero = vec![0];
    leading_zero.extend(modulus(3072));
    let mut even = modulus(3072);
    if let Some(last) = even.last_mut() {
        *last &= !1;
    }
    vec![
        ("3072", modulus(3072), true),
        ("empty", Vec::new(), false),
        ("leading zero", leading_zero, false),
        ("3071", modulus(3071), false),
        ("2048", modulus(2048), false),
        ("3073", modulus(3073), false),
        ("4096", modulus(4096), false),
        ("even", even, false),
    ]
}

fn exponents() -> Vec<(&'static str, Vec<u8>, bool)> {
    // 33 byte の 2^256+1。
    let mut over = vec![0; 33];
    over[0] = 1;
    over[32] = 1;
    vec![
        ("65537", vec![1, 0, 1], true),
        ("65539", vec![1, 0, 3], true),
        ("2^256-1", vec![0xff; 32], true),
        ("empty", Vec::new(), false),
        ("leading zero", vec![0, 1, 0, 1], false),
        ("1", vec![1], false),
        ("3", vec![3], false),
        ("65535", vec![0xff, 0xff], false),
        ("2", vec![2], false),
        ("65536", vec![1, 0, 0], false),
        ("2^256+1", over, false),
    ]
}

fn verify_key(n: &[u8], e: &[u8]) -> Result<VerifyKey, VerifyKeyRejected> {
    VerifyKey::rs256(kid("rs-1"), n.to_vec(), e.to_vec())
}

#[test]
fn sign3_public_key_and_verify_key_accept_the_same_range() {
    let mut wrong = Vec::new();
    for (name, n, ok) in moduli() {
        if SigningPublicKey::rs256(n.clone(), vec![1, 0, 1]).is_ok() != ok {
            wrong.push(("public key", "modulus", name));
        }
        let expected = (!ok).then_some(VerifyKeyRejected::ModulusInvalid);
        if verify_key(&n, &[1, 0, 1]).err() != expected {
            wrong.push(("verify key", "modulus", name));
        }
    }
    for (name, e, ok) in exponents() {
        if SigningPublicKey::rs256(modulus(3072), e.clone()).is_ok() != ok {
            wrong.push(("public key", "exponent", name));
        }
        let expected = (!ok).then_some(VerifyKeyRejected::ExponentInvalid);
        if verify_key(&modulus(3072), &e).err() != expected {
            wrong.push(("verify key", "exponent", name));
        }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}

#[test]
fn verify_key_reports_the_modulus_first() {
    assert_eq!(
        verify_key(&modulus(2048), &[1]).err(),
        Some(VerifyKeyRejected::ModulusInvalid)
    );
}

/// modulus だけを返す署名の口。
struct ModulusOnly(Vec<u8>);

impl Rs256SignPort for ModulusOnly {
    fn public_modulus(&self) -> Result<Vec<u8>, Rs256SignPortFailed> {
        Ok(self.0.clone())
    }

    fn sign_rs256(&self, _: &[u8]) -> Result<Vec<u8>, Rs256SignPortFailed> {
        Err(Rs256SignPortFailed)
    }
}

#[test]
fn sign3_signing_port_modulus_has_the_same_range() {
    let wrong: Vec<_> = moduli()
        .into_iter()
        .filter(|(_, n, ok)| accept_rs256_key(&ModulusOnly(n.clone())).is_ok() != *ok)
        .map(|(name, ..)| name)
        .collect();
    assert!(wrong.is_empty(), "{wrong:?}");
}

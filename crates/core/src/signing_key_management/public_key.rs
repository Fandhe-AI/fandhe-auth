//! 署名鍵の公開の成分の型。秘密の成分の欄は無い（`SIGN-18`・`SECR-5`）。
//!
//! 方式は列挙子だけで決まり、文字列から導かない（`SIGN-4`・`SIGN-6`）。曲線上の点かは見ない（暗号は自作しない）。

use core::fmt;

use crate::rs256_sign::modulus_is_acceptable;
use crate::signing_alg::SigningAlg;

/// 公開鍵の形が受け入れられない。理由の細目を運ばない（`AGCR-27`）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct PublicKeyRejected;

impl fmt::Debug for PublicKeyRejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PublicKeyRejected")
    }
}

#[derive(Clone, PartialEq, Eq)]
enum Material {
    Es256 { point: [u8; 65] },
    Rs256 { modulus: Vec<u8>, exponent: Vec<u8> },
}

/// 公開の成分の読み取り。
pub(crate) enum PublicKeyView<'a> {
    Es256 {
        point: &'a [u8; 65],
    },
    /// big-endian・先頭 0 なし。
    Rs256 {
        modulus: &'a [u8],
        exponent: &'a [u8],
    },
}

/// 形を検めた公開鍵。欄は非公開で、作れるのは [`SigningPublicKey::es256`]・[`SigningPublicKey::rs256`] だけ。
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct SigningPublicKey(Material);

impl SigningPublicKey {
    /// 先頭が `0x04` でない点と、座標が全て 0 の点は拒否する。
    pub(crate) fn es256(point: [u8; 65]) -> Result<Self, PublicKeyRejected> {
        if point[0] != 0x04 || point[1..].iter().all(|b| *b == 0) {
            return Err(PublicKeyRejected);
        }
        Ok(Self(Material::Es256 { point }))
    }

    /// modulus は 3072 bit 以上の奇数で先頭 0 なし（`SIGN-3`）。exponent は空・先頭 0・1・偶数を拒否する
    /// （1 の鍵の署名は秘密鍵なしで作れる）。残る `e` の値の範囲と modulus の上限は未決（`docs/records/task-348-key-management.md` の 7 節）。
    pub(crate) fn rs256(modulus: Vec<u8>, exponent: Vec<u8>) -> Result<Self, PublicKeyRejected> {
        let odd_above_one = exponent.first().is_some_and(|b| *b != 0)
            && exponent.last().is_some_and(|b| b & 1 == 1)
            && exponent != [1];
        let odd_modulus = modulus.last().is_some_and(|b| b & 1 == 1);
        if !modulus_is_acceptable(&modulus) || !odd_modulus || !odd_above_one {
            return Err(PublicKeyRejected);
        }
        Ok(Self(Material::Rs256 { modulus, exponent }))
    }

    pub(crate) fn alg(&self) -> SigningAlg {
        match self.0 {
            Material::Es256 { .. } => SigningAlg::Es256,
            Material::Rs256 { .. } => SigningAlg::Rs256,
        }
    }

    pub(crate) fn view(&self) -> PublicKeyView<'_> {
        match &self.0 {
            Material::Es256 { point } => PublicKeyView::Es256 { point },
            Material::Rs256 { modulus, exponent } => PublicKeyView::Rs256 { modulus, exponent },
        }
    }
}

// SECR-23: 鍵の値を出さない固定の文字列。
impl fmt::Debug for SigningPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SigningPublicKey(..)")
    }
}

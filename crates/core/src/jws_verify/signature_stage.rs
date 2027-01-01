//! 署名の段（SIGN-5・SIGN-6。TASK-353 の 4/8）。
//!
//! 役割: ヘッダの段を通ったトークンの `kid` で鍵の集合から鍵を 1 つ引き、鍵の方式が登録の方式と同じことを確かめ、
//! 署名の長さを見て、口へ検証を渡す。鍵は組込み先が型付きで渡す [`VerifyKeySet`] だけから引く
//! （ヘッダの `jwk`・`jku`・`x5u`・`x5c` から鍵を取る口は置かない。SIGN-16）。鍵の方式は列挙子だけで決まる（SIGN-6）。
//! 暗号は自作せず口で受ける（DPOL-47・LIB-21）。本番の口は ES256 が TODO(#7172)、RS256 が TODO(#8434)（`docs/records/task-348-key-management.md` の 11 節）。
//! `typ` は `alg` の直後、`kid` を引く前に照合する（SIGN-10・SIGN-14・SIGN-15）。範囲外: JWKS の JSON の解析。`iss`・`aud`・`exp` はクレームの段（`claims_stage`）。
//! [`SignatureChecked`] は署名の段を通ったことだけを表し、受理ではない（ACPT-7）。
//! 置き場と名前は提案で、人の確認待ち（`LIB-15`・`D-2026-12-03-20`）。

use core::fmt;

use super::{AlgAllowlist, VerifyRejection, parse_header};
use crate::db_contract::SigningKeyId;
use crate::dpop::base64url;
use crate::dpop::{Es256VerifyPort, SignatureRejected, UNCOMPRESSED_POINT_LEN};
use crate::es256_sign::ES256_SIGNATURE_LEN;
use crate::jws_issue::TokenKind;
use crate::rs256_sign::{Rs256PublicKeyDefect, rs256_public_key_defect};
use crate::signing_alg::SigningAlg;

/// 鍵の集合・鍵の作成を拒んだ区分。入力の値は運ばない。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum VerifyKeyRejected {
    /// 集合が空。
    EmptySet,
    /// 同じ `kid` が 2 つ以上ある（選択が曖昧になる）。
    DuplicateKid,
    /// EC の点が `0x04` で始まる非圧縮の形でない。
    PointInvalid,
    /// RSA の modulus が 3072 bit の奇数でない、または先頭 0（SIGN-3）。
    ModulusInvalid,
    /// RSA の exponent が 65537 以上 2^256 未満の奇数でない、または先頭 0。
    ExponentInvalid,
}

impl fmt::Debug for VerifyKeyRejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::EmptySet => "EmptySet",
            Self::DuplicateKid => "DuplicateKid",
            Self::PointInvalid => "PointInvalid",
            Self::ModulusInvalid => "ModulusInvalid",
            Self::ExponentInvalid => "ExponentInvalid",
        })
    }
}

// 非圧縮の点の長さ（口の型と同じ）。
const _: () = assert!(UNCOMPRESSED_POINT_LEN == 65);

enum Material {
    Es256 { point: [u8; 65] },
    Rs256 { modulus: Vec<u8>, exponent: Vec<u8> },
}

/// 検証用の公開鍵 1 つ。方式は材料の列挙子だけで決まり、文字列で上書きする口は無い（SIGN-6）。
pub(crate) struct VerifyKey {
    kid: SigningKeyId,
    material: Material,
}

impl VerifyKey {
    /// 非圧縮の点 `0x04‖x‖y`。曲線上の点かは口が確かめる。
    pub(crate) fn es256(kid: SigningKeyId, point: [u8; 65]) -> Result<Self, VerifyKeyRejected> {
        if point[0] != 0x04 {
            return Err(VerifyKeyRejected::PointInvalid);
        }
        Ok(Self {
            kid,
            material: Material::Es256 { point },
        })
    }

    /// big-endian・先頭 0 なし。受け入れる範囲は作る側と同じ [`rs256_public_key_defect`]。
    pub(crate) fn rs256(
        kid: SigningKeyId,
        modulus: Vec<u8>,
        exponent: Vec<u8>,
    ) -> Result<Self, VerifyKeyRejected> {
        match rs256_public_key_defect(&modulus, &exponent) {
            Some(Rs256PublicKeyDefect::Modulus) => return Err(VerifyKeyRejected::ModulusInvalid),
            Some(Rs256PublicKeyDefect::Exponent) => return Err(VerifyKeyRejected::ExponentInvalid),
            None => {}
        }
        Ok(Self {
            kid,
            material: Material::Rs256 { modulus, exponent },
        })
    }

    pub(crate) fn alg(&self) -> SigningAlg {
        match self.material {
            Material::Es256 { .. } => SigningAlg::Es256,
            Material::Rs256 { .. } => SigningAlg::Rs256,
        }
    }
}

// SECR-23: 鍵の材料・kid を出さない固定の文字列。
impl fmt::Debug for VerifyKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VerifyKey(..)")
    }
}

/// 検証用の鍵の集合。空と `kid` の重複を作る時点で拒む。`Default`・`Deserialize`・追加の口は置かない（DPOL-28）。
pub(crate) struct VerifyKeySet {
    keys: Vec<VerifyKey>,
}

impl VerifyKeySet {
    pub(crate) fn new(keys: Vec<VerifyKey>) -> Result<Self, VerifyKeyRejected> {
        if keys.is_empty() {
            return Err(VerifyKeyRejected::EmptySet);
        }
        for (i, k) in keys.iter().enumerate() {
            if keys[..i].iter().any(|o| o.kid == k.kid) {
                return Err(VerifyKeyRejected::DuplicateKid);
            }
        }
        Ok(Self { keys })
    }

    fn find(&self, kid: &str) -> Option<&VerifyKey> {
        self.keys.iter().find(|k| k.kid.as_str() == kid)
    }
}

impl fmt::Debug for VerifyKeySet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VerifyKeySet(..)")
    }
}

/// RS256（RSASSA-PKCS1-v1_5・SHA-256）の検証だけを受ける口。
///
/// 実装の契約（型では縛れない）: `signing_input` は SHA-256 を掛ける前の値で、内部で 1 回だけ掛ける。
/// 合ったときだけ `Ok`。それ以外は理由によらず [`SignatureRejected`]。既定の実装は置かない（HOST-23）。
pub(crate) trait Rs256VerifyPort {
    fn verify_rs256(
        &self,
        modulus: &[u8],
        exponent: &[u8],
        signing_input: &[u8],
        signature: &[u8],
    ) -> Result<(), SignatureRejected>;
}

/// 2 つの方式の検証の口。
pub(crate) struct VerifyPorts<'a> {
    pub(crate) es256: &'a dyn Es256VerifyPort,
    pub(crate) rs256: &'a dyn Rs256VerifyPort,
}

/// 署名の段を通った印。受理ではない（ACPT-7）。作れるのは [`AlgAllowlist::verify_compact`] だけ。
pub(crate) struct SignatureChecked<'t> {
    alg: SigningAlg,
    kind: TokenKind,
    payload: &'t str,
}

impl<'t> SignatureChecked<'t> {
    pub(crate) fn alg(&self) -> SigningAlg {
        self.alg
    }

    /// 照合に使った設定の種別。別の種別の設定への流用を拒むために持つ（SIGN-10）。
    pub(crate) fn kind(&self) -> TokenKind {
        self.kind
    }

    /// 署名の部が確かめた、未解析のペイロードの部（base64url）。
    pub(crate) fn payload_part(&self) -> &'t str {
        self.payload
    }
}

// SECR-23: ペイロードを出さない。ペイロードの部は後続のクレームの段が読む。
impl fmt::Debug for SignatureChecked<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignatureChecked")
            .field("alg", &self.alg)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl AlgAllowlist {
    /// ヘッダの段に続けて `kid` の照合・方式の突き合わせ・署名の検証を行う。順序は固定で、返る理由が区分を決める。
    /// 分岐は登録の方式で行い、ヘッダの文字列では分けない（SIGN-5・SIGN-6・RFC 8725 3.1）。
    pub(crate) fn verify_compact<'t>(
        &self,
        token: &'t str,
        keys: &VerifyKeySet,
        ports: &VerifyPorts<'_>,
    ) -> Result<SignatureChecked<'t>, VerifyRejection> {
        let header = parse_header(token)?;
        let alg = self.check(header.alg.as_deref().unwrap_or(""))?;
        // SIGN-10・SIGN-14・SIGN-15: 期待値は種別から引き、バイト列の完全一致だけを通す。欠落・文字列でない値も拒む。
        if header.typ.as_deref() != Some(self.kind.typ()) {
            return Err(VerifyRejection::TypMismatch);
        }
        // SIGN-16: 禁止のヘッダ項目は鍵を引く前に拒み、鍵の集合も口も使わない。
        if header.forbidden {
            return Err(VerifyRejection::ForbiddenHeader);
        }
        let key = header
            .kid
            .as_deref()
            .and_then(|k| keys.find(k))
            .ok_or(VerifyRejection::UnknownKid)?;
        if key.alg() != alg {
            return Err(VerifyRejection::KeyAlgMismatch);
        }
        // 部の数は parse_header が確かめ済み。署名の入力は受信したバイト列のまま。
        let (signing_input, sig_part) = token.rsplit_once('.').ok_or(VerifyRejection::Malformed)?;
        let payload = signing_input
            .split_once('.')
            .map(|(_, p)| p)
            .ok_or(VerifyRejection::Malformed)?;
        let sig = base64url::decode(sig_part.as_bytes()).ok_or(VerifyRejection::Malformed)?;
        let verdict = match &key.material {
            Material::Es256 { point } => {
                let sig: &[u8; ES256_SIGNATURE_LEN] = sig
                    .as_slice()
                    .try_into()
                    .map_err(|_| VerifyRejection::BadSignature)?;
                ports
                    .es256
                    .verify_es256(point, signing_input.as_bytes(), sig)
            }
            Material::Rs256 { modulus, exponent } => {
                if sig.len() != modulus.len() {
                    return Err(VerifyRejection::BadSignature);
                }
                ports
                    .rs256
                    .verify_rs256(modulus, exponent, signing_input.as_bytes(), &sig)
            }
        };
        verdict.map_err(|_| VerifyRejection::BadSignature)?;
        Ok(SignatureChecked {
            alg,
            kind: self.kind,
            payload,
        })
    }
}

//! D7: 署名の検証（AGCR-17）。proof の `jwk` の公開鍵に対して検証し、クレームの意味の検査より前に走らせる。
//!
//! 順序は型で縛る。後段（D8・D9・D11・D12 以降）が受け取るのは [`SignedProof`] で、作れるのは
//! [`verify_proof_signature`] だけである。通った値は署名が合ったことだけを表し、proof の受理ではない（ACPT-7）。
//! 暗号は自作せず（DPOL-47・LIB-21）、検証は口 [`Es256VerifyPort`] で受ける。本番の実装は人が crate を選んだ後に置く。
//! 検証を省く実装・設定・feature は作らない（DPOL-30〜DPOL-32）。

use core::fmt;

use super::DpopError;
use super::claims::{ProofClaims, check_required_claims};
use super::compact::CompactProof;
use super::header::{ES256_SIGNATURE_LEN, check_alg, check_typ};
use super::jwk::{EC_COORD_LEN, ProofKey, check_jwk};

/// 非圧縮の点 `0x04‖x‖y` の長さ。
pub(crate) const UNCOMPRESSED_POINT_LEN: usize = 1 + 2 * EC_COORD_LEN;

/// 口が署名を拒否した。理由の細目を運ばない（AGCR-27）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SignatureRejected;

/// ES256（P-256・SHA-256・`r‖s` 64 バイト）の検証だけを受ける口。
///
/// 実装の契約（型では縛れない）:
/// - 点が曲線上に無い・無限遠点・座標が範囲外のときは拒否する。
/// - `r`・`s` が 0 または位数以上のときは拒否する。
/// - `signing_input` は SHA-256 を掛ける前の値で、内部で 1 回だけ掛ける（呼び出し側は掛けない）。
pub(crate) trait Es256VerifyPort {
    /// 合ったときだけ `Ok`。それ以外は理由によらず [`SignatureRejected`]。
    fn verify_es256(
        &self,
        public_key: &[u8; UNCOMPRESSED_POINT_LEN],
        signing_input: &[u8],
        signature: &[u8; ES256_SIGNATURE_LEN],
    ) -> Result<(), SignatureRejected>;
}

/// D3〜D7 を通った proof の鍵とクレーム。フィールドは非公開で、作れるのは [`verify_proof_signature`] だけ。
///
/// 後段の意味の検査（D8・D9・D11・D12 以降）は [`ProofClaims`] ではなく `&SignedProof` を受け取る。
pub(crate) struct SignedProof {
    key: ProofKey,
    claims: ProofClaims,
}

impl SignedProof {
    /// 署名を検証した公開鍵。
    pub(crate) fn key(&self) -> &ProofKey {
        &self.key
    }

    /// 署名の対象だったクレーム。意味はまだ検査していない。
    pub(crate) fn claims(&self) -> &ProofClaims {
        &self.claims
    }
}

// AGCR-27: 値の一部も出さない固定の文字列。
impl fmt::Debug for SignedProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SignedProof(..)")
    }
}

/// D3〜D7 を実行する。署名の検証は、クレームの意味を見る前に必ず走る（AGCR-17）。
///
/// 鍵・署名・クレームは同じ `proof` から取り出す（別々に受けて取り違えさせない）。署名の入力は受信した
/// バイト列のままで、JSON から作り直さない。口の拒否は全て [`DpopError::Signature`]。
pub(crate) fn verify_proof_signature(
    proof: &CompactProof<'_>,
    max_jti_len: usize,
    port: &dyn Es256VerifyPort,
) -> Result<SignedProof, DpopError> {
    check_typ(proof)?;
    let signature = check_alg(proof)?;
    let key = check_jwk(proof)?;
    let claims = check_required_claims(proof, max_jti_len)?;
    let mut point = [0u8; UNCOMPRESSED_POINT_LEN];
    point[0] = 0x04;
    point[1..=EC_COORD_LEN].copy_from_slice(key.x());
    point[1 + EC_COORD_LEN..].copy_from_slice(key.y());
    port.verify_es256(&point, proof.signing_input(), signature)
        .map_err(|_| DpopError::Signature)?;
    Ok(SignedProof { key, claims })
}

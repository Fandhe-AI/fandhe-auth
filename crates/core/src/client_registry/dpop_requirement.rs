//! DPoP 必須の登録で、証明の無い要求を拒否する判定（`OCL-12`・`AGCR-2`。TASK-301 の 4/4。#1157）。
//!
//! 判定が読む登録の値は `dpop_required()` だけで、`client_id`・種別・grant の種類では分岐しない。判定を飛ばす引数・設定・既定値は置かない（`HOST-23`）。
//! 証明の検証（`AGCR-11`〜`AGCR-24`）は別の module の範囲で、この module は検証部を参照しない（繋げていない）。
//! 対外の種類への写しと応答の形は決めない。発行の経路への結線は TODO(TASK-423)。暗号と比較は持たない（`DPOL-47`）。

use super::ClientRegistration;

/// 要求に DPoP の証明があるか。
///
/// `Present` は DPoP ヘッダの値が 1 個以上あることだけを表し、中身（空・不正・複数）は判定しない。
/// 要求からの取り出しは組込み先で、本体は HTTP を受けない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PresentedDpopProof {
    Absent,
    Present,
}

/// 拒否の種類。値・登録・`client_id` は持たない（`AGCR-27`・`SECR-23`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DpopRequirementRejection {
    /// DPoP 必須の登録に証明が無い。発行は 0 件。
    ProofMissing,
}

/// DPoP 必須の登録で証明が無い要求を拒否する。交換・refresh のどちらにも同じ規則が掛かる。
///
/// `Ok` は証明の受理でも発行の許可でもない。`Present` なら呼び出し側は検証部（`AGCR-11`〜`AGCR-24`）を必ず通す。
/// DPoP 不要の登録に証明が付いた場合の扱いは範囲外（〔提案〕）で、`Ok` は証明を無視してよいという意味ではない。
pub(crate) fn require_dpop_proof(
    reg: &ClientRegistration,
    proof: PresentedDpopProof,
) -> Result<(), DpopRequirementRejection> {
    match proof {
        PresentedDpopProof::Absent if reg.dpop_required() => {
            Err(DpopRequirementRejection::ProofMissing)
        }
        PresentedDpopProof::Absent | PresentedDpopProof::Present => Ok(()),
    }
}

#[cfg(test)]
mod tests;

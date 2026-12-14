//! D8: `htm` と要求の HTTP メソッドの完全一致（AGCR-18）。
//!
//! 入力は [`SignedProof`] だけで、署名の検証（D7）より前には呼べない（AGCR-17）。
//! 比べるのは復号後の文字列のバイト列で、大文字小文字・空白・前方一致の緩めはしない。
//! 外す引数・設定・feature は作らない（DPOL-30〜DPOL-32）。通ったことは proof の受理ではない（ACPT-7）。

use super::DpopError;
use super::signature::SignedProof;

/// D8: `htm` が `request_method`（組込み先が渡す実際の要求のメソッド）と完全一致かを見る。
///
/// 拒否は [`DpopError::Htm`]。空の `request_method` は安全側の追加で拒否する（人の確認待ち。TASK-431・AGCR-29）。
pub(crate) fn check_htm(signed: &SignedProof, request_method: &str) -> Result<(), DpopError> {
    if request_method.is_empty() || signed.claims().htm() != request_method {
        return Err(DpopError::Htm);
    }
    Ok(())
}

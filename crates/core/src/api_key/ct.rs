//! 固定長のバイト列の定数時間の比較（`AMTH-17`・`DPOL-47`）。
//!
//! 比較は自作せず `subtle` の `ConstantTimeEq` に任せる（`DPOL-47`: 暗号の基本処理を自作しない）。長さは型で固定する。
//! 時間差は測っていない（コードの読みだけ）。許容値は測って決める持ち越し（追跡先 `TASK-766`・#5660）。

use subtle::ConstantTimeEq;

/// 同じ長さの 2 つの配列が等しいか。`subtle` の `ct_eq` で全バイトを比べる。
pub(super) fn ct_eq<const N: usize>(a: &[u8; N], b: &[u8; N]) -> bool {
    bool::from(a.as_slice().ct_eq(b.as_slice()))
}

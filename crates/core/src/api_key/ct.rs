//! 固定長のバイト列の定数時間の比較（`AMTH-17`・`DPOL-47`）。
//!
//! 全バイトの差を `|` で畳んでから 0 と比べ、長さは型で固定するので分岐しない。`black_box` は最適化を抑える
//! best-effort で保証ではなく、時間差は測っていない（コードの読みだけ）。許容値は測って決める持ち越し。

use core::hint::black_box;

/// 同じ長さの 2 つの配列が等しいか。早期の脱出も短絡の比較も持たない。
pub(super) fn ct_eq<const N: usize>(a: &[u8; N], b: &[u8; N]) -> bool {
    let mut diff = 0u8;
    for i in 0..N {
        diff |= a[i] ^ b[i];
    }
    matches!(black_box(diff), 0)
}

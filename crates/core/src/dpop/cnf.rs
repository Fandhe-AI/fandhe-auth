//! D13: `cnf.jkt` は署名を検証した proof の鍵の RFC 7638 thumbprint と完全一致（AGCR-22）。
//!
//! 入力は [`SignedProof`] だけで、署名の検証（D7）より前には呼べない（AGCR-17）。SHA-256 は自作せず
//! 口 [`Sha256Port`] で受ける（DPOL-47・LIB-21）。外す引数・設定・feature は作らない（DPOL-30〜DPOL-32）。
//! `cnf` を取り出し、`jkt` が無い場合を `None` に畳むのは呼び出し側（検証の入口・TASK-777）の責務。
//! 通ったことは proof の受理ではない（ACPT-7）。一定時間の比較は未測定で、自前の検査は人のレビューの対象
//! （TASK-431・AGCR-29。確認済みではない）。置き場（`crate-client` の予定）は人の確認待ちで、crate の外に出さない。

use super::DpopError;
use super::signature::SignedProof;
use super::thumbprint::{Sha256Port, key_thumbprint};

/// D13: `cnf_jkt`（アクセストークンの `cnf.jkt`）が proof の鍵の thumbprint と一致するかを見る。
///
/// `None`（`cnf` や `jkt` が無い。bearer のトークン）・別の鍵・表記の揺れ（空・パディング・長さ違い・
/// 標準の alphabet・大文字小文字違い）は全て拒否する。`cnf_jkt` は復号せず、正準の文字列と比べる。
/// 拒否は全て [`DpopError::CnfJkt`]（入力の値を運ばない。AGCR-27・SECR-23）。
// TODO(TASK-777): 検証の入口が資源の経路でだけ呼ぶ。
pub(crate) fn check_cnf_jkt(
    signed: &SignedProof,
    cnf_jkt: Option<&str>,
    port: &dyn Sha256Port,
) -> Result<(), DpopError> {
    match cnf_jkt {
        Some(jkt) if key_thumbprint(signed.key(), port).matches_jkt(jkt) => Ok(()),
        _ => Err(DpopError::CnfJkt),
    }
}

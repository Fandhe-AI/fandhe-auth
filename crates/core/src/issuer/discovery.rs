//! discovery に載せる `issuer` の項目（`DPOL-48`・`OPRV-57`。TASK-780 2/6）。
//!
//! 名前・置き場は仮称で人の確認待ち（ACPT-7・`LIB-15`）。応答の型・経路・endpoint の URL は持たず（#3654・#3655）、
//! 本番の呼び出し元は無い。

use super::Issuer;

/// 項目の名前と値を返す。値は検査済みの発行者そのもの。生の文字列を受ける引数と、既定値は置かない。
#[must_use]
pub(crate) fn issuer_member(issuer: &Issuer) -> (&'static str, &str) {
    ("issuer", issuer.as_str())
}

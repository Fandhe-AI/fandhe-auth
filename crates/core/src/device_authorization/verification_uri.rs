//! `verification_uri` を発行者から組み立てる（`DGRT-1`・`DGRT-2`。TASK-411 7/8）。
//!
//! 名前・置き場は仮称で人の確認待ち（ACPT-7・`LIB-15`）。発行者は discovery の `issuer` と同じ値の
//! 検査済みの型（[`Issuer`]）で受ける（`OPRV-57`・`CLM-21`）。

use crate::issuer::Issuer;

/// `verification_uri` のパス（`DGRT-1`）。
pub(crate) const DEVICE_PATH: &str = "/device";

/// `<issuer>/device`（`DGRT-1`）。検査済みの型と固定の定数だけから作り、要求の値を混ぜる引数は持たない。
#[must_use]
pub(crate) fn verification_uri(issuer: &Issuer) -> String {
    format!("{}{DEVICE_PATH}", issuer.as_str())
}

#[cfg(test)]
mod tests;

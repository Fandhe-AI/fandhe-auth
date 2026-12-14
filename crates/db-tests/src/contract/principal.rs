//! 領域「本人」の契約テストの本体（骨組み）。
//!
//! `PrincipalStore` に操作が無く、単独のケースは置けない。本人の作成と件数の確かめは
//! 招待の表（`invitation`。ADB-6・AUDB-14）が持つ。

use crate::runner::Case;
use fandhe_auth_core::db_contract::PrincipalStore;

/// 本人の契約のケース表。0 件の間は実測なしで、契約の充足の根拠にならない（AUDB-6）。
pub fn cases<S: PrincipalStore>() -> Vec<Case<S>> {
    Vec::new()
}

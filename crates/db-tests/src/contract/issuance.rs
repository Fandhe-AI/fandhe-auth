//! 領域「冪等な発行」の契約テストの本体（骨組み。ケースは TASK-604 で足す）。

use crate::runner::Case;
use fandhe_auth_core::db_contract::IssuanceStore;

// TODO(TASK-604): ケースを足す。
/// 冪等な発行の契約のケース表。0 件の間は実測なしで、契約の充足の根拠にならない（AUDB-6）。
pub fn cases<S: IssuanceStore>() -> Vec<Case<S>> {
    Vec::new()
}

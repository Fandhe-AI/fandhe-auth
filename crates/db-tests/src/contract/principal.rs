//! 領域「本人」の契約テストの本体（骨組み。ケースは TASK-592 で足す）。

use crate::runner::Case;
use fandhe_auth_core::db_contract::PrincipalStore;

// TODO(TASK-592): ケースを足す。
/// 本人の契約のケース表。0 件の間は実測なしで、契約の充足の根拠にならない（AUDB-6）。
pub fn cases<S: PrincipalStore>() -> Vec<Case<S>> {
    Vec::new()
}

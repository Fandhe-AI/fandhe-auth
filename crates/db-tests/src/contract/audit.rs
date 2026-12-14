//! 領域「監査」の契約テストの本体（骨組み。ケースは TASK-601 で足す）。

use crate::runner::Case;
use fandhe_auth_core::db_contract::AuditStore;

// TODO(TASK-601): ケースを足す。
/// 監査の契約のケース表。0 件の間は実測なしで、契約の充足の根拠にならない（AUDB-6）。
pub fn cases<S: AuditStore>() -> Vec<Case<S>> {
    Vec::new()
}

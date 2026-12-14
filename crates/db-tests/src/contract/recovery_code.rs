//! 領域「復旧コード」の契約テストの本体（骨組み。ケースは TASK-590 で足す）。

use crate::runner::Case;
use fandhe_auth_core::db_contract::RecoveryCodeStore;

// TODO(TASK-590): ケースを足す。
/// 復旧コードの契約のケース表。0 件の間は実測なしで、契約の充足の根拠にならない（AUDB-6）。
pub fn cases<S: RecoveryCodeStore>() -> Vec<Case<S>> {
    Vec::new()
}

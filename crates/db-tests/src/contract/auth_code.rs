//! 領域「認可コード」の契約テストの本体（骨組み。ケースは TASK-589 で足す）。

use crate::runner::Case;
use fandhe_auth_core::db_contract::AuthCodeStore;

// TODO(TASK-589): ケースを足す。
/// 認可コードの契約のケース表。0 件の間は実測なしで、契約の充足の根拠にならない（AUDB-6）。
pub fn cases<S: AuthCodeStore>() -> Vec<Case<S>> {
    Vec::new()
}

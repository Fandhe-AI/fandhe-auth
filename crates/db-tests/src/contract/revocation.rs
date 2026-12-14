//! 領域「失効と送信」の契約テストの本体（骨組み。ケースは TASK-602 で足す）。

use crate::runner::Case;
use fandhe_auth_core::db_contract::RevocationStore;

// TODO(TASK-602): ケースを足す。
/// 失効と送信の契約のケース表。0 件の間は実測なしで、契約の充足の根拠にならない（AUDB-6）。
pub fn cases<S: RevocationStore>() -> Vec<Case<S>> {
    Vec::new()
}

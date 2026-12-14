//! 領域「レート制限」の契約テストの本体（骨組み。ケースは TASK-603 で足す）。

use crate::runner::Case;
use fandhe_auth_core::db_contract::RateLimitStore;

// TODO(TASK-603): ケースを足す。
/// レート制限の契約のケース表。0 件の間は実測なしで、契約の充足の根拠にならない（AUDB-6）。
pub fn cases<S: RateLimitStore>() -> Vec<Case<S>> {
    Vec::new()
}

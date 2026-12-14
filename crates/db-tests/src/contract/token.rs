//! 領域「refresh とアクセストークン」の契約テストの本体（骨組み。ケースは TASK-594 で足す）。

use crate::runner::Case;
use fandhe_auth_core::db_contract::TokenStore;

// TODO(TASK-594): ケースを足す。
/// refresh とアクセストークンの契約のケース表。0 件の間は実測なしで、契約の充足の根拠にならない（AUDB-6）。
pub fn cases<S: TokenStore>() -> Vec<Case<S>> {
    Vec::new()
}

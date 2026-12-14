//! 領域「認証セッション」の契約テストの本体（骨組み。ケースは TASK-598 で足す）。

use crate::runner::Case;
use fandhe_auth_core::db_contract::SessionStore;

// TODO(TASK-598): ケースを足す。
/// 認証セッションの契約のケース表。0 件の間は実測なしで、契約の充足の根拠にならない（AUDB-6）。
pub fn cases<S: SessionStore>() -> Vec<Case<S>> {
    Vec::new()
}

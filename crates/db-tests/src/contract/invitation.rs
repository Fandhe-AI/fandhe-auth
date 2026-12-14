//! 領域「招待」の契約テストの本体（骨組み。ケースは TASK-592 で足す）。

use crate::runner::Case;
use fandhe_auth_core::db_contract::InvitationStore;

// TODO(TASK-592): ケースを足す。
/// 招待の契約のケース表。0 件の間は実測なしで、契約の充足の根拠にならない（AUDB-6）。
pub fn cases<S: InvitationStore>() -> Vec<Case<S>> {
    Vec::new()
}

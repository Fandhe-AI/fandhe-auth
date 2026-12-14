//! 領域「WebAuthn の state」の契約テストの本体（骨組み。ケースは TASK-588 で足す）。

use crate::runner::Case;
use fandhe_auth_core::db_contract::WebauthnStateStore;

// TODO(TASK-588): ケースを足す。
/// WebAuthn の stateの契約のケース表。0 件の間は実測なしで、契約の充足の根拠にならない（AUDB-6）。
pub fn cases<S: WebauthnStateStore>() -> Vec<Case<S>> {
    Vec::new()
}

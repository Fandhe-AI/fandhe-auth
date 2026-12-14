//! 領域「credential」の契約テストの本体（骨組み。ケースは TASK-587 で足す）。

use crate::runner::Case;
use fandhe_auth_core::db_contract::CredentialStore;

// TODO(TASK-587): ケースを足す。
/// credentialの契約のケース表。0 件の間は実測なしで、契約の充足の根拠にならない（AUDB-6）。
pub fn cases<S: CredentialStore>() -> Vec<Case<S>> {
    Vec::new()
}

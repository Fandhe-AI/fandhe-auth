//! 領域「署名鍵」の契約テストの本体（骨組み。ケースは TASK-600 で足す）。

use crate::runner::Case;
use fandhe_auth_core::db_contract::SigningKeyStore;

// TODO(TASK-600): ケースを足す。
/// 署名鍵の契約のケース表。0 件の間は実測なしで、契約の充足の根拠にならない（AUDB-6）。
pub fn cases<S: SigningKeyStore>() -> Vec<Case<S>> {
    Vec::new()
}

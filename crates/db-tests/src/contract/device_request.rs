//! 領域「デバイスコード」の契約テストの本体（骨組み。ケースは TASK-591 で足す）。

use crate::runner::Case;
use fandhe_auth_core::db_contract::DeviceRequestStore;

// TODO(TASK-591): ケースを足す。
/// デバイスコードの契約のケース表。0 件の間は実測なしで、契約の充足の根拠にならない（AUDB-6）。
pub fn cases<S: DeviceRequestStore>() -> Vec<Case<S>> {
    Vec::new()
}

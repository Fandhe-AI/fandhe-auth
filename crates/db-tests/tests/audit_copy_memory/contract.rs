//! 照合の受け口の契約テストの表をメモリ実装に流す（TASK-499 5/6。AAUD-29）。
//! 〔モック〕の確認で、充足の根拠にしない（ACPT-7）。

use fandhe_auth_db_tests::contract::audit::copy::copy_cases;
use fandhe_auth_db_tests::runner::run_cases;

use super::block_on;
use super::store::MemoryAuditCopy;

#[test]
fn memory_store_passes_the_copy_table() {
    let table = copy_cases();
    assert_eq!(table.len(), 3);
    let r = block_on(run_cases("memory", MemoryAuditCopy::default, &table));
    assert_eq!((r.executed(), r.failed()), (3, 0), "{:?}", r.outcomes());
}

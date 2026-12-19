//! 契約テストの表（`IDLK-21`・`IDLK-25`）をメモリ実装に流す（TASK-758 5/6）。〔モック〕の確認で、充足の根拠にしない（ACPT-7）。

use fandhe_auth_db_tests::contract::enrollment::cases;
use fandhe_auth_db_tests::runner::run_cases;

use super::block_on;
use super::store::MemoryEnrollmentStore;

#[test]
fn memory_store_passes_the_contract_table() {
    let table = cases();
    assert_eq!(table.len(), 4);
    let r = block_on(run_cases("memory", MemoryEnrollmentStore::new, &table));
    assert_eq!((r.executed(), r.failed()), (4, 0), "{:?}", r.outcomes);
}

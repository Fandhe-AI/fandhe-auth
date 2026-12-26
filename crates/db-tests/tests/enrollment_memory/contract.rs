//! 契約テストの表をメモリ実装に流す（TASK-758 5/6 の `IDLK-21`・`IDLK-25`、TASK-796 5/6 の `AUDB-79`・`ORST-23`）。
//! 〔モック〕の確認で、充足の根拠にしない（ACPT-7）。プロセス内のロックだけで守るので、プロセスをまたぐ原子性の証拠にならない（LIB-6）。

use fandhe_auth_db_tests::contract::enrollment::cases;
use fandhe_auth_db_tests::contract::enrollment::grant::grant_cases;
use fandhe_auth_db_tests::contract::enrollment::grant::injection::grant_injection_cases;
use fandhe_auth_db_tests::runner::run_cases;

use super::block_on;
use super::store::MemoryEnrollmentStore;

#[test]
fn memory_store_passes_the_contract_table() {
    let table = cases();
    assert_eq!(table.len(), 4);
    let r = block_on(run_cases("memory", MemoryEnrollmentStore::new, &table));
    assert_eq!((r.executed(), r.failed()), (4, 0), "{:?}", r.outcomes());
}

#[test]
fn memory_store_passes_the_grant_table() {
    let table = grant_cases();
    assert_eq!(table.len(), 12);
    let r = block_on(run_cases("memory", MemoryEnrollmentStore::new, &table));
    assert_eq!((r.executed(), r.failed()), (12, 0), "{:?}", r.outcomes());
}

#[test]
fn memory_store_passes_the_grant_injection_table() {
    let table = grant_injection_cases();
    assert_eq!(table.len(), 2);
    let r = block_on(run_cases("memory", MemoryEnrollmentStore::new, &table));
    assert_eq!((r.executed(), r.failed()), (2, 0), "{:?}", r.outcomes());
}

/// 登録状態の全ての表を入口で流す（TASK-718 2/10）。
#[test]
fn the_suite_entry_passes() {
    block_on(fandhe_auth_db_tests::suite::enrollment(
        "memory",
        MemoryEnrollmentStore::new,
    ));
}

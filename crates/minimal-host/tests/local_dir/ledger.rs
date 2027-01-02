use std::fs;
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicUsize, Ordering};

use fandhe_auth_core::db_contract::*;
use fandhe_auth_db_tests::contract::tombstone_ledger::distinct::DistinctLedgers;
use fandhe_auth_db_tests::suite;
use fandhe_auth_minimal_host::LocalDirLedger;

use super::{Scratch, block_on, snapshot};

const ALL: NonZeroU32 = NonZeroU32::MIN.saturating_add(99);

fn entry(n: u8) -> NewLedgerEntry {
    let id = PrincipalId::new(vec![n; 16]).expect("principal");
    NewLedgerEntry::new(
        LedgerChange::principal_suspension(id.clone()),
        LedgerActor::Principal(id),
        i64::from(n),
        LedgerWriterId::new([n; 16]),
    )
    .expect("entry")
}

fn append(ledger: &LocalDirLedger, n: u8) -> Result<i64, StoreError> {
    block_on(ledger.append_ledger_entry(&entry(n))).map(|r| r.seq().get())
}

fn seqs(ledger: &LocalDirLedger) -> Result<Vec<i64>, StoreError> {
    let page = block_on(ledger.read_ledger_records_after(None, ALL))?;
    Ok(page.records().iter().map(|r| r.seq().get()).collect())
}

fn assert_unreadable(ledger: &LocalDirLedger) {
    assert_eq!(seqs(ledger), Err(StoreError::Unknown));
}

/// 番号の順に並んだ記録のファイル。
fn record_files(root: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut files: Vec<_> = fs::read_dir(root.join("records"))
        .expect("records")
        .map(|e| e.expect("item").path())
        .collect();
    files.sort();
    files
}

#[test]
fn passes_the_ledger_contract_tables() {
    let scratch = Scratch::new();
    // factory はケースごとに呼ばれる。
    let count = AtomicUsize::new(0);
    let report = block_on(suite::tombstone_ledger_report("local-dir", || {
        let case = count.fetch_add(1, Ordering::Relaxed);
        LocalDirLedger::create(scratch.path(&format!("case-{case}"))).expect("create")
    }));
    report.assert_clean();
    assert_eq!((report.executed(), report.failed()), (5, 0));

    let first = scratch.path("first");
    let second = scratch.path("second");
    LocalDirLedger::create(&first).expect("first");
    LocalDirLedger::create(&second).expect("second");
    let report = block_on(suite::distinct_ledgers_report("local-dir", || {
        DistinctLedgers {
            first: LocalDirLedger::open(&first).expect("first"),
            second: LocalDirLedger::open(&second).expect("second"),
            reopened: LocalDirLedger::open(&first).expect("reopened"),
        }
    }));
    report.assert_clean();
    assert_eq!((report.executed(), report.failed()), (2, 0));
}

#[test]
fn appending_and_reopening_keep_written_files_unchanged() {
    let scratch = Scratch::new();
    let root = scratch.path("ledger");
    let ledger = LocalDirLedger::create(&root).expect("create");
    assert_eq!(append(&ledger, 1), Ok(1));
    let before = snapshot(&root);
    let reopened = LocalDirLedger::open(&root).expect("open");
    assert_eq!(append(&reopened, 2), Ok(2));
    let after = snapshot(&root);
    assert_eq!(after.len(), before.len() + 1);
    assert!(
        before
            .iter()
            .all(|(name, body)| after.get(name) == Some(body))
    );
    assert_eq!(seqs(&reopened), Ok(vec![1, 2]));
    let page = block_on(reopened.read_ledger_records_after(LedgerSeq::new(1), ALL)).expect("page");
    assert_eq!(page.records().len(), 1);
}

#[test]
fn a_gap_a_broken_record_or_a_foreign_record_is_an_error() {
    let scratch = Scratch::new();
    let root = scratch.path("ledger");
    let ledger = LocalDirLedger::create(&root).expect("create");
    for n in 1..=3 {
        append(&ledger, n).expect("append");
    }
    let files = record_files(&root);
    let middle = fs::read(&files[1]).expect("read");

    fs::remove_file(&files[1]).expect("remove");
    assert_unreadable(&ledger);
    assert_eq!(block_on(ledger.ledger_head()), Err(StoreError::Unknown));
    assert_eq!(append(&ledger, 4), Err(StoreError::Unknown));

    fs::write(&files[1], &middle[..middle.len() / 2]).expect("truncated");
    assert_unreadable(&ledger);

    let other = scratch.path("other");
    let foreign = LocalDirLedger::create(&other).expect("other");
    append(&foreign, 2).expect("append");
    fs::copy(&record_files(&other)[0], &files[1]).expect("foreign");
    assert_unreadable(&ledger);

    fs::write(&files[1], &middle).expect("restore");
    assert_eq!(seqs(&ledger), Ok(vec![1, 2, 3]));
    fs::write(root.join("records").join("extra"), b"x").expect("extra");
    assert_unreadable(&ledger);
}

#[test]
fn a_missing_or_broken_id_stops_every_operation() {
    let scratch = Scratch::new();
    let root = scratch.path("ledger");
    let ledger = LocalDirLedger::create(&root).expect("create");
    fs::write(root.join("ledger.id"), b"broken").expect("broken");
    for _ in 0..2 {
        let before = snapshot(&root);
        assert_eq!(block_on(ledger.ledger_head()), Err(StoreError::Unknown));
        assert_unreadable(&ledger);
        assert_eq!(append(&ledger, 1), Err(StoreError::Unknown));
        assert!(LocalDirLedger::open(&root).is_err());
        assert_eq!(snapshot(&root), before);
        let _ = fs::remove_file(root.join("ledger.id"));
    }
}

#[test]
fn create_never_reuses_and_open_never_creates() {
    let scratch = Scratch::new();
    let root = scratch.path("ledger");
    assert!(LocalDirLedger::open(&root).is_err());
    assert!(!root.exists());
    LocalDirLedger::create(&root).expect("create");
    let before = snapshot(&root);
    assert!(LocalDirLedger::create(&root).is_err());
    assert_eq!(snapshot(&root), before);
}

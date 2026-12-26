//! 呼び直しの記録の契約テスト（`connection_revocation_record_cases`）をメモリ実装で流し、欠陥を検知することを確かめる
//! （TASK-754 5/6）。〔モック〕の確認で、`AUDB-78` の充足・確定の根拠にしない（ACPT-7）。

use super::block_on;
use super::store::{MemorySessionStore, Revoking};
use fandhe_auth_db_tests::contract::session::{
    connection_revocation_cases, connection_revocation_record_cases,
};
use fandhe_auth_db_tests::runner::{TableRun, run_cases};

const REPEAT: &str = "AUDB-78/repeat-records";
const CONCURRENT: &str = "AUDB-78/concurrent-records";

fn failed_ids(r: &TableRun) -> Vec<&'static str> {
    r.outcomes()
        .iter()
        .filter(|o| o.failure().is_some())
        .map(|o| o.id())
        .collect()
}

/// (既存の表の失敗, 呼び直しの表の失敗)。
fn run(revoking: Revoking) -> (Vec<&'static str>, Vec<&'static str>) {
    let factory = || MemorySessionStore::revoking(revoking);
    let old = block_on(run_cases("memory", factory, &connection_revocation_cases()));
    let new = block_on(run_cases(
        "memory",
        factory,
        &connection_revocation_record_cases(),
    ));
    assert_eq!((old.executed(), new.executed()), (4, 2));
    (failed_ids(&old), failed_ids(&new))
}

#[test]
fn contract_revocation_record_cases_pass_on_correct_stores() {
    for revoking in [Revoking::Correct, Revoking::Notifying] {
        assert_eq!(run(revoking), (vec![], vec![]), "{revoking:?}");
    }
}

#[test]
fn revocation_record_cases_detect_defects_the_outcome_table_misses() {
    for (revoking, failed) in [
        (Revoking::RecordsNoChange, vec![REPEAT, CONCURRENT]),
        (Revoking::NotifiesRevoked, vec![REPEAT, CONCURRENT]),
        // 同時のケースは全本が同じ時刻なので、上書きは呼び直しのケースだけが検知する。
        (Revoking::OverwritesTime, vec![REPEAT]),
    ] {
        assert_eq!(run(revoking), (vec![], failed), "{revoking:?}");
    }
}

//! 違う操作を重ねる 3 件の対照（TASK-325。模擬は `subject.rs`・`local.rs`）。

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::local::Gated;
use super::paced::{PacedStore, Shape};
use super::record::RefreshId;
use super::subject::{Fault, Subject};
use super::{ContractMockEnv, OVERLAP_CASES, Probe, Verdict, in_parallel, main_report};

const AT_START: &str = "overlap begin";
const AT_SAVE: &str = "overlap store";
const AT_FREE: &str = "overlap release";
const NOT_ATOMIC: &str = "overlapping calls did not behave as atomic steps";
const REUSED: &str = "a mark number was reused across overlapping calls";
const TWICE: &str = "the same refresh was handed out twice around a failed call";
const CAME_BACK: &str = "a revoked record came back after a failed call";
const REVOKED_CHANGED: &str = "a failed call changed the values of a revoked record";
const STALE: &str = "an added begin returned a refresh the record does not hold";
const STALE_STEP: &str = "a begin in the sequence returned a refresh the record could not hold";
const UNFIT: &str = "a begin returned a refresh that does not fit the generation it was given";
const BACKWARDS: &str = "a generation went backwards around a failed call";
const LOST: &str = "the record lost the last write around a failed call";

/// 29 件のうち不合格のケース名と理由。
fn caught<M: Probe>(
    make: impl Fn(RefreshId, RefreshId) -> M + 'static,
) -> Vec<(&'static str, &'static str)> {
    main_report(&ContractMockEnv::new(make), &[])
        .outcomes()
        .iter()
        .filter_map(|&(name, v)| match v {
            Verdict::Failed(reason) => Some((name, reason)),
            _ => None,
        })
        .collect()
}

/// 同じ操作どうしのケースを通る形が、重ねる 3 件だけで落ちる（他の 26 件は通る）。
#[test]
fn control_the_overlap_cases_catch_splits_between_different_operations() {
    let forms: [(Fault, &str, &str); 28] = [
        (Fault::BeginChecksRecordBeforeWaiting, AT_START, NOT_ATOMIC),
        (Fault::BeginReadsRefreshAfterWaiting, AT_START, NOT_ATOMIC),
        (Fault::BeginTakesNumberEarly, AT_START, REUSED),
        (Fault::BeginConditionedOnRefresh, AT_START, NOT_ATOMIC),
        (Fault::StoreClearsMarkBeforeWriting, AT_SAVE, NOT_ATOMIC),
        (Fault::StoreClearsMarkAfterWriting, AT_SAVE, NOT_ATOMIC),
        (Fault::StoreClearsMarkAgainLater, AT_SAVE, NOT_ATOMIC),
        (Fault::StoreConditionedOnRefresh, AT_SAVE, NOT_ATOMIC),
        (Fault::StoreClearsMarkThenFails, AT_SAVE, TWICE),
        (Fault::StoreRevivesThenFails, AT_SAVE, CAME_BACK),
        (Fault::BeginRestoresTokensThenFails, AT_START, LOST),
        (Fault::BeginRestoresAccessThenFails, AT_START, LOST),
        (Fault::BeginRewindsGenerationThenFails, AT_START, BACKWARDS),
        (
            Fault::BeginRewindsGenerationBesideSlowStoreThenFails,
            AT_START,
            BACKWARDS,
        ),
        (Fault::BeginMarksMovedRowBesideSlowStore, AT_START, UNFIT),
        (
            Fault::BeginReturnsReplacedRefreshAfterStoreFails,
            AT_START,
            UNFIT,
        ),
        (Fault::BeginKeepsCopyThenFails, AT_START, STALE),
        (
            Fault::BeginSharesCopyInFlightThenFails,
            AT_START,
            STALE_STEP,
        ),
        (
            Fault::BeginRestoresErasedTokensBesideSlowRevokeThenFails,
            AT_START,
            REVOKED_CHANGED,
        ),
        (
            Fault::BeginRestoresErasedTokensThenFails,
            AT_START,
            REVOKED_CHANGED,
        ),
        (Fault::StoreAdvancesBeforeWritingThenFails, AT_SAVE, TWICE),
        // 番号の照合が、後の確かめ（開始の呼び出し）より後にあることを固定する。
        (Fault::StoreRestoresMarkCounter, AT_SAVE, REUSED),
        (Fault::ReleaseClearsAnyMarkThenFails, AT_FREE, TWICE),
        (
            Fault::SecondPortKeepsOldGenerationAfterFailedStore,
            AT_FREE,
            BACKWARDS,
        ),
        (Fault::SplitRelease, AT_FREE, NOT_ATOMIC),
        (Fault::SplitReleaseAfterWaiting, AT_FREE, NOT_ATOMIC),
        (Fault::SplitReleaseRechecksGeneration, AT_FREE, NOT_ATOMIC),
        (Fault::SplitReleaseAfterThreeWaits, AT_FREE, NOT_ATOMIC),
    ];
    let got = in_parallel(&forms, |&(fault, ..)| {
        caught(move |a, b| Subject::new(Some(fault), a, b))
    });
    for (&(fault, case, reason), got) in forms.iter().zip(got) {
        assert_eq!(got, [(case, reason)], "{fault:?}");
    }
    // 開始が、全インスタンスで共有する lock の外で先に記録を読む。
    assert_eq!(
        caught(Gated::reading_before_the_lock),
        [(AT_SAVE, NOT_ATOMIC)]
    );
}

/// 口をまたぐと直列で、同じ口の中で割れる形は、列を元の口でも流すことで落ちる。
#[test]
fn control_splits_within_one_instance_are_caught() {
    let forms: [(Fault, &str); 4] = [
        (Fault::SplitRelease, AT_FREE),
        (Fault::StoreClearsMarkBeforeWriting, AT_SAVE),
        (Fault::StoreClearsMarkAfterWriting, AT_SAVE),
        (Fault::StoreClearsMarkAgainLater, AT_SAVE),
    ];
    let got = in_parallel(&forms, |&(fault, _)| {
        caught(move |a, b| Gated::reentrant_by_port(Some(fault), a, b))
    });
    for (&(fault, case), got) in forms.iter().zip(got) {
        assert_eq!(got, [(case, NOT_ATOMIC)], "{fault:?}");
    }
}

/// 重なった相手が世代か印を動かしていれば、効かせずに、または効かせてから `Err` を返す正しい形は、再ログインや失効の列でも落ちない。
#[test]
fn stores_failing_when_the_record_moved_meet_the_contract() {
    for fault in [
        Fault::BeginFailsWhenRecordMoved,
        Fault::ReleaseFailsWhenRecordMoved,
        Fault::StoreFailsWhenRecordMoved,
        Fault::ReleaseAppliesThenFails,
        Fault::StoreAppliesThenFails,
    ] {
        let got = caught(move |a, b| Subject::new(Some(fault), a, b));
        assert_eq!(got, [], "{fault:?}");
    }
}

/// `Err` を返した保存が、足した開始の後、読み戻しの前に確定する正しい形は落ちない。
#[test]
fn stores_committing_before_the_read_back_meet_the_contract() {
    let got = caught(|a, b| Subject::new(Some(Fault::FailedStoresCommitBeforeReadBack), a, b));
    assert_eq!(got, []);
}

/// 上の 2 つの正しい形は、失効が値を消す環境と、保存・失効の応答が遅い環境でも落ちない。
#[test]
fn erasing_or_slow_environments_meet_the_contract() {
    let forms = [
        Fault::BeginFailsWhenRecordMoved,
        Fault::ReleaseFailsWhenRecordMoved,
        Fault::StoreFailsWhenRecordMoved,
        Fault::ReleaseAppliesThenFails,
        Fault::StoreAppliesThenFails,
        Fault::FailedStoresCommitBeforeReadBack,
    ];
    let got = in_parallel(&forms, |&fault| {
        let erasing = caught(move |a, b| Subject::new(Some(fault), a, b).erasing());
        let slow = caught(move |a, b| Subject::new(Some(fault), a, b).answering_slowly());
        (erasing, slow)
    });
    for (fault, got) in forms.iter().zip(got) {
        assert_eq!(got, (vec![], vec![]), "{fault:?}");
    }
}

/// 全インスタンスで共有する lock で直列にする正しい形は、待つ経路を通っても落ちない。
#[test]
fn a_shared_lock_across_instances_meets_the_overlap_cases() {
    assert_eq!(caught(|a, b| Gated::new(None, true, a, b)), []);
}

/// 保存が lock の中で譲り、世代の読み取りも lock を待つ正しい形は、実際に待っても落ちない。
#[test]
fn a_store_whose_reads_wait_meets_the_contract() {
    let waited = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&waited);
    let got = caught(move |a, b| Gated::blocking_reads(Arc::clone(&counter), a, b));
    assert_eq!(got, []);
    assert!(waited.load(Ordering::SeqCst) > 0);
}

/// 上限の 1/10（ここでは 100 回の poll）を超える遅い正しい形は、「X を待つ」側に分類されても落ちない。
#[test]
fn a_slow_correct_store_meets_the_overlap_cases() {
    let shape = Shape {
        before: 150,
        after: 150,
        server: false,
    };
    assert_eq!(caught(move |a, b| PacedStore::new(shape, a, b)), []);
}

/// 一度も止められなかった組の数は報告に出るだけで、合否を変えない。
#[test]
fn pairs_never_paused_are_reported_without_failing() {
    let report = main_report(&ContractMockEnv::new(|a, b| Subject::new(None, a, b)), &[]);
    report.assert_clean();
    let text = report.to_string();
    for case in OVERLAP_CASES {
        assert!(text.contains(&format!(
            "never paused (information only, not a verdict): {case}: "
        )));
    }
    // 素の模擬の保存は 1 回の poll で終わる。
    assert!(text.contains("overlap store: 56 of 56"), "{text}");
}

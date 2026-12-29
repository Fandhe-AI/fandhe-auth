//! 正しい形が通ることと壊れた形が落ちること、総当たりの件数の対照（TASK-325）。
//! 宣言・報告・件数の規則は `tests/session_token_store.rs`。

use std::sync::atomic::Ordering;

use super::super::harness::{Cx, Drive};
use super::super::interleave::{self, Runs};
use super::super::{POLL_BOUND, poll_advance};
use super::branch::{SkewedBranchStore, TARGETS, Target, WRONGS, Wrong};
use super::holding::{HolderViewStore, Mode};
use super::local::{CachedFieldStore, FIELDS, Field, Gated};
use super::paced::{PacedStore, Shape};
use super::record::RefreshId;
use super::subject::{Fault, Subject};
use super::{
    ContractMockEnv, HELD_CASES, Probe, TimePassage, UnconfirmedReason, Verdict, all_outcomes,
    failed_cases, failed_without_overlap, flag, in_parallel, main_report, run_cases,
};

fn subject(fault: Option<Fault>) -> impl Fn(RefreshId, RefreshId) -> Subject {
    move |a, b| Subject::new(fault, a, b)
}

fn with_cx<M: Probe, T>(
    mock: &ContractMockEnv<M>,
    f: impl FnOnce(&Cx<'_, ContractMockEnv<M>>) -> T,
) -> T {
    let drive = Drive {
        advance: &poll_advance,
        limit: POLL_BOUND,
    };
    f(&Cx::new(mock, drive))
}

fn sequence<M: Probe>(
    make: impl Fn(RefreshId, RefreshId) -> M + 'static,
) -> Result<usize, &'static str> {
    with_cx(&ContractMockEnv::new(make), interleave::every_sequence)
}

fn paused_runs<M: Probe>(
    make: impl Fn(RefreshId, RefreshId) -> M + 'static,
) -> Result<Runs, &'static str> {
    with_cx(&ContractMockEnv::new(make), interleave::every_paused_run)
}

#[test]
fn the_mock_store_meets_the_contract() {
    assert_eq!(failed_cases(subject(None)), []);
}

/// 譲る位置と回数、操作が保存先で効く時点を変えても、契約どおりなら落ちない。
#[test]
fn correct_stores_of_other_shapes_meet_the_contract() {
    let shapes = [
        (1, 0, false),
        (0, 1, false),
        (1, 1, false),
        (3, 3, false),
        (0, 0, true),
    ]
    .map(|(before, after, server)| Shape {
        before,
        after,
        server,
    });
    let got = in_parallel(&shapes, |&shape| {
        failed_cases(move |a, b| PacedStore::new(shape, a, b))
    });
    for (shape, failed) in shapes.iter().zip(got) {
        assert_eq!(failed, [], "{shape:?}");
    }
    // 開始・解放・保存を lock で直列にする形（全インスタンスで共有する）。
    assert_eq!(failed_cases(|a, b| Gated::new(None, true, a, b)), []);
}

/// 2 つの読み書きの間で割れていても害の無い形は、落ちない。
#[test]
fn harmless_splits_meet_the_contract() {
    for fault in [
        Fault::BeginReadsRefreshBeforeChecking,
        Fault::ReleaseChecksGenerationEarly,
    ] {
        assert_eq!(failed_cases(subject(Some(fault))), [], "{fault:?}");
    }
}

/// 失効の操作で消す欄の違い（両方残すのは素の模擬）、世代を進める重ねがけの消去、合わない解放の
/// `Err`、同時の開始と保存の `Err`（印や書き込みが残るものを含む）は落ちない。
#[test]
fn correct_forms_meet_the_contract() {
    let faults = [
        Fault::RevokeErasesRefresh,
        Fault::RevokeErasesAccessToken,
        Fault::RevokeErasesBoth,
        Fault::RepeatedRevocationErasesAndAdvances,
        Fault::RepeatedRevocationErasesAccessTokenOnly,
        Fault::StaleReleaseReturnsError,
        Fault::LosingBeginReturnsError,
        Fault::WinningBeginReturnsError,
        Fault::ContendedBeginsAllFail,
        Fault::WinningStoreReturnsError,
        Fault::ContendedStoresAllFail,
    ];
    let got = in_parallel(&faults, |&fault| failed_cases(subject(Some(fault))));
    for (fault, failed) in faults.iter().zip(got) {
        assert_eq!(failed, [], "{fault:?}");
    }
}

/// `Err` の保存が遅れて確定する形は、公開の 29 件を通る。割り込みの総当たりは、後の呼び出しで
/// 確定する形を 1 点の実行と一致させないので流さない。
#[test]
fn failed_stores_may_commit_late() {
    let mock = ContractMockEnv::new(subject(Some(Fault::FailedStoresCommitLate)));
    main_report(&mock, &[]).assert_clean();
}

/// 総当たりが流した数を固定する（組が減る変更に気づく）。
#[test]
fn the_exhaustive_runs_are_not_empty() {
    let shape = Shape {
        before: 3,
        after: 3,
        server: false,
    };
    assert_eq!(sequence(subject(None)), Ok(6_435));
    let across = with_cx(
        &ContractMockEnv::new(subject(None)),
        interleave::every_sequence_across_instances,
    );
    assert_eq!(across, Ok(9_455));
    let runs = |overtaken, waited| Ok(Runs { overtaken, waited });
    assert_eq!(paused_runs(subject(None)), runs(2_170, 0));
    assert_eq!(
        paused_runs(move |a, b| PacedStore::new(shape, a, b)),
        runs(20_460, 0)
    );
    // 全インスタンスで共有する lock では、割り込む側が待つ組が出る。
    assert_eq!(
        paused_runs(|a, b| Gated::new(None, true, a, b)),
        runs(246, 1_924)
    );
}

/// 3 手の列で初めて落ちる形。列を短くすると見逃す。
#[test]
fn control_an_error_needs_three_steps() {
    let mock = ContractMockEnv::new(subject(Some(Fault::ReleaseIgnoringNumberAfterLogin)));
    let up_to = |steps| {
        with_cx(&mock, |cx| {
            interleave::paused_release_up_to(cx, steps).is_ok()
        })
    };
    assert!(up_to(2));
    assert!(!up_to(3));
}

/// 有効な記録か失効した記録の片方でだけ誤る形は、順の実行が模型と合わなくなる。下の一覧は、記録を
/// 変えたのに合ってしまう組で、どれも型の doc の文からは誤りと言えないか、口から観測できない。
#[test]
fn control_one_branch_errors_break_the_model() {
    use Target::{Begin, Login, Release, Revoke, Store};
    use Wrong::{ExtraGeneration, FlipMark, KeepGeneration, KeepMark, OtherRefresh};
    let mut mutants: Vec<(Target, bool, Wrong)> = Vec::new();
    for target in TARGETS {
        for revoked in [false, true] {
            for wrong in WRONGS {
                if wrong != Wrong::Return || matches!(target, Begin | Store) {
                    mutants.push((target, revoked, wrong));
                }
            }
        }
    }
    // (模型と合ったか, 記録か戻り値を変えたか)
    let got = in_parallel(&mutants, |&mutant| {
        let changed = flag();
        let shared = changed.clone();
        let passed =
            sequence(move |a, b| SkewedBranchStore::new(mutant, shared.clone(), a, b)).is_ok();
        (passed, changed.load(Ordering::SeqCst))
    });
    let count = |want: (bool, bool)| got.iter().filter(|&&g| g == want).count();
    // 94 組の内訳: 正しい向きと同じ 25、模型と合わない 57、変えたのに合う 12。表に無い値の refresh
    // （`UnknownRefresh`）の 10 組は、失効した記録でも全部合わない。
    assert_eq!(
        (
            count((true, false)),
            count((false, true)),
            count((true, true))
        ),
        (25, 57, 12)
    );
    let unnoticed: Vec<_> = mutants
        .iter()
        .zip(&got)
        .filter(|&(_, &g)| g == (true, true))
        .map(|(&mutant, _)| mutant)
        .collect();
    let expected = [
        // 印は、開始が `Missing` を返し、戻る道の再ログインが消すので、観測できない。
        (Begin, true, FlipMark),
        (Store, true, FlipMark),
        (Release, true, FlipMark),
        // 世代は進んだかだけを見る。失効した記録に残る印は上と同じ。失効の直後の refresh は、型の
        // doc から「残す・消す」のほかの置き換えを誤りと言えないので、読んだ値を引き継ぐ。
        (Revoke, false, ExtraGeneration),
        (Revoke, false, OtherRefresh),
        (Revoke, false, KeepMark),
        (Revoke, false, FlipMark),
        // 失効の重ねがけで世代が進むかは、文から決まらない。
        (Revoke, true, KeepGeneration),
        (Revoke, true, ExtraGeneration),
        (Revoke, true, FlipMark),
        (Login, false, ExtraGeneration),
        (Login, true, ExtraGeneration),
    ];
    assert_eq!(unnoticed, expected);
}

/// 記録の欄を 1 つだけプロセス内の写しで読む形は、写しを自分の書き込みで直しても直さなくても落ちる。
#[test]
fn control_a_process_local_copy_of_any_field_is_caught() {
    let copies = FIELDS.map(|field| [(field, true), (field, false)]);
    let copies = copies.as_flattened();
    let got = in_parallel(copies, |&(field, updates)| {
        failed_cases(move |a, b| CachedFieldStore::new(field, updates, a, b))
    });
    for (copy, failed) in copies.iter().zip(got) {
        let names: Vec<&str> = failed.iter().map(|f| f.0).collect();
        // 自分の書き込みで直す写しは、口をまたぐ照合で見える。世代の写しは、別の口の失効の世代を
        // 保持者の口が読む行（held revoke）でも見える。
        if copy.1 {
            let expected: &[&str] = match copy.0 {
                Field::Generation => &["held revoke", "calls across instances"],
                _ => &["calls across instances"],
            };
            assert_eq!(names, expected, "{copy:?}");
        } else {
            assert!(names.contains(&"calls across instances"), "{copy:?}");
        }
    }
}

/// プロセス内の lock は原子性の代わりにならない。割れる形は、lock がインスタンスごとなら落ちる。
#[test]
fn control_a_process_local_lock_does_not_hide_a_split() {
    const START: &[&str] = &["interleaved begin"];
    const STORE: &[&str] = &["interleaved store"];
    const RELEASE: &[&str] = &["interleaved release"];
    // 2 つの口からの同時の呼び出し（公開のケース）でも割れる形。
    const START_SEEN: &[&str] = &["begin is unique", "interleaved begin"];
    const STORE_SEEN: &[&str] = &["store is unique", "interleaved store"];
    let splits: [(Fault, &[&str]); 16] = [
        (Fault::SplitBegin, START_SEEN),
        (Fault::BeginChecksRecordBeforeWaiting, START),
        (Fault::BeginTakesNumberEarly, START),
        (Fault::BeginMarksAfterCheck, START_SEEN),
        (Fault::BeginReadsRefreshAfterWaiting, START),
        (Fault::SplitStore, STORE_SEEN),
        (Fault::SplitStoreHidesTheSecondWrite, STORE_SEEN),
        (Fault::StoreRechecksOnlyPresence, STORE_SEEN),
        (Fault::StoreBumpsAfterRefresh, STORE_SEEN),
        (
            Fault::StoreWritesRefreshAfterGeneration,
            &[
                "exclusion",
                "store is unique",
                "begin per key",
                "store per key",
                "shared exclusion",
                "held store",
                "interleaved store",
            ],
        ),
        (Fault::StoreClearsMarkAfterWriting, STORE),
        (Fault::StoreClearsMarkAgainLater, STORE),
        (Fault::StoreClearsMarkBeforeWriting, STORE),
        (Fault::SplitRelease, RELEASE),
        (Fault::SplitReleaseAfterWaiting, RELEASE),
        (Fault::SplitReleaseRechecksGeneration, RELEASE),
    ];
    let got = in_parallel(&splits, |&(fault, _)| {
        failed_without_overlap(move |a, b| Gated::new(Some(fault), false, a, b))
    });
    for (&(fault, expected), failed) in splits.iter().zip(got) {
        let names: Vec<_> = failed.iter().map(|(name, _)| *name).collect();
        assert_eq!(names, expected, "{fault:?}");
    }
}

/// 口をまたぐと直列でも、同じ口の中で割れる形は、同じ口から重ねて呼ぶ公開のケースと、列を元の口でも
/// 流す `overlap` のケースが落とす。
#[test]
fn control_a_lock_reentrant_within_an_instance_does_not_hide_a_split() {
    const START: &[&str] = &["begin is unique", "interleaved begin", "overlap begin"];
    const STORE: &[&str] = &["store is unique", "interleaved store", "overlap store"];
    let splits: [(Fault, &[&str]); 6] = [
        (Fault::SplitBegin, START),
        (Fault::BeginMarksAfterCheck, START),
        (Fault::SplitStore, STORE),
        (Fault::SplitStoreHidesTheSecondWrite, STORE),
        (Fault::StoreRechecksOnlyPresence, STORE),
        (Fault::StoreBumpsAfterRefresh, STORE),
    ];
    let got = in_parallel(&splits, |&(fault, _)| {
        failed_cases(move |a, b| Gated::reentrant_by_port(Some(fault), a, b))
    });
    for (&(fault, expected), failed) in splits.iter().zip(got) {
        let names: Vec<_> = failed.iter().map(|(name, _)| *name).collect();
        assert_eq!(names, expected, "{fault:?}");
    }
    // 口をまたぐと直列であること（別の口の割り込みは待ち、同じ口の割り込みは追い越す）。
    let runs = paused_runs(|a, b| Gated::reentrant_by_port(None, a, b)).expect("correct form");
    assert!(runs.waited > 0 && runs.overtaken > 0, "{runs:?}");
}

#[test]
fn control_writes_deferred_to_the_drop_are_caught() {
    let ran = run_cases(|a, b| HolderViewStore::new(Mode::DeferredCommit, a, b));
    let names: Vec<_> = ran.failed.iter().map(|(name, _)| *name).collect();
    assert_eq!(names, HELD_CASES);
    assert_eq!(ran.unconfirmed, Vec::<&str>::new());
}

#[test]
fn a_store_that_blocks_others_while_held_is_unconfirmed_not_failed() {
    let ran = run_cases(|a, b| HolderViewStore::new(Mode::RowLock, a, b));
    assert_eq!(ran.failed, []);
    assert_eq!(ran.unconfirmed, HELD_CASES);
}

#[test]
fn control_a_begin_reading_before_a_shared_lock_is_caught() {
    let failed = failed_without_overlap(Gated::reading_before_the_lock);
    let names: Vec<_> = failed.iter().map(|(name, _)| *name).collect();
    assert_eq!(names, ["interleaved store"]);
}

/// 6 組を宣言した、別の口が保持者を待つ実装は失敗にならず、件数と名前が出る。宣言が無ければ失敗する。
#[test]
fn declared_unconfirmed_cases_are_counted_and_named() {
    let row_lock = || ContractMockEnv::new(|a, b| HolderViewStore::new(Mode::RowLock, a, b));
    let held = HELD_CASES.map(|name| (name, UnconfirmedReason::HolderWaited));
    let report = main_report(&row_lock(), &held);
    report.assert_clean();
    assert_eq!(
        (report.executed(), report.failed(), report.unconfirmed()),
        (29, 0, 4)
    );
    let text = report.to_string();
    for name in HELD_CASES {
        assert!(text.contains(&format!("{name}: HolderWaited, declared=true")));
    }
    assert!(panics(&main_report(&row_lock(), &[])));
    assert!(panics(&main_report(&row_lock(), &held[..3])));

    let mut frozen = row_lock();
    frozen.time = TimePassage::Unsupported;
    let time = [
        ("marks over time", UnconfirmedReason::TimeNotPassed),
        ("held mark over time", UnconfirmedReason::TimeNotPassed),
    ];
    let mut all = held.to_vec();
    all.extend(time);
    let report = main_report(&frozen, &all);
    report.assert_clean();
    assert_eq!(report.unconfirmed(), 5);
}

/// 理由の違う宣言は、どちら向きでも受け入れない。
#[test]
fn a_declaration_with_another_reason_does_not_cover_a_case() {
    use UnconfirmedReason::{HolderWaited, TimeNotPassed};
    let mut frozen = ContractMockEnv::new(subject(None));
    frozen.time = TimePassage::Unsupported;
    let report = main_report(&frozen, &[("marks over time", TimeNotPassed)]);
    assert!(panics(&report), "held mark over time is not declared");
    let report = main_report(
        &frozen,
        &[
            ("marks over time", TimeNotPassed),
            ("held mark over time", HolderWaited),
        ],
    );
    assert!(panics(&report));
    let row_lock = ContractMockEnv::new(|a, b| HolderViewStore::new(Mode::RowLock, a, b));
    let report = main_report(
        &row_lock,
        &[
            ("held mark", HolderWaited),
            ("held store", HolderWaited),
            ("held revoke", HolderWaited),
            ("held mark over time", TimeNotPassed),
        ],
    );
    assert!(panics(&report));
}

/// 宣言できない組・知らない名前・重複は、全ケースが通っていても失敗する。
/// 宣言したが確かめられた件は失敗にせず、名前を出す。
#[test]
fn invalid_declarations_fail_even_when_every_case_passes() {
    use UnconfirmedReason::{HolderWaited, TimeNotPassed};
    let mock = ContractMockEnv::new(subject(None));
    let bad: [&[(&str, UnconfirmedReason)]; 4] = [
        &[("exclusion", HolderWaited)],
        &[("held mark", TimeNotPassed)],
        &[("no such case", HolderWaited)],
        &[("held mark", HolderWaited), ("held mark", HolderWaited)],
    ];
    for declared in bad {
        assert!(panics(&main_report(&mock, declared)), "{declared:?}");
    }
    let report = main_report(&mock, &[("held mark", HolderWaited)]);
    report.assert_clean();
    assert!(
        report
            .to_string()
            .contains("declared but confirmed: held mark")
    );
}

/// 宣言したケースが不合格なら、宣言で隠れない。
#[test]
fn a_declaration_does_not_hide_a_failure() {
    let mock = ContractMockEnv::new(subject(Some(Fault::RecordPerInstance)));
    let held = HELD_CASES.map(|name| (name, UnconfirmedReason::HolderWaited));
    let report = main_report(&mock, &held);
    assert!(report.failed() > 0);
    assert!(panics(&report));
}

/// 失効で refresh を消す作り（読み戻しが `None`）も通る。
#[test]
fn a_store_that_drops_the_refresh_on_revocation_meets_the_contract() {
    let mock = ContractMockEnv::new(subject(Some(Fault::RevokeErasesRefresh)));
    let outcomes = all_outcomes(&mock);
    assert_eq!(outcomes.len(), 32);
    assert!(
        outcomes.iter().all(|(_, v)| *v == Verdict::Passed),
        "{outcomes:?}"
    );
}

/// 環境の操作の失敗は、模型が戻り値を比べない手（失効の重ねがけ）でも不合格にする。
#[test]
fn a_failed_environment_operation_fails_the_sequences() {
    // 途中で譲る模擬にする（1 回の poll で終わる操作は、割り込みの手が流れない）。
    let shape = Shape {
        before: 1,
        after: 1,
        server: false,
    };
    let mut mock = ContractMockEnv::new(move |a, b| PacedStore::new(shape, a, b));
    mock.fails_repeated_revocation = true;
    let failed: Vec<_> = all_outcomes(&mock)
        .into_iter()
        .filter(|&(_, v)| v != Verdict::Passed)
        .collect();
    let expected = [
        "sequential calls",
        "calls across instances",
        "interleaved begin",
        "interleaved store",
        "interleaved release",
    ]
    .map(|name| (name, Verdict::Failed("the test environment failed")));
    assert_eq!(failed, expected);
}

/// 公開の割り込みの入口は、正しい模擬を通し、割れる模擬で失敗する。
#[test]
fn the_public_interleaved_entries_run_the_3_cases() {
    let good = ContractMockEnv::new(subject(None));
    let report = crate::suite::session_token_store_interleaved_report("mock", &good);
    assert_eq!((report.executed(), report.failed()), (3, 0));
    crate::suite::session_token_store_interleaved("mock", &good);
    let split = ContractMockEnv::new(subject(Some(Fault::SplitStore)));
    let entry = std::panic::AssertUnwindSafe(|| {
        crate::suite::session_token_store_interleaved("mock", &split);
    });
    assert!(std::panic::catch_unwind(entry).is_err());
}

#[test]
fn the_entries_split_the_32_cases_without_duplicates() {
    let outcomes = all_outcomes(&ContractMockEnv::new(subject(None)));
    let mut names: Vec<_> = outcomes.iter().map(|(name, _)| *name).collect();
    assert!(outcomes.iter().all(|(_, v)| *v == Verdict::Passed));
    names.sort_unstable();
    names.dedup();
    assert_eq!((outcomes.len(), names.len()), (32, 32));
    let report = main_report(&ContractMockEnv::new(subject(None)), &[]);
    assert_eq!(
        report.not_run(),
        [
            "interleaved begin",
            "interleaved store",
            "interleaved release"
        ]
    );
    for name in report.not_run() {
        assert!(
            report
                .to_string()
                .contains(&format!("not run by this entry: {name}"))
        );
    }
}

fn panics(report: &crate::suite::SessionTokenStoreReport) -> bool {
    std::panic::catch_unwind(|| report.assert_clean()).is_err()
}

/// 0 件の実行は合格にしない（AUDB-6）。
#[test]
fn a_report_without_any_case_fails() {
    let report = crate::suite::empty_report();
    assert_eq!((report.executed(), report.failed()), (0, 0));
    assert!(panics(&report));
}

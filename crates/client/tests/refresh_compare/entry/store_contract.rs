//! 更新の入口の保存の口（`SessionTokenStore`・`SessionLock`）が守る条件の契約ケース（TASK-325 3/8。OCL-56・AUDB-20）。
//! ケースは `cases.rs`、順の実行と割り込みの総当たりは `interleave.rs`、比べる模型は `model.rs`、流す相手と
//! 契約を破る向き（`Fault`）は `subject.rs`、その対照表は `controls.rs`、譲る位置などを変えた正しい形は
//! `paced.rs`、片方の枝だけ誤る形は `branch.rs`、インスタンスをまたぐと破れる形は `local.rs`、
//! 排他の保持中に別の口から見るケースは `held.rs`。
//! ケース関数は保存の口と読み戻しの口に総称で、破る向きの表は模擬の `Subject` に固定している。
//! 原子性は、1 スレッドで交互に poll し、poll の境目で読み書きが割れる形だけを見る。インスタンス間の
//! 共有は試験側の口が返す 2 つ目の口で、時間の経過は試験側の口が時間を進める実装で見る。
//! 模擬への合格は確定の根拠にしない（ACPT-7）。

mod branch;
mod cases;
mod controls;
mod held;
mod interleave;
mod local;
mod model;
mod paced;
mod subject;

use super::*;
use branch::{Branch, TARGETS, Target, WRONGS, Wrong};
use cases::{Outcome, RecordProbe};
use held::{Holding, Mode};
use interleave::Runs;
use local::{FIELDS, Gated, Local};
use paced::{Paced, Shape};
use subject::{Fault, Subject};

const CASES: usize = 29;
/// 排他を持っている間に、別の口から見るケース。
const HELD_CASES: [&str; 4] = [
    "held mark",
    "held store",
    "held revoke",
    "held mark over time",
];
/// 対照を分けて流すスレッドの数。
const WORKERS: usize = 8;

/// 互いに独立な対照を分けて流し、渡した順の結果を返す。
fn in_parallel<I: Sync, O: Send>(items: &[I], f: impl Fn(&I) -> O + Sync) -> Vec<O> {
    let next = AtomicUsize::new(0);
    let mut got: Vec<(usize, O)> = std::thread::scope(|s| {
        let workers: Vec<_> = (0..WORKERS)
            .map(|_| {
                s.spawn(|| {
                    std::iter::from_fn(|| {
                        let index = next.fetch_add(1, Ordering::SeqCst);
                        items.get(index).map(|item| (index, f(item)))
                    })
                    .collect::<Vec<_>>()
                })
            })
            .collect();
        workers
            .into_iter()
            .flat_map(|w| w.join().expect("worker"))
            .collect()
    });
    got.sort_by_key(|(index, _)| *index);
    got.into_iter().map(|(_, output)| output).collect()
}

type Case<S> = fn(&S) -> Outcome;

fn cases<S>() -> [(&'static str, Case<S>); CASES]
where
    S: SessionTokenStore<u32> + RecordProbe,
{
    [
        ("exclusion", cases::exclusion_is_held_until_the_drop),
        ("begin is unique", cases::only_one_begin_wins),
        ("begin order", cases::begin_judges_in_order),
        ("begin value", cases::begin_returns_the_stored_refresh),
        ("release", cases::release_needs_generation_and_number),
        ("mark numbers", cases::mark_numbers_are_not_reused),
        ("store is unique", cases::only_one_store_wins),
        ("refused store", cases::a_refused_store_writes_nothing),
        ("generation", cases::generations_are_visible_before_unlock),
        ("marks persist", cases::marks_outlive_the_exclusion),
        ("begin per key", cases::begin_is_per_key),
        ("release per key", cases::release_is_per_key),
        ("store per key", cases::store_is_per_key),
        ("generation per key", cases::generation_is_per_key),
        ("marks over time", cases::marks_outlive_time),
        (
            "shared exclusion",
            cases::the_exclusion_is_shared_between_instances,
        ),
        ("shared mark", cases::marks_are_shared_between_instances),
        (
            "shared generation",
            cases::generations_are_shared_between_instances,
        ),
        ("absent key", cases::a_key_never_written_has_no_record),
        ("unwinding", cases::unwinding_releases_the_exclusion),
        ("held mark", held::a_held_mark_is_visible),
        ("held store", held::a_held_store_is_visible),
        ("held revoke", held::a_revocation_reaches_the_holder),
        ("held mark over time", held::a_held_mark_outlives_time),
        ("interleaved begin", interleave::a_paused_begin_is_one_step),
        ("interleaved store", interleave::a_paused_store_is_one_step),
        (
            "sequential calls",
            interleave::sequential_calls_match_the_model,
        ),
        (
            "calls across instances",
            interleave::calls_across_instances_match_the_model,
        ),
        (
            "interleaved release",
            interleave::a_paused_release_is_one_step,
        ),
    ]
}

/// 不合格と、確かめられなかったケース（別の口が保持者を待った）。
struct Report {
    failed: Vec<(&'static str, &'static str)>,
    unconfirmed: Vec<&'static str>,
}

/// ケースごとに新しい記録で全件を流す。
fn run_cases<S>(fresh: impl Fn() -> S) -> Report
where
    S: SessionTokenStore<u32> + RecordProbe,
{
    let mut run = 0;
    let mut report = Report {
        failed: Vec::new(),
        unconfirmed: Vec::new(),
    };
    for (name, case) in cases() {
        run += 1;
        match case(&fresh()) {
            Ok(()) => {}
            Err(reason) if reason == held::UNCONFIRMED => {
                eprintln!(
                    "case not confirmed: {name}: check that writes commit before they return"
                );
                report.unconfirmed.push(name);
            }
            Err(reason) => {
                eprintln!("case failed: {name}: {reason}");
                report.failed.push((name, reason));
            }
        }
    }
    assert_eq!(run, CASES);
    report
}

/// 全ケースが確かめられる実装の、不合格のケース名と理由を返す。
fn failed_cases<S>(fresh: impl Fn() -> S) -> Vec<(&'static str, &'static str)>
where
    S: SessionTokenStore<u32> + RecordProbe,
{
    let report = run_cases(fresh);
    assert_eq!(report.unconfirmed, Vec::<&str>::new());
    report.failed
}

#[test]
fn the_mock_store_meets_the_contract() {
    assert_eq!(failed_cases(|| Subject::new(None)), []);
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
    let got = in_parallel(&shapes, |&shape| failed_cases(|| Paced::new(shape)));
    for (shape, failed) in shapes.iter().zip(got) {
        assert_eq!(failed, [], "{shape:?}");
    }
    // 開始・解放・保存を lock で直列にする形（全インスタンスで共有する）。
    assert_eq!(failed_cases(|| Gated::new(None, true)), []);
}

/// 2 つの読み書きの間で割れていても害の無い形は、落ちない。
#[test]
fn harmless_splits_meet_the_contract() {
    for fault in [
        Fault::BeginReadsRefreshBeforeChecking,
        Fault::ReleaseChecksGenerationEarly,
    ] {
        assert_eq!(failed_cases(|| Subject::new(Some(fault))), [], "{fault:?}");
    }
}

/// 総当たりが流した数を固定する（組が減る変更に気づく）。
#[test]
fn the_exhaustive_runs_are_not_empty() {
    let shape = Shape {
        before: 3,
        after: 3,
        server: false,
    };
    assert_eq!(interleave::every_sequence(&Subject::new(None)), Ok(6_435));
    let across = interleave::every_sequence_across_instances(&Subject::new(None));
    assert_eq!(across, Ok(9_455));
    let runs = |overtaken, waited| Ok(Runs { overtaken, waited });
    assert_eq!(
        interleave::every_paused_run(&Subject::new(None)),
        runs(2_170, 0)
    );
    assert_eq!(
        interleave::every_paused_run(&Paced::new(shape)),
        runs(20_460, 0)
    );
    // 全インスタンスで共有する lock では、割り込む側が待つ組が出る。
    assert_eq!(
        interleave::every_paused_run(&Gated::new(None, true)),
        runs(246, 1_924)
    );
}

/// 3 手の列で初めて落ちる形。列を短くすると見逃す。
#[test]
fn control_an_error_needs_three_steps() {
    let fault = Fault::ReleaseIgnoringNumberAfterLogin;
    let up_to = |steps| interleave::paused_release_up_to(&Subject::new(Some(fault)), steps);
    assert_eq!(up_to(2), Ok(()));
    assert!(up_to(3).is_err());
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
    let got = in_parallel(&mutants, |&(target, revoked, wrong)| {
        let mutant = Branch::new(target, revoked, wrong);
        let passed = interleave::every_sequence(&mutant).is_ok();
        (passed, mutant.changed())
    });
    let count = |want: (bool, bool)| got.iter().filter(|&&g| g == want).count();
    // 84 組の内訳: 正しい向きと同じ 25、模型と合わない 43、変えたのに合う 16。
    assert_eq!(
        (
            count((true, false)),
            count((false, true)),
            count((true, true))
        ),
        (25, 43, 16)
    );
    let unnoticed: Vec<_> = mutants
        .iter()
        .zip(&got)
        .filter(|&(_, &g)| g == (true, true))
        .map(|(&mutant, _)| mutant)
        .collect();
    let expected = [
        // 失効した記録の refresh は比べない（消す作りもある）。印は、開始が `Missing` を返し、戻る道の
        // 再ログインが消すので、観測できない。
        (Begin, true, OtherRefresh),
        (Begin, true, FlipMark),
        (Store, true, OtherRefresh),
        (Store, true, FlipMark),
        (Release, true, OtherRefresh),
        (Release, true, FlipMark),
        // 世代は進んだかだけを見る。失効した記録に残る印と refresh は上と同じ。
        (Revoke, false, ExtraGeneration),
        (Revoke, false, OtherRefresh),
        (Revoke, false, KeepMark),
        (Revoke, false, FlipMark),
        // 失効の重ねがけで世代が進むかは、文から決まらない。
        (Revoke, true, KeepGeneration),
        (Revoke, true, ExtraGeneration),
        (Revoke, true, OtherRefresh),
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
        failed_cases(|| Local::new(field, updates))
    });
    for (copy, failed) in copies.iter().zip(got) {
        let names: Vec<&str> = failed.iter().map(|f| f.0).collect();
        // 自分の書き込みで直す写しは、口をまたぐ照合だけで見える。
        if copy.1 {
            assert_eq!(names, ["calls across instances"], "{copy:?}");
        } else {
            assert!(names.contains(&"calls across instances"), "{copy:?}");
        }
    }
}

/// プロセス内の lock は原子性の代わりにならない。割れる形は、lock がインスタンスごとなら落ちる。
#[test]
fn control_a_process_local_lock_does_not_hide_a_split() {
    const BEGIN: &[&str] = &["interleaved begin"];
    const STORE: &[&str] = &["interleaved store"];
    const RELEASE: &[&str] = &["interleaved release"];
    let splits: [(Fault, &[&str]); 16] = [
        (Fault::SplitBegin, BEGIN),
        (Fault::BeginChecksRecordBeforeWaiting, BEGIN),
        (Fault::BeginTakesNumberEarly, BEGIN),
        (Fault::BeginMarksAfterCheck, BEGIN),
        (Fault::BeginReadsRefreshAfterWaiting, BEGIN),
        (Fault::SplitStore, STORE),
        (Fault::SplitStoreHidesTheSecondWrite, STORE),
        (Fault::StoreRechecksOnlyPresence, STORE),
        (Fault::StoreBumpsAfterRefresh, STORE),
        (
            Fault::StoreWritesRefreshAfterGeneration,
            &[
                "store is unique",
                "begin per key",
                "store per key",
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
        failed_cases(|| Gated::new(Some(fault), false))
    });
    for (&(fault, expected), failed) in splits.iter().zip(got) {
        let names: Vec<_> = failed.iter().map(|(name, _)| *name).collect();
        assert_eq!(names, expected, "{fault:?}");
    }
}

#[test]
fn control_writes_deferred_to_the_drop_are_caught() {
    let report = run_cases(|| Holding::new(Mode::DeferredCommit));
    let names: Vec<_> = report.failed.iter().map(|(name, _)| *name).collect();
    assert_eq!(names, HELD_CASES);
    assert_eq!(report.unconfirmed, Vec::<&str>::new());
}

#[test]
fn a_store_that_blocks_others_while_held_is_unconfirmed_not_failed() {
    let report = run_cases(|| Holding::new(Mode::RowLock));
    assert_eq!(report.failed, []);
    assert_eq!(report.unconfirmed, HELD_CASES);
}

#[test]
fn control_a_begin_reading_before_a_shared_lock_is_caught() {
    let failed = failed_cases(Gated::reading_before_the_lock);
    let names: Vec<_> = failed.iter().map(|(name, _)| *name).collect();
    assert_eq!(names, ["interleaved store"]);
}

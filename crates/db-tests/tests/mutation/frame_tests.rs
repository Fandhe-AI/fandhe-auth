//! 枠の自己試験。例の契約は試験の中だけのもので、core の契約ではない（操作名は推測で置かない）。

use super::block_on;
use super::frame::{Detection, Mutant, MutationSummary, Shape, assess, run_mutant};
use fandhe_auth_db_tests::runner::{Case, CaseFuture, run_cases};
use std::cell::Cell;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};

trait OnceGate: Send + Sync {
    /// 初回だけ true を返す例の操作。
    fn consume_once(&self) -> impl Future<Output = bool> + Send;
}

struct Correct(AtomicBool);
impl OnceGate for Correct {
    async fn consume_once(&self) -> bool {
        !self.0.swap(true, Ordering::SeqCst)
    }
}

struct Broken;
impl OnceGate for Broken {
    async fn consume_once(&self) -> bool {
        true
    }
}

fn second_fails<S: OnceGate>(s: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        if !s.consume_once().await {
            return Err("first consume rejected".to_string());
        }
        if s.consume_once().await {
            return Err("second consume succeeded".to_string());
        }
        Ok(())
    })
}

fn first_succeeds<S: OnceGate>(s: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        if s.consume_once().await {
            Ok(())
        } else {
            Err("first consume rejected".to_string())
        }
    })
}

fn table<S: OnceGate>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "case-a",
            run: first_succeeds::<S>,
        },
        Case {
            id: "case-b",
            run: second_fails::<S>,
        },
    ]
}

fn correct() -> Correct {
    Correct(AtomicBool::new(false))
}

const MUTANT: Mutant = Mutant {
    id: "M2-1",
    shape: Shape::SplitReadThenWrite,
    targets: &["case-b"],
};

#[test]
fn broken_implementation_is_detected() {
    let d = block_on(run_mutant(
        ("correct", correct, &table::<Correct>()),
        (&MUTANT, || Broken, &table::<Broken>()),
    ));
    assert_eq!(
        d,
        Detection::Detected {
            failed: vec!["case-b"]
        }
    );
}

#[test]
fn correct_implementation_as_mutant_is_undetected() {
    let d = block_on(run_mutant(
        ("correct", correct, &table::<Correct>()),
        (&MUTANT, correct, &table::<Correct>()),
    ));
    assert_eq!(d, Detection::Undetected { failed: vec![] });
}

#[test]
fn failure_outside_targets_is_undetected() {
    let m = Mutant {
        targets: &["case-a"],
        ..MUTANT
    };
    let d = block_on(run_mutant(
        ("correct", correct, &table::<Correct>()),
        (&m, || Broken, &table::<Broken>()),
    ));
    assert_eq!(
        d,
        Detection::Undetected {
            failed: vec!["case-b"]
        }
    );
}

#[test]
fn empty_table_is_no_cases() {
    let d = block_on(run_mutant(
        ("correct", correct, &table::<Correct>()),
        (&MUTANT, || Broken, &[]),
    ));
    assert_eq!(d, Detection::NoCases);
}

#[test]
fn failing_baseline_is_not_a_detection() {
    let d = block_on(run_mutant(
        ("broken", || Broken, &table::<Broken>()),
        (&MUTANT, || Broken, &table::<Broken>()),
    ));
    assert_eq!(
        d,
        Detection::BaselineFailed {
            failed: vec!["case-b"]
        }
    );
}

#[test]
fn mismatched_ids_or_targets() {
    let base = block_on(run_cases("c", correct, &table::<Correct>()));
    let shorter = block_on(run_cases("m", || Broken, &table::<Broken>()[..1]));
    assert_eq!(assess(&base, &shorter, &["case-a"]), Detection::Mismatched);
    let mutated = block_on(run_cases("m", || Broken, &table::<Broken>()));
    assert_eq!(assess(&base, &mutated, &["nope"]), Detection::Mismatched);
    assert_eq!(assess(&base, &mutated, &[]), Detection::Mismatched);
}

#[test]
fn factory_is_called_once_per_case_for_each_side() {
    let (b, m) = (Cell::new(0), Cell::new(0));
    block_on(run_mutant(
        (
            "correct",
            || {
                b.set(b.get() + 1);
                correct()
            },
            &table::<Correct>(),
        ),
        (
            &MUTANT,
            || {
                m.set(m.get() + 1);
                Broken
            },
            &table::<Broken>(),
        ),
    ));
    assert_eq!((b.get(), m.get()), (2, 2));
}

#[test]
fn summary_counts_executed_and_undetected_separately() {
    let mut s = MutationSummary::default();
    assert_eq!((s.executed(), s.undetected()), (0, 0));
    s.push(
        &MUTANT,
        Detection::Detected {
            failed: vec!["case-b"],
        },
    );
    s.push(&MUTANT, Detection::NoCases);
    assert_eq!((s.executed(), s.undetected()), (2, 1));
}

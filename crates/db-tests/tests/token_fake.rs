//! refresh の回転の契約ケース（AUDB-17）を、試験専用の偽の実装で確かめる（TASK-594 2/6）。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。値は保持せず、std のハッシュ値（試験専用で暗号用ではない）だけを持つ。
//! 変異 M9-1 の本試験は #782。ここは表そのものの検知力の確認。

use fandhe_auth_core::db_contract::{
    NewRefresh, Recorded, RefreshRotation, RefreshRotationOutcome, Rejection, StoreError,
    TokenStore,
};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::contract::token::{
    RefreshInterruptedRotate, RefreshSeed, RotateInjection,
};
use fandhe_auth_db_tests::runner::{Report, run_cases};
use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::future::Future;
use std::hash::{Hash, Hasher};
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

fn digest(plain: &str) -> u64 {
    let mut h = DefaultHasher::new();
    plain.hash(&mut h);
    h.finish()
}

/// 壊し方。`Correct` が対照。
#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Correct,
    /// 新しいものを発行しない。
    NoIssue,
    /// 旧いものを消費しない。
    NoConsume,
    /// 期限の判定が `now <= exp`。
    InclusiveExpiry,
    /// 拒否のときにも発行する。
    IssueOnReject,
    /// 注入の位置までの段を確定してから失敗を返す（文ごとに別のトランザクション）。
    SeparateCommits,
    /// 注入を無視して普通に回す。
    IgnoreInjection,
}

struct Fake {
    mode: Mode,
    /// ハッシュ値から (期限, 消費済みか)。
    rows: Mutex<HashMap<u64, (i64, bool)>>,
}

impl Fake {
    fn new(mode: Mode) -> Self {
        Self {
            mode,
            rows: Mutex::default(),
        }
    }
}

impl RefreshSeed for Fake {
    fn seed_refresh(
        &self,
        first: &NewRefresh,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.rows.lock().expect("lock").insert(
            digest(first.secret().expose()),
            (first.expires_at_ms(), false),
        );
        std::future::ready(Ok(()))
    }
}

impl RefreshInterruptedRotate for Fake {
    fn rotate_refresh_interrupted(
        &self,
        rotation: Recorded<RefreshRotation>,
        at: RotateInjection,
    ) -> impl Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send {
        match self.mode {
            Mode::IgnoreInjection => return self.rotate(rotation),
            Mode::SeparateCommits => {
                let (change, _) = rotation.into_parts();
                let key = digest(change.presented().secret().expose());
                let mut rows = self.rows.lock().expect("lock");
                if let Some(row) = rows.get_mut(&key) {
                    row.1 = true;
                }
                if at != RotateInjection::AfterConsume {
                    rows.insert(
                        digest(change.next().secret().expose()),
                        (change.next().expires_at_ms(), false),
                    );
                }
            }
            _ => {}
        }
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl TokenStore for Fake {
    fn rotate_refresh(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> impl Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send {
        self.rotate(rotation)
    }
}

impl Fake {
    fn rotate(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> std::future::Ready<Result<RefreshRotationOutcome, StoreError>> {
        let (change, _) = rotation.into_parts();
        let key = digest(change.presented().secret().expose());
        let next = (
            digest(change.next().secret().expose()),
            (change.next().expires_at_ms(), false),
        );
        let now = change.now_ms();
        let mut rows = self.rows.lock().expect("lock");
        let live = rows.get(&key).is_some_and(|(exp, consumed)| {
            let fresh = if self.mode == Mode::InclusiveExpiry {
                now <= *exp
            } else {
                now < *exp
            };
            !consumed && fresh
        });
        let r = if live {
            if self.mode != Mode::NoConsume {
                rows.get_mut(&key).expect("row").1 = true;
            }
            if self.mode != Mode::NoIssue {
                rows.insert(next.0, next.1);
            }
            Ok(RefreshRotationOutcome::Rotated)
        } else {
            if self.mode == Mode::IssueOnReject {
                rows.insert(next.0, next.1);
            }
            Err(StoreError::Rejected(Rejection::Expired))
        };
        std::future::ready(r)
    }
}

fn run(mode: Mode) -> Report {
    block_on(run_cases(
        "fake",
        || Fake::new(mode),
        &contract::token::rotation_cases(),
    ))
}

fn failed(report: &Report) -> Vec<usize> {
    (0..report.executed())
        .filter(|i| report.outcomes[*i].failure.is_some())
        .collect()
}

#[test]
fn correct_store_passes() {
    let r = run(Mode::Correct);
    assert_eq!((r.executed(), r.failed()), (2, 0));
}

#[test]
fn store_that_does_not_issue_fails_the_rotation_case() {
    assert_eq!(failed(&run(Mode::NoIssue)), vec![0]);
}

#[test]
fn store_that_does_not_consume_fails_the_rotation_case() {
    assert_eq!(failed(&run(Mode::NoConsume)), vec![0]);
}

#[test]
fn store_with_inclusive_expiry_fails_the_boundary_case() {
    assert_eq!(failed(&run(Mode::InclusiveExpiry)), vec![1]);
}

#[test]
fn store_that_issues_on_reject_fails_the_reject_case() {
    assert_eq!(failed(&run(Mode::IssueOnReject)), vec![1]);
}

fn run_injection(mode: Mode) -> Report {
    block_on(run_cases(
        "fake",
        || Fake::new(mode),
        &contract::token::injection_cases(),
    ))
}

#[test]
fn correct_store_passes_the_injection_table() {
    let r = run_injection(Mode::Correct);
    assert_eq!((r.executed(), r.failed()), (2, 0));
}

#[test]
fn store_that_commits_statements_separately_fails_the_injection_case() {
    assert_eq!(failed(&run_injection(Mode::SeparateCommits)), vec![0]);
}

#[test]
fn store_that_ignores_the_injection_fails_the_injection_case() {
    assert_eq!(failed(&run_injection(Mode::IgnoreInjection)), vec![0]);
}

#[test]
fn store_that_does_not_issue_fails_the_injection_and_chain_cases() {
    assert_eq!(failed(&run_injection(Mode::NoIssue)), vec![0, 1]);
}

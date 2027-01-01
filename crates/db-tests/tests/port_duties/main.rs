//! 口の義務の入口の自己試験。正しい模擬は全件合格し、壊した模擬は決めたケースだけが落ちる（`TASK-718`・`LIB-13`）。
//!
//! 変異ごとに落ちるケースを固定し、どのケースにも落とす変異が 1 つ以上あることを確かめる。

mod attempts;
mod clients;
mod jwks;

use std::task::{Context, Poll, Waker};
use std::time::Duration;

use fandhe_auth_db_tests::contract::session_token_store::Task;
use fandhe_auth_db_tests::suite::{DutyVerdict, PortDutyReport};

/// 呼び出し 1 回の上限（試験の値）。
pub const LIMIT: Duration = Duration::from_millis(200);

/// ランタイムなしで進める関数。上限のミリ秒の数だけ poll する。
pub fn advance(mut task: Task<'_>, limit: Duration) {
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..limit.as_millis() {
        if matches!(task.as_mut().poll(&mut cx), Poll::Ready(())) {
            return;
        }
    }
}

/// 不合格のケースの名前（確かめられない件は検出に数えない）。
pub fn failed(report: &PortDutyReport) -> Vec<&'static str> {
    report
        .outcomes()
        .iter()
        .filter(|(_, v)| matches!(v, DutyVerdict::Failed(_)))
        .map(|&(name, _)| name)
        .collect()
}

/// 確かめられないケースの名前。
pub fn unconfirmed(report: &PortDutyReport) -> Vec<&'static str> {
    report
        .outcomes()
        .iter()
        .filter(|(_, v)| matches!(v, DutyVerdict::Unconfirmed(_)))
        .map(|&(name, _)| name)
        .collect()
}

/// `assert_clean` が失敗するか。
pub fn is_unclean(report: &PortDutyReport) -> bool {
    std::panic::catch_unwind(|| report.assert_clean()).is_err()
}

/// 変異 × 落ちたケースを照合し、全てのケースに落とす変異があることを確かめる。
pub fn check_mutants<M: Copy + std::fmt::Debug>(
    correct: &PortDutyReport,
    mutants: &[(M, &[&'static str])],
    report: impl Fn(M) -> PortDutyReport,
) {
    correct.assert_clean();
    let mut caught = std::collections::BTreeSet::new();
    for &(mutant, expected) in mutants {
        let mut failed = failed(&report(mutant));
        eprintln!("MUTANT {mutant:?} -> {failed:?}");
        failed.sort_unstable();
        let mut expected = expected.to_vec();
        expected.sort_unstable();
        assert_eq!(failed, expected, "{mutant:?}");
        assert!(!failed.is_empty(), "{mutant:?} survived");
        caught.extend(failed);
    }
    for &(name, _) in correct.outcomes() {
        assert!(caught.contains(name), "no mutant drops: {name}");
    }
}

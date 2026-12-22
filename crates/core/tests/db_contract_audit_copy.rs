//! 監査の写しの照合の受け口を crate の外から使う試験（TASK-499 3/6。AAUD-29）。
//!
//! 〔モック〕の形の確認だけで、改ざんの検知は確かめていない（照合する実装は後続の段）。AAUD-29 を確定にしない（ACPT-7）。

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::db_contract::{
    AuditCopyDifference, AuditCopyFinding, AuditCopyKey, AuditCopyReconcileError,
    AuditCopyReconciler, AuditCopyReport, AuditKind, AuditRecordFields, NewAuditEntry,
};

struct Fixed(Result<AuditCopyReport, AuditCopyReconcileError>);

impl AuditCopyReconciler for Fixed {
    fn reconcile_audit_copy(
        &self,
    ) -> impl Future<Output = Result<AuditCopyReport, AuditCopyReconcileError>> + Send {
        std::future::ready(self.0.clone())
    }
}

/// すぐ終わる future だけを扱う。
fn run<F: Future>(f: F) -> F::Output {
    match pin!(f).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("pending"),
    }
}

#[test]
fn report_keeps_three_kinds_apart() {
    let kinds = [
        AuditCopyDifference::Mismatch,
        AuditCopyDifference::MissingInStore,
        AuditCopyDifference::MissingInCopy,
    ];
    let findings = (1u8..)
        .zip(kinds)
        .map(|(k, d)| AuditCopyFinding::new(AuditCopyKey::new(vec![k]).unwrap(), d))
        .collect();
    let report = run(Fixed(Ok(AuditCopyReport::new(5, 2, findings))).reconcile_audit_copy())
        .expect("report");
    assert_eq!((report.compared(), report.uncopied()), (5, 2));
    let got: Vec<_> = report
        .findings()
        .iter()
        .map(|f| (f.key().as_bytes()[0], f.difference()))
        .collect();
    assert_eq!(got, [(1, kinds[0]), (2, kinds[1]), (3, kinds[2])]);
}

#[test]
fn errors_stay_errors() {
    for e in [
        AuditCopyReconcileError::StoreUnavailable,
        AuditCopyReconcileError::CopyUnavailable,
    ] {
        assert_eq!(run(Fixed(Err(e)).reconcile_audit_copy()), Err(e));
        assert!(!e.to_string().is_empty());
    }
}

#[test]
fn write_side_and_read_back_side_give_same_bytes() {
    let entry = NewAuditEntry::new(AuditKind::new("login_failed").unwrap(), 42);
    let read_back = AuditRecordFields::new("login_failed", 42).canonical_bytes();
    assert_eq!(entry.canonical_bytes(), read_back);
    assert_eq!(
        AuditCopyDifference::between(Some(&read_back), Some(entry.canonical_bytes().as_bytes())),
        None
    );
}

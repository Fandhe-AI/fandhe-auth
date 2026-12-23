//! 監査の写しの照合の試験用のメモリ実装が、想定どおりに動くことの試験（TASK-499 4/6。AAUD-29）。
//! 〔モック〕の確認で、AAUD-29 の充足・確定の根拠にしない（ACPT-7）。
//! `before_transfer_is_not_found` の試験は、転送の前の改ざんが見つからないという限界を示す。

mod broken;
mod contract;
mod store;

use fandhe_auth_core::db_contract::{
    AuditCopyDifference, AuditCopyReconcileError, AuditCopyReconciler, AuditCopyReport,
    AuditDetail, AuditStore, NewAuditEntry,
};
use fandhe_auth_db_tests::contract::audit::{fields_entries, missing_entries};
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};
use store::MemoryAuditCopy;

use AuditCopyDifference::{Mismatch, MissingInCopy, MissingInStore};

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("future must complete immediately"),
    }
}

fn samples() -> Vec<NewAuditEntry> {
    let mut v = fields_entries();
    v.extend(missing_entries());
    v
}

fn append(s: &MemoryAuditCopy, entry: &NewAuditEntry) {
    block_on(s.append_audit_entry(entry)).expect("append");
}

/// 見本の全件を足す。キーは 0 からの連番になる。
fn seeded() -> (MemoryAuditCopy, u64) {
    let s = MemoryAuditCopy::default();
    let all = samples();
    for e in &all {
        append(&s, e);
    }
    (s, all.len() as u64)
}

fn rewritten(i: usize) -> NewAuditEntry {
    samples()[i]
        .clone()
        .with_detail(AuditDetail::new("rewritten").expect("detail"))
}

fn reconcile(s: &MemoryAuditCopy) -> AuditCopyReport {
    block_on(s.reconcile_audit_copy()).expect("reconcile")
}

/// (照合した件数, 転送の前の件数, 差のキーと種類)。
fn summary(s: &MemoryAuditCopy) -> (u64, u64, Vec<(u64, AuditCopyDifference)>) {
    let r = reconcile(s);
    let findings = r
        .findings()
        .iter()
        .map(|f| {
            let key = f.key().as_bytes().try_into().expect("8 bytes");
            (u64::from_be_bytes(key), f.difference())
        })
        .collect();
    (r.compared(), r.uncopied(), findings)
}

#[test]
fn aaud_29_untouched_records_have_no_difference() {
    let (s, n) = seeded();
    assert!(n > 0);
    assert_eq!(s.transfer() as u64, n);
    assert_eq!(summary(&s), (n, 0, vec![]));
}

#[test]
fn aaud_29_rewrite_after_transfer_is_mismatch() {
    let (s, n) = seeded();
    s.transfer();
    s.admin_rewrite(1, &rewritten(1));
    assert_eq!(summary(&s), (n, 0, vec![(1, Mismatch)]));
}

#[test]
fn aaud_29_column_only_rewrite_is_mismatch() {
    // 転送の後と前の両方。前でも、転送待ちのバイト列が元のままなら見つかる。
    for transfer_first in [true, false] {
        let (s, n) = seeded();
        if transfer_first {
            s.transfer();
        }
        s.admin_rewrite_columns(1, &rewritten(1));
        s.transfer();
        assert_eq!(summary(&s), (n, 0, vec![(1, Mismatch)]));
    }
}

#[test]
fn aaud_29_removal_after_transfer_is_missing_in_store() {
    for key_from_end in [3, 1] {
        let (s, n) = seeded();
        s.transfer();
        let key = n - key_from_end;
        s.admin_remove(key);
        assert_eq!(summary(&s), (n, 0, vec![(key, MissingInStore)]));
        // 末尾を消しても、後の追記は同じキーを使わない。
        append(&s, &samples()[0]);
        assert_eq!(s.transfer(), 1);
        assert_eq!(summary(&s), (n + 1, 0, vec![(key, MissingInStore)]));
    }
}

#[test]
fn aaud_29_insert_below_transfer_position_is_missing_in_copy() {
    let (s, n) = seeded();
    s.admin_put(n + 5, &samples()[0]);
    s.transfer();
    s.admin_put(n + 2, &samples()[1]);
    assert_eq!(summary(&s), (n + 2, 0, vec![(n + 2, MissingInCopy)]));
}

#[test]
fn aaud_29_unreadable_row_after_transfer_is_mismatch() {
    let (s, n) = seeded();
    s.transfer();
    s.admin_corrupt(2);
    assert_eq!(summary(&s), (n, 0, vec![(2, Mismatch)]));
}

#[test]
fn aaud_29_row_appended_after_transfer_is_uncopied() {
    let (s, n) = seeded();
    s.transfer();
    append(&s, &samples()[0]);
    assert_eq!(summary(&s), (n, 1, vec![]));
    assert_eq!(s.transfer(), 1);
    assert_eq!(summary(&s), (n + 1, 0, vec![]));
}

#[test]
fn aaud_29_unreadable_row_before_transfer_is_uncopied_until_transfer() {
    // 写しが空の場合と、写しの後の末尾の行の場合。
    let (s, n) = seeded();
    s.admin_corrupt(2);
    assert_eq!(summary(&s), (0, n, vec![]));
    s.transfer();
    assert_eq!(summary(&s), (n, 0, vec![(2, Mismatch)]));

    let (s, n) = seeded();
    s.transfer();
    append(&s, &samples()[0]);
    s.admin_corrupt(n);
    assert_eq!(summary(&s), (n, 1, vec![]));
    s.transfer();
    assert_eq!(summary(&s), (n + 1, 0, vec![(n, Mismatch)]));
}

#[test]
fn aaud_29_rewrite_before_transfer_is_not_found() {
    let (s, n) = seeded();
    s.admin_rewrite(1, &rewritten(1));
    assert_eq!(summary(&s), (0, n, vec![]));
    s.transfer();
    assert_eq!(summary(&s), (n, 0, vec![]));
}

#[test]
fn aaud_29_removal_before_transfer_is_not_found() {
    let (s, n) = seeded();
    s.admin_remove(1);
    s.transfer();
    assert_eq!(summary(&s), (n - 1, 0, vec![]));
}

#[test]
fn aaud_29_insert_before_transfer_is_not_found() {
    let (s, n) = seeded();
    s.transfer();
    s.admin_put(n, &samples()[0]);
    assert_eq!(s.transfer(), 1);
    assert_eq!(summary(&s), (n + 1, 0, vec![]));
}

#[test]
fn aaud_29_unavailable_side_is_an_error() {
    let (s, n) = seeded();
    s.transfer();
    s.admin_rewrite(1, &rewritten(1));
    for e in [
        AuditCopyReconcileError::StoreUnavailable,
        AuditCopyReconcileError::CopyUnavailable,
    ] {
        s.fail_with(Some(e));
        assert_eq!(block_on(s.reconcile_audit_copy()), Err(e));
    }
    s.fail_with(None);
    assert_eq!(summary(&s), (n, 0, vec![(1, Mismatch)]));
}

#[test]
fn aaud_29_repeated_transfer_changes_nothing() {
    let (s, n) = seeded();
    s.transfer();
    s.admin_rewrite(1, &rewritten(1));
    let before = reconcile(&s);
    assert_eq!(s.transfer(), 0);
    assert_eq!(reconcile(&s), before);
    assert_eq!(summary(&s), (n, 0, vec![(1, Mismatch)]));
}

#[test]
fn aaud_42_debug_hides_values() {
    let (s, _) = seeded();
    s.transfer();
    assert_eq!(format!("{s:?}"), "MemoryAuditCopy(..)");
}

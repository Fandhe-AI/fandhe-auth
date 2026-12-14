//! AUDB-50 の更新・削除の拒否のケースを、試験専用の偽の実装で確かめる（TASK-611 4/4）。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。

use fandhe_auth_core::db_contract::{AuditKind, AuditStore, NewAuditEntry, StoreError};
use fandhe_auth_db_tests::contract::audit::{
    AuditReadBack, AuditTamperOutcome, AuditTamperProbe, ReadBackAuditEntry, append_only_cases,
};
use fandhe_auth_db_tests::runner::{Report, run_cases};
use std::future::Future;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..1000 {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
    }
    panic!("future still pending after 1000 polls");
}

#[derive(Clone, Copy)]
enum Mode {
    Correct,
    /// 更新が通り、詳細を書き換える（M22-1 相当）。
    AllowsUpdate,
    /// 削除が通り、行を消す（M22-1 相当）。
    AllowsDelete,
    /// 実行されたが 0 行（拒否ではない）。
    AppliedNoRows,
    /// 拒否以外の失敗を返す。
    FailedNotDenied,
    /// 拒否を返しつつ行を変える。
    DeniedButMutates,
    /// 1 回目だけ通る。
    AllowsFirstOnly,
    /// 試行の後の追記を拒む。
    AppendBlockedAfterProbe,
}

struct Fake {
    mode: Mode,
    rows: Mutex<Vec<ReadBackAuditEntry>>,
    probes: AtomicUsize,
}

impl AuditStore for Fake {
    fn append_audit_entry(
        &self,
        entry: &NewAuditEntry,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let res = if matches!(self.mode, Mode::AppendBlockedAfterProbe)
            && self.probes.load(Ordering::SeqCst) > 0
        {
            Err(StoreError::Unknown)
        } else {
            self.rows
                .lock()
                .expect("lock")
                .push(ReadBackAuditEntry::from(entry));
            Ok(())
        };
        std::future::ready(res)
    }
}

impl AuditReadBack for Fake {
    fn read_back_audit_entries(
        &self,
        kind: AuditKind,
    ) -> impl Future<Output = Result<Vec<ReadBackAuditEntry>, StoreError>> + Send {
        let rows = self.rows.lock().expect("lock");
        std::future::ready(Ok(rows
            .iter()
            .filter(|e| e.kind() == kind.as_str())
            .cloned()
            .collect()))
    }
}

impl Fake {
    fn probe(&self, update: bool) -> AuditTamperOutcome {
        let n = self.probes.fetch_add(1, Ordering::SeqCst);
        let mut rows = self.rows.lock().expect("lock");
        let applied = |rows: u64| AuditTamperOutcome::Applied { rows };
        match (self.mode, update) {
            (Mode::AllowsUpdate, true) => {
                let r = rows.len() as u64;
                for e in rows.iter_mut() {
                    *e = ReadBackAuditEntry::new(e.kind(), e.at_ms() + 1);
                }
                applied(r)
            }
            (Mode::AllowsDelete, false) => {
                let r = rows.len() as u64;
                rows.clear();
                applied(r)
            }
            (Mode::AppliedNoRows, _) => applied(0),
            (Mode::FailedNotDenied, _) => AuditTamperOutcome::Failed,
            (Mode::DeniedButMutates, true) => {
                if let Some(e) = rows.first_mut() {
                    *e = ReadBackAuditEntry::new(e.kind(), e.at_ms() + 1);
                }
                AuditTamperOutcome::Denied
            }
            (Mode::AllowsFirstOnly, _) if n == 0 => applied(0),
            _ => AuditTamperOutcome::Denied,
        }
    }
}

impl AuditTamperProbe for Fake {
    fn try_update_audit_entries(
        &self,
        _kind: AuditKind,
    ) -> impl Future<Output = AuditTamperOutcome> + Send {
        std::future::ready(self.probe(true))
    }

    fn try_delete_audit_entries(
        &self,
        _kind: AuditKind,
    ) -> impl Future<Output = AuditTamperOutcome> + Send {
        std::future::ready(self.probe(false))
    }
}

fn run(mode: Mode) -> Report {
    block_on(run_cases(
        "fake",
        || Fake {
            mode,
            rows: Mutex::new(Vec::new()),
            probes: AtomicUsize::new(0),
        },
        &append_only_cases(),
    ))
}

#[test]
fn correct_fake_passes() {
    let r = run(Mode::Correct);
    assert_eq!((r.executed(), r.failed()), (1, 0), "{r:?}");
}

#[test]
fn mutants_fail() {
    for mode in [
        Mode::AllowsUpdate,
        Mode::AllowsDelete,
        Mode::AppliedNoRows,
        Mode::FailedNotDenied,
        Mode::DeniedButMutates,
        Mode::AllowsFirstOnly,
        Mode::AppendBlockedAfterProbe,
    ] {
        let r = run(mode);
        assert_eq!((r.executed(), r.failed()), (1, 1), "{r:?}");
    }
}

#[test]
fn failure_reasons_carry_no_values() {
    // シード（fields_entries）の値が理由文に出ないこと。全ての失敗の型で確かめる。
    let seeds = [
        "1700000000",
        "adb_detail",
        "adb-audit-kid",
        "192.0.2",
        "198.51.100",
        "2001:db8",
        "[1, 2, 3]",
        "[4, 5]",
        "[6, 7]",
    ];
    let modes = [
        Mode::AllowsUpdate,
        Mode::AllowsDelete,
        Mode::AppliedNoRows,
        Mode::FailedNotDenied,
        Mode::DeniedButMutates,
        Mode::AllowsFirstOnly,
        Mode::AppendBlockedAfterProbe,
    ];
    for mode in modes {
        let r = run(mode);
        let msg = r.outcomes[0].failure.as_deref().expect("failed");
        for s in seeds {
            assert!(!msg.contains(s), "seed value {s} leaked: {msg}");
        }
    }
}

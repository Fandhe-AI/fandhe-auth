//! AUDB-26 の失敗の監査のケースを、試験専用の偽の実装で確かめる（TASK-601 3/4）。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。合格を AUDB-26 の確定に数えない（ACPT-7）。

use fandhe_auth_core::db_contract::{AuditKind, AuditStore, NewAuditEntry, Rejection, StoreError};
use fandhe_auth_db_tests::contract::audit::{
    AuditBusinessReadBack, AuditBusinessUnit, AuditReadBack, AuditedBusiness, BusinessUnitEnd,
    BusinessUnitOutcome, ReadBackAuditEntry, failure_cases,
};
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
use std::future::Future;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    // 偽の実装は即座に Ready を返す。Pending が続くなら無限に回さず失敗させる。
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
    /// 巻き戻しの指示でも確定し、`RolledBack` を返す。
    IgnoresRollback,
    /// 成功の監査を単位の外で即時に書く。
    SuccessAuditOutsideUnit,
    /// 確定しても成功の監査を書かない。
    SuccessAuditMissing,
    /// 期限切れでも書いて確定する。
    ExpiredWrites,
    /// 追記で `Ok` を返すが保存しない。
    AppendLost,
    /// 追記が `Retryable`。
    AppendRetryable,
    /// 業務の単位が `Unknown`。
    BusinessUnknown,
    /// 読み返しが失敗する。
    ReadBackFails,
}

#[derive(Default)]
struct State {
    writes: Vec<i64>,
    audits: Vec<ReadBackAuditEntry>,
}

struct Fake(Mode, Mutex<State>);

fn save(st: &mut State, e: &NewAuditEntry) {
    st.audits
        .push(ReadBackAuditEntry::new(e.kind().as_str(), e.at_ms()));
}

impl AuditStore for Fake {
    fn append_audit_entry(
        &self,
        entry: &NewAuditEntry,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let res = match self.0 {
            Mode::AppendRetryable => Err(StoreError::Retryable),
            Mode::AppendLost => Ok(()),
            _ => {
                save(&mut self.1.lock().expect("lock"), entry);
                Ok(())
            }
        };
        std::future::ready(res)
    }
}

impl AuditBusinessUnit for Fake {
    fn run_audited_business(
        &self,
        unit: &AuditedBusiness,
        now_ms: i64,
        end: BusinessUnitEnd,
    ) -> impl Future<Output = Result<BusinessUnitOutcome, StoreError>> + Send {
        let mut st = self.1.lock().expect("lock");
        let res = (|| {
            if matches!(self.0, Mode::BusinessUnknown) {
                return Err(StoreError::Unknown);
            }
            let expired = now_ms >= unit.expires_at_ms();
            if expired && !matches!(self.0, Mode::ExpiredWrites) {
                return Err(StoreError::Rejected(Rejection::Expired));
            }
            if matches!(self.0, Mode::SuccessAuditOutsideUnit) {
                save(&mut st, unit.success());
            }
            let rollback = end == BusinessUnitEnd::RollbackAfterWrites;
            if rollback && !matches!(self.0, Mode::IgnoresRollback) {
                return Ok(BusinessUnitOutcome::RolledBack);
            }
            st.writes.push(unit.key());
            if !matches!(
                self.0,
                Mode::SuccessAuditMissing | Mode::SuccessAuditOutsideUnit
            ) {
                save(&mut st, unit.success());
            }
            Ok(if rollback {
                BusinessUnitOutcome::RolledBack
            } else {
                BusinessUnitOutcome::Committed
            })
        })();
        std::future::ready(res)
    }
}

impl AuditBusinessReadBack for Fake {
    fn count_business_writes(
        &self,
        key: i64,
    ) -> impl Future<Output = Result<usize, StoreError>> + Send {
        let res = if matches!(self.0, Mode::ReadBackFails) {
            Err(StoreError::Unknown)
        } else {
            Ok(self
                .1
                .lock()
                .expect("lock")
                .writes
                .iter()
                .filter(|k| **k == key)
                .count())
        };
        std::future::ready(res)
    }
}

impl AuditReadBack for Fake {
    fn read_back_audit_entries(
        &self,
        kind: AuditKind,
    ) -> impl Future<Output = Result<Vec<ReadBackAuditEntry>, StoreError>> + Send {
        let res = if matches!(self.0, Mode::ReadBackFails) {
            Err(StoreError::Unknown)
        } else {
            Ok(self
                .1
                .lock()
                .expect("lock")
                .audits
                .iter()
                .filter(|e| e.kind() == kind.as_str())
                .cloned()
                .collect())
        };
        std::future::ready(res)
    }
}

fn run(mode: Mode) -> TableRun {
    block_on(run_cases(
        "fake",
        || Fake(mode, Mutex::new(State::default())),
        &failure_cases(),
    ))
}

fn failed(r: &TableRun) -> Vec<bool> {
    r.outcomes().iter().map(|o| o.failure().is_some()).collect()
}

#[test]
fn correct_fake_passes_all_three_cases() {
    let r = run(Mode::Correct);
    assert_eq!((r.executed(), r.failed()), (3, 0), "{r:?}");
}

#[test]
fn mutants_fail_the_case_they_hit() {
    // [0] 巻き戻し [1] 期限切れ [2] 成功の数の一致
    assert_eq!(failed(&run(Mode::IgnoresRollback)), [true, false, true]);
    assert_eq!(
        failed(&run(Mode::SuccessAuditOutsideUnit)),
        [true, false, true]
    );
    assert_eq!(
        failed(&run(Mode::SuccessAuditMissing)),
        [false, false, true]
    );
    assert_eq!(failed(&run(Mode::ExpiredWrites)), [false, true, false]);
    assert_eq!(failed(&run(Mode::AppendLost)), [true, true, true]);
    assert_eq!(failed(&run(Mode::AppendRetryable)), [true, true, true]);
    assert_eq!(failed(&run(Mode::BusinessUnknown)), [true, true, true]);
    assert_eq!(failed(&run(Mode::ReadBackFails)), [true, true, true]);
}

#[test]
fn failure_reasons_carry_no_values() {
    // 理由は段の名前・番号・件数だけ。鍵・時刻の値（試験の値）を出さない。
    for o in run(Mode::AppendLost).outcomes() {
        let msg = o.failure().expect("failed");
        assert!(
            !["1000000", "2000000", "3000000", "4000000"]
                .iter()
                .any(|v| msg.contains(v)),
            "{msg}"
        );
    }
}

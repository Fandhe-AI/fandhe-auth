//! 変異 M23-1: 失敗の監査を業務と同じ単位に相乗りさせ、業務の巻き戻しで一緒に消す（TASK-601 4/4。ADB-23・AUDB-26）。
//!
//! 定義は `02-poc-plan.md` の ADB-23 の行。本物のケース表 `failure_cases()` を流して検知を確かめる。
//! 狙いは巻き戻しのケース `ADB-23/rollback`。巻き戻さない単位（期限切れ・確定）では変異が見えない。
//! 何を記録するか（種類・項目）は `TASK-477` ほか監査の TASK 群の範囲で、ここは書く順序と単位だけを見る。
//! PG の表に当てる検知の全数は TASK-627。模擬での検知は `AUDB-26` の確定にも組込み先の合格にも数えない（ACPT-7）。
//! 模擬の保存先は整数の鍵・時刻だけを持ち、不合格の理由はケース側の段の名前・番号・件数だけ（SECR-23〜27）。

use super::block_on;
use super::frame::{Detection, Mutant, MutationSummary, Shape, run_mutant};
use fandhe_auth_core::db_contract::{AuditKind, AuditStore, NewAuditEntry, Rejection, StoreError};
use fandhe_auth_db_tests::contract::audit::{
    AuditBusinessReadBack, AuditBusinessUnit, AuditReadBack, AuditedBusiness, BusinessUnitEnd,
    BusinessUnitOutcome, ReadBackAuditEntry, failure_cases,
};
use fandhe_auth_db_tests::runner::run_cases;
use std::future::{Future, ready};
use std::sync::Mutex;

#[derive(Clone, Default)]
struct State {
    writes: Vec<i64>,
    audits: Vec<ReadBackAuditEntry>,
}

/// 開いたままの単位。`keep` なら終わりで確定し、そうでなければ捨てる。
struct Unit {
    work: State,
    keep: bool,
}

#[derive(Default)]
struct Inner {
    committed: State,
    open: Option<Unit>,
    commits: usize,
}

impl Inner {
    /// 開いた単位を終わらせる。
    fn settle(&mut self) {
        if let Some(u) = self.open.take()
            && u.keep
        {
            self.committed = u.work;
            self.commits += 1;
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Control,
    AuditJoinsBusinessUnit,
}

/// 対照と変異の差は `mode` だけ。
struct Audits {
    inner: Mutex<Inner>,
    mode: Mode,
}

impl Audits {
    fn new(mode: Mode) -> Self {
        Self {
            inner: Mutex::default(),
            mode,
        }
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Inner>, StoreError> {
        self.inner.lock().map_err(|_| StoreError::Unknown)
    }

    fn append(&self, e: &NewAuditEntry) -> Result<(), StoreError> {
        let mut g = self.lock()?;
        let entry = ReadBackAuditEntry::new(e.kind().as_str(), e.at_ms());
        match (self.mode, g.open.as_mut()) {
            (Mode::AuditJoinsBusinessUnit, Some(u)) => {
                u.work.audits.push(entry);
                g.settle();
            }
            _ => {
                g.committed.audits.push(entry);
                g.commits += 1;
            }
        }
        Ok(())
    }

    fn run(
        &self,
        unit: &AuditedBusiness,
        now_ms: i64,
        end: BusinessUnitEnd,
    ) -> Result<BusinessUnitOutcome, StoreError> {
        let mut g = self.lock()?;
        g.settle();
        let join = self.mode == Mode::AuditJoinsBusinessUnit;
        if now_ms >= unit.expires_at_ms() {
            if join {
                g.open = Some(Unit {
                    work: g.committed.clone(),
                    keep: true,
                });
            }
            return Err(StoreError::Rejected(Rejection::Expired));
        }
        let mut work = g.committed.clone();
        work.writes.push(unit.key());
        let s = unit.success();
        work.audits
            .push(ReadBackAuditEntry::new(s.kind().as_str(), s.at_ms()));
        let commit = end == BusinessUnitEnd::Commit;
        if join {
            g.open = Some(Unit { work, keep: commit });
        } else if commit {
            g.committed = work;
            g.commits += 1;
        }
        Ok(if commit {
            BusinessUnitOutcome::Committed
        } else {
            BusinessUnitOutcome::RolledBack
        })
    }
}

impl AuditStore for Audits {
    fn append_audit_entry(
        &self,
        entry: &NewAuditEntry,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(self.append(entry))
    }
}

impl AuditBusinessUnit for Audits {
    fn run_audited_business(
        &self,
        unit: &AuditedBusiness,
        now_ms: i64,
        end: BusinessUnitEnd,
    ) -> impl Future<Output = Result<BusinessUnitOutcome, StoreError>> + Send {
        ready(self.run(unit, now_ms, end))
    }
}

impl AuditBusinessReadBack for Audits {
    fn count_business_writes(
        &self,
        key: i64,
    ) -> impl Future<Output = Result<usize, StoreError>> + Send {
        ready(self.lock().map(|mut g| {
            g.settle();
            g.committed.writes.iter().filter(|k| **k == key).count()
        }))
    }
}

impl AuditReadBack for Audits {
    fn read_back_audit_entries(
        &self,
        kind: AuditKind,
    ) -> impl Future<Output = Result<Vec<ReadBackAuditEntry>, StoreError>> + Send {
        ready(self.lock().map(|mut g| {
            g.settle();
            g.committed
                .audits
                .iter()
                .filter(|e| e.kind() == kind.as_str())
                .cloned()
                .collect()
        }))
    }
}

const M23_1: Mutant = Mutant {
    id: "M23-1",
    shape: Shape::AuditJoinsBusinessUnit,
    targets: &["ADB-23/rollback"],
};

fn control() -> Audits {
    Audits::new(Mode::Control)
}

fn m23_1() -> Audits {
    Audits::new(Mode::AuditJoinsBusinessUnit)
}

fn detect(make: fn() -> Audits) -> Detection {
    block_on(run_mutant(
        ("control", control, &failure_cases()),
        (&M23_1, make, &failure_cases()),
    ))
}

#[test]
fn control_passes_failure_table() {
    let r = block_on(run_cases("control", control, &failure_cases()));
    assert_eq!((r.executed(), r.failed()), (3, 0), "{r:?}");
}

#[test]
fn m23_1_is_detected() {
    assert_eq!(
        detect(m23_1),
        Detection::Detected {
            failed: vec!["ADB-23/rollback", "ADB-23/success-count"]
        }
    );
}

#[test]
fn m23_1_fails_rollback_with_audit_lost() {
    let r = block_on(run_cases("m23_1", m23_1, &failure_cases()));
    let reason = r
        .outcomes
        .iter()
        .find(|o| o.id == "ADB-23/rollback")
        .and_then(|o| o.failure.as_deref())
        .unwrap_or("");
    assert!(reason.contains("failure audits 0"), "{reason}");
}

#[test]
fn expired_case_alone_does_not_detect_m23_1() {
    let only_expired = || {
        failure_cases()
            .into_iter()
            .filter(|c| c.id == "ADB-23/expired")
            .collect::<Vec<_>>()
    };
    let d = block_on(async {
        let base = run_cases("control", control, &only_expired()).await;
        let mutated = run_cases("M23-1", m23_1, &only_expired()).await;
        (base.failed(), mutated.failed())
    });
    assert_eq!(d, (0, 0));
}

#[test]
fn control_as_mutant_is_undetected() {
    assert_eq!(detect(control), Detection::Undetected { failed: vec![] });
}

#[test]
fn m23_1_append_joins_rolled_back_unit() {
    const KIND: AuditKind = match AuditKind::new("adb_m23_probe") {
        Some(k) => k,
        None => panic!("kind"),
    };
    for (mode, want_audits, want_commits) in
        [(Mode::Control, 1, 1), (Mode::AuditJoinsBusinessUnit, 0, 0)]
    {
        let store = Audits::new(mode);
        let unit = AuditedBusiness::new(7, 100, NewAuditEntry::new(KIND, 1));
        let out = store.run(&unit, 1, BusinessUnitEnd::RollbackAfterWrites);
        assert_eq!(out, Ok(BusinessUnitOutcome::RolledBack));
        store.append(&NewAuditEntry::new(KIND, 2)).unwrap();
        let mut g = store.lock().unwrap();
        g.settle();
        assert_eq!(
            (g.committed.audits.len(), g.commits),
            (want_audits, want_commits)
        );
    }
}

#[test]
fn summary_records_m23_1() {
    let mut summary = MutationSummary::default();
    summary.push(&M23_1, detect(m23_1));
    assert_eq!(summary.executed(), 1);
    assert_eq!(summary.undetected(), 0);
}

#[test]
fn failure_reasons_carry_no_values() {
    let r = block_on(run_cases("m23_1", m23_1, &failure_cases()));
    for o in &r.outcomes {
        let Some(msg) = o.failure.as_deref() else {
            continue;
        };
        assert!(
            !["1000000", "2000000", "3000000", "4000000"]
                .iter()
                .any(|v| msg.contains(v)),
            "{msg}"
        );
    }
}

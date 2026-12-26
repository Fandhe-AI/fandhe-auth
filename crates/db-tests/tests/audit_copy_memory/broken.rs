//! 照合の受け口の契約テストが、壊れた照合を落とすことの試験（TASK-499 5/6。AAUD-29）。
//! 偽の実装は本物の仕組みでもメモリ実装（TASK-716）でもなく、対照との差はモードだけにする。

use fandhe_auth_core::db_contract::{
    AuditCopyDifference, AuditCopyFinding, AuditCopyKey, AuditCopyReconcileError,
    AuditCopyReconciler, AuditCopyReport, AuditKind, AuditRecordFields, AuditSource, AuditStore,
    NewAuditEntry, StoreError,
};
use fandhe_auth_db_tests::contract::audit::copy::{
    AuditCopyRewriteScope, AuditCopyTamperProbe, copy_cases,
};
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
use std::future::Future;
use std::sync::Mutex;

use super::block_on;

const UNTOUCHED: &str = "AAUD-29/untouched";
const COLUMNS: &str = "AAUD-29/rewrite-columns";
const PENDING: &str = "AAUD-29/rewrite-with-pending";
const REWRITES: [&str; 2] = [COLUMNS, PENDING];
const ALL: [&str; 3] = [UNTOUCHED, COLUMNS, PENDING];

/// 比べ忘れる欄。
#[derive(Clone, Copy, Debug, PartialEq)]
enum Field {
    Kind,
    AtMs,
    Actor,
    Target,
    Detail,
    Source,
    /// 接続元のうちクライアントのアドレスだけ。
    SourceClient,
    Issuance,
    Confirmation,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Mode {
    Correct,
    NoFindings,
    /// 行の欄でなく転送待ちの値を写しと比べる。
    PendingAsStored,
    /// 写しでなく転送待ちの値を行の欄と比べる。
    PendingAsCopy,
    /// 再び転送するたびに、送り済みの写しを行の現在の欄で上書きする。
    RetransferOverwrites,
    Skips(Field),
    /// その欄が行か写しの片側に無いときだけ比べない。
    SkipsOneSided(Field),
    FirstFindingOnly,
    WrongKey,
    ReportsMissingInCopy,
    AllMismatch,
    NothingCompared,
    ReconcileFails,
    AppendUnknown,
}

struct Row {
    columns: NewAuditEntry,
    pending: NewAuditEntry,
    copy: Option<NewAuditEntry>,
}

struct Broken {
    mode: Mode,
    rows: Mutex<Vec<Row>>,
}

fn key(i: usize) -> AuditCopyKey {
    AuditCopyKey::new((i as u64).to_be_bytes().to_vec()).expect("key")
}

/// 比べる値。`Skips` の欄は両側から落とす。
fn compared_bytes(mode: Mode, e: &NewAuditEntry) -> Vec<u8> {
    let skips = |f| mode == Mode::Skips(f);
    let kind = e.kind();
    let mut f = AuditRecordFields::new(
        if skips(Field::Kind) {
            ""
        } else {
            kind.as_str()
        },
        if skips(Field::AtMs) { 0 } else { e.at_ms() },
    );
    if let Some(v) = e.actor().filter(|_| !skips(Field::Actor)) {
        f = f.with_actor(v);
    }
    if let Some(v) = e.target().filter(|_| !skips(Field::Target)) {
        f = f.with_target(v);
    }
    let detail = e.detail();
    if let Some(v) = detail.as_ref().filter(|_| !skips(Field::Detail)) {
        f = f.with_detail(v.as_str());
    }
    let source = e
        .source()
        .map(|s| AuditSource::new(s.peer(), s.client().filter(|_| !skips(Field::SourceClient))));
    if let Some(v) = source.as_ref().filter(|_| !skips(Field::Source)) {
        f = f.with_source(v);
    }
    if let Some(v) = e.issuance().filter(|_| !skips(Field::Issuance)) {
        f = f.with_issuance(v);
    }
    if let Some(v) = e.confirmation().filter(|_| !skips(Field::Confirmation)) {
        f = f.with_confirmation(v);
    }
    f.canonical_bytes().as_bytes().to_vec()
}

/// 任意の欄を持つか。種別と時刻は常にある。
fn has(field: Field, e: &NewAuditEntry) -> bool {
    match field {
        Field::Kind | Field::AtMs => true,
        Field::Actor => e.actor().is_some(),
        Field::Target => e.target().is_some(),
        Field::Detail => e.detail().is_some(),
        Field::Source => e.source().is_some(),
        Field::SourceClient => e.source().is_some_and(|s| s.client().is_some()),
        Field::Issuance => e.issuance().is_some(),
        Field::Confirmation => e.confirmation().is_some(),
    }
}

fn differs(mode: Mode, stored: &NewAuditEntry, copied: &NewAuditEntry) -> bool {
    let mode = match mode {
        Mode::SkipsOneSided(f) if has(f, stored) != has(f, copied) => Mode::Skips(f),
        other => other,
    };
    compared_bytes(mode, stored) != compared_bytes(mode, copied)
}

impl AuditStore for Broken {
    fn append_audit_entry(
        &self,
        entry: &NewAuditEntry,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let result = if self.mode == Mode::AppendUnknown {
            Err(StoreError::Unknown)
        } else {
            self.rows.lock().expect("lock").push(Row {
                columns: entry.clone(),
                pending: entry.clone(),
                copy: None,
            });
            Ok(())
        };
        std::future::ready(result)
    }
}

impl AuditCopyTamperProbe for Broken {
    fn transfer_audit_copy(&self) -> impl Future<Output = Result<(), StoreError>> + Send {
        for row in self.rows.lock().expect("lock").iter_mut() {
            if row.copy.is_none() {
                row.copy = Some(row.pending.clone());
            } else if self.mode == Mode::RetransferOverwrites {
                row.copy = Some(row.columns.clone());
            }
        }
        std::future::ready(Ok(()))
    }

    fn rewrite_audit_entry_as_admin(
        &self,
        kind: AuditKind,
        at_ms: i64,
        entry: &NewAuditEntry,
        scope: AuditCopyRewriteScope,
    ) -> impl Future<Output = Result<AuditCopyKey, StoreError>> + Send {
        let mut rows = self.rows.lock().expect("lock");
        let hits: Vec<usize> = (0..rows.len())
            .filter(|i| rows[*i].columns.kind() == kind && rows[*i].columns.at_ms() == at_ms)
            .collect();
        let result = match hits[..] {
            [i] => {
                rows[i].columns = entry.clone();
                if scope == AuditCopyRewriteScope::ColumnsAndPending {
                    rows[i].pending = entry.clone();
                }
                Ok(key(i))
            }
            _ => Err(StoreError::Unknown),
        };
        std::future::ready(result)
    }
}

impl Broken {
    fn report(&self) -> Result<AuditCopyReport, AuditCopyReconcileError> {
        let mode = self.mode;
        if mode == Mode::ReconcileFails {
            return Err(AuditCopyReconcileError::CopyUnavailable);
        }
        let rows = self.rows.lock().expect("lock");
        let (mut compared, mut uncopied) = (0, 0);
        let mut findings = Vec::new();
        for (i, row) in rows.iter().enumerate() {
            let Some(copy) = &row.copy else {
                uncopied += 1;
                continue;
            };
            compared += 1;
            let stored = match mode {
                Mode::PendingAsStored => &row.pending,
                _ => &row.columns,
            };
            let copied = match mode {
                Mode::PendingAsCopy => &row.pending,
                _ => copy,
            };
            if differs(mode, stored, copied) || mode == Mode::AllMismatch {
                let difference = match mode {
                    Mode::ReportsMissingInCopy => AuditCopyDifference::MissingInCopy,
                    _ => AuditCopyDifference::Mismatch,
                };
                let at = if mode == Mode::WrongKey {
                    i + rows.len()
                } else {
                    i
                };
                findings.push(AuditCopyFinding::new(key(at), difference));
            }
        }
        match mode {
            Mode::NoFindings => findings.clear(),
            Mode::FirstFindingOnly => findings.truncate(1),
            Mode::NothingCompared => compared = 0,
            _ => {}
        }
        Ok(AuditCopyReport::new(compared, uncopied, findings))
    }
}

impl AuditCopyReconciler for Broken {
    fn reconcile_audit_copy(
        &self,
    ) -> impl Future<Output = Result<AuditCopyReport, AuditCopyReconcileError>> + Send {
        std::future::ready(self.report())
    }
}

fn run(mode: Mode) -> TableRun {
    let table = copy_cases();
    let report = block_on(run_cases(
        "broken",
        || Broken {
            mode,
            rows: Mutex::new(Vec::new()),
        },
        &table,
    ));
    assert_eq!(report.executed(), 3);
    report
}

fn failed_ids(report: &TableRun) -> Vec<&'static str> {
    report
        .outcomes()
        .iter()
        .filter(|o| o.failure().is_some())
        .map(|o| o.id())
        .collect()
}

/// 比べ忘れる欄と、理由に出るはずの組のラベル。
const SKIPPED: [(Field, &[&str]); 9] = [
    (Field::Kind, &["kind"]),
    (Field::AtMs, &["at_ms"]),
    (Field::Actor, &["actor", "actor_removed", "actor_added"]),
    (
        Field::Target,
        &[
            "target_id",
            "target_variant",
            "target_removed",
            "target_added",
        ],
    ),
    (Field::Detail, &["detail", "detail_removed", "detail_added"]),
    (
        Field::Source,
        &[
            "source_peer",
            "source_client",
            "source_removed",
            "source_added",
            "source_client_removed",
            "source_client_added",
        ],
    ),
    (
        Field::SourceClient,
        &[
            "source_client",
            "source_client_removed",
            "source_client_added",
        ],
    ),
    (
        Field::Issuance,
        &[
            "client_id",
            "sid",
            "authn_internal",
            "authn_sector",
            "issuance_removed",
            "issuance_added",
        ],
    ),
    (
        Field::Confirmation,
        &[
            "confirmed",
            "confirm_method",
            "confirm_id",
            "confirmation_removed",
            "confirmation_added",
        ],
    ),
];

/// 片側に無いと比べ忘れる欄と、理由に出るはずの組のラベル。
const SKIPPED_ONE_SIDED: [(Field, &[&str]); 7] = [
    (Field::Actor, &["actor_removed", "actor_added"]),
    (Field::Target, &["target_removed", "target_added"]),
    (Field::Detail, &["detail_removed", "detail_added"]),
    (Field::Source, &["source_removed", "source_added"]),
    (
        Field::SourceClient,
        &["source_client_removed", "source_client_added"],
    ),
    (Field::Issuance, &["issuance_removed", "issuance_added"]),
    (
        Field::Confirmation,
        &["confirmation_removed", "confirmation_added"],
    ),
];

/// 全ての壊れ方と、落ちるべきケース。
fn expectations() -> Vec<(Mode, &'static [&'static str])> {
    let mut v: Vec<(Mode, &'static [&'static str])> = vec![
        (Mode::Correct, &[]),
        (Mode::NoFindings, &REWRITES),
        (Mode::PendingAsStored, &[COLUMNS]),
        (Mode::PendingAsCopy, &[PENDING]),
        (Mode::RetransferOverwrites, &REWRITES),
        (Mode::FirstFindingOnly, &REWRITES),
        (Mode::WrongKey, &REWRITES),
        (Mode::ReportsMissingInCopy, &REWRITES),
        (Mode::AllMismatch, &ALL),
        (Mode::NothingCompared, &ALL),
        (Mode::ReconcileFails, &ALL),
        (Mode::AppendUnknown, &ALL),
    ];
    v.extend(SKIPPED.map(|(f, _)| (Mode::Skips(f), &REWRITES[..])));
    v.extend(SKIPPED_ONE_SIDED.map(|(f, _)| (Mode::SkipsOneSided(f), &REWRITES[..])));
    v
}

#[test]
fn aaud_29_broken_reconcilers_fail_the_expected_cases() {
    for (mode, want) in expectations() {
        let report = run(mode);
        assert_eq!(
            failed_ids(&report),
            want,
            "{mode:?}: {:?}",
            report.outcomes()
        );
    }
}

#[test]
fn aaud_29_a_skipped_field_is_named_in_the_reason() {
    let skipped = SKIPPED.map(|(f, labels)| (Mode::Skips(f), labels));
    let one_sided = SKIPPED_ONE_SIDED.map(|(f, labels)| (Mode::SkipsOneSided(f), labels));
    for (mode, labels) in skipped.into_iter().chain(one_sided) {
        let want = format!(
            "after rewrite: not reported as one mismatch {labels:?}, differences on other records 0"
        );
        for outcome in run(mode).outcomes() {
            if outcome.id() != UNTOUCHED {
                assert_eq!(outcome.failure(), Some(want.as_str()), "{mode:?}");
            }
        }
    }
}

#[test]
fn aaud_42_failure_reasons_carry_no_values() {
    let values = [
        "192.0.2",
        "198.51.100",
        "2001:db8",
        "conf-",
        "adb_",
        "1700000",
        "[1, 2",
    ];
    let mut reasons = 0;
    for (mode, _) in expectations() {
        for reason in run(mode).outcomes().iter().filter_map(|o| o.failure()) {
            reasons += 1;
            for value in values {
                assert!(!reason.contains(value), "{mode:?}");
            }
        }
    }
    assert!(reasons > 0);
}

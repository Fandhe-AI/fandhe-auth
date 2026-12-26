//! 本人の拒否・上書き・記録・role のケース（`contract::principal::profile`）の検知力を、試験専用の偽の実装で確かめる（`TASK-718`）。
//! 偽の実装はメモリ実装でも DB の実装でもない。合格は組込み先の合格に数えない（`ACPT-7`）。

use fandhe_auth_core::db_contract::{
    ChangeKind, Contact, ContactRegistration, PrincipalId, PrincipalRole, PrincipalStore, Recorded,
    Rejection, RoleAssignment, StoreError,
};
use fandhe_auth_db_tests::contract::principal::profile::{
    PrincipalProfileReadBack, PrincipalProfileRows, PrincipalWriteInjection,
    PrincipalWriteInterrupted, profile_cases,
};
use fandhe_auth_db_tests::contract::principal::{PrincipalContactProbe, PrincipalSeed};
use fandhe_auth_db_tests::runner::run_cases;
use std::collections::{BTreeSet, HashMap};
use std::future::Future;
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

#[derive(Clone, Copy, PartialEq, Debug)]
enum Mode {
    Correct,
    CreatesMissing,
    RejectsButKeepsRow,
    AlwaysConsumed,
    OverwritesAndSucceeds,
    OverwritesAndRejects,
    FixedRole,
    DropsRecords,
    KeepsFirstRecordOnly,
    FixedKind,
    RecordsOnRejection,
    SeparateCommits,
    InjectionIgnored,
    RoleUnimplemented,
}

#[derive(Default, Clone)]
struct Row {
    exists: bool,
    contact: Option<String>,
    role: Option<PrincipalRole>,
    records: Vec<ChangeKind>,
}

/// 書き込む状態（連絡先か role）。
enum Write {
    Contact(String),
    Role(PrincipalRole),
}

struct Fake {
    mode: Mode,
    rows: Mutex<HashMap<Vec<u8>, Row>>,
}

impl Fake {
    fn new(mode: Mode) -> Self {
        Self {
            mode,
            rows: Mutex::default(),
        }
    }

    fn kinds(&self, given: Vec<ChangeKind>) -> Vec<ChangeKind> {
        match self.mode {
            Mode::DropsRecords => Vec::new(),
            Mode::KeepsFirstRecordOnly => given.into_iter().take(1).collect(),
            Mode::FixedKind => vec![ChangeKind::Issuance; given.len()],
            _ => given,
        }
    }

    fn write(
        &self,
        principal: &PrincipalId,
        write: Write,
        kinds: Vec<ChangeKind>,
        stop: Option<PrincipalWriteInjection>,
    ) -> Result<(), StoreError> {
        let mut rows = self.rows.lock().map_err(|_| StoreError::Unknown)?;
        let key = principal.as_bytes().to_vec();
        let taken = match &write {
            Write::Contact(c) => rows
                .iter()
                .any(|(k, r)| *k != key && r.contact.as_ref() == Some(c)),
            Write::Role(_) => false,
        };
        let mut row = rows.get(&key).cloned().unwrap_or_default();
        let apply = |row: &mut Row, mode: Mode| match &write {
            Write::Contact(c) => row.contact = Some(c.clone()),
            Write::Role(_) if mode == Mode::FixedRole => row.role = Some(PrincipalRole::Member),
            Write::Role(r) => row.role = Some(*r),
        };
        if self.mode == Mode::AlwaysConsumed {
            return Err(StoreError::Rejected(Rejection::AlreadyConsumed));
        }
        if !row.exists {
            match self.mode {
                Mode::CreatesMissing => row.exists = true,
                Mode::RejectsButKeepsRow => {
                    apply(&mut row, self.mode);
                    rows.insert(key, row);
                    return Err(StoreError::Rejected(Rejection::AlreadyConsumed));
                }
                _ => return Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
            }
        }
        let held = match &write {
            Write::Contact(_) => row.contact.is_some(),
            Write::Role(_) => row.role.is_some(),
        };
        if held || taken {
            match self.mode {
                Mode::OverwritesAndSucceeds => {}
                Mode::OverwritesAndRejects => {
                    apply(&mut row, self.mode);
                    rows.insert(key, row);
                    return Err(StoreError::Rejected(Rejection::AlreadyRegistered));
                }
                Mode::RecordsOnRejection => {
                    row.records.extend(kinds);
                    rows.insert(key, row);
                    return Err(StoreError::Rejected(Rejection::AlreadyRegistered));
                }
                _ => return Err(StoreError::Rejected(Rejection::AlreadyRegistered)),
            }
        }
        apply(&mut row, self.mode);
        match stop {
            Some(at) if self.mode == Mode::SeparateCommits => {
                if at == PrincipalWriteInjection::AfterRecord {
                    row.records.extend(kinds);
                }
                rows.insert(key, row);
                Err(StoreError::Unknown)
            }
            Some(_) if self.mode != Mode::InjectionIgnored => Err(StoreError::Unknown),
            _ => {
                row.records.extend(self.kinds(kinds));
                rows.insert(key, row);
                Ok(())
            }
        }
    }

    fn contact(
        &self,
        registration: Recorded<ContactRegistration>,
        stop: Option<PrincipalWriteInjection>,
    ) -> Result<(), StoreError> {
        let (c, records) = registration.into_parts();
        let kinds = records.iter().map(|r| r.kind()).collect();
        let value = Write::Contact(c.contact().as_str().to_owned());
        self.write(c.principal(), value, kinds, stop)
    }

    fn role(
        &self,
        assignment: Recorded<RoleAssignment>,
        stop: Option<PrincipalWriteInjection>,
    ) -> Result<(), StoreError> {
        if self.mode == Mode::RoleUnimplemented {
            return Err(StoreError::Unknown);
        }
        let (c, records) = assignment.into_parts();
        let kinds = records.iter().map(|r| r.kind()).collect();
        self.write(c.principal(), Write::Role(c.role()), kinds, stop)
    }
}

impl PrincipalStore for Fake {
    async fn register_principal_contact(
        &self,
        registration: Recorded<ContactRegistration>,
    ) -> Result<(), StoreError> {
        self.contact(registration, None)
    }
    async fn assign_principal_role(
        &self,
        assignment: Recorded<RoleAssignment>,
    ) -> Result<(), StoreError> {
        self.role(assignment, None)
    }
}

impl PrincipalWriteInterrupted for Fake {
    async fn register_principal_contact_interrupted(
        &self,
        registration: Recorded<ContactRegistration>,
        at: PrincipalWriteInjection,
    ) -> Result<(), StoreError> {
        self.contact(registration, Some(at))
    }
    async fn assign_principal_role_interrupted(
        &self,
        assignment: Recorded<RoleAssignment>,
        at: PrincipalWriteInjection,
    ) -> Result<(), StoreError> {
        self.role(assignment, Some(at))
    }
}

impl PrincipalSeed for Fake {
    async fn seed_principal(&self, principal: &PrincipalId) -> Result<(), StoreError> {
        let mut rows = self.rows.lock().map_err(|_| StoreError::Unknown)?;
        rows.entry(principal.as_bytes().to_vec())
            .or_default()
            .exists = true;
        Ok(())
    }
}

impl PrincipalContactProbe for Fake {
    async fn count_contact_holders(
        &self,
        contact: &Contact,
        principals: &[PrincipalId],
    ) -> Result<usize, StoreError> {
        let rows = self.rows.lock().map_err(|_| StoreError::Unknown)?;
        Ok(principals
            .iter()
            .filter_map(|p| rows.get(p.as_bytes()))
            .filter(|r| r.contact.as_deref() == Some(contact.as_str()))
            .count())
    }
}

impl PrincipalProfileReadBack for Fake {
    async fn principal_profile(
        &self,
        principal: &PrincipalId,
    ) -> Result<PrincipalProfileRows, StoreError> {
        let rows = self.rows.lock().map_err(|_| StoreError::Unknown)?;
        let row = rows.get(principal.as_bytes()).cloned().unwrap_or_default();
        Ok(PrincipalProfileRows {
            principals: usize::from(row.exists),
            contacts: usize::from(row.contact.is_some()),
            roles: row.role.into_iter().collect(),
            records: row.records,
        })
    }
}

const ALL: [&str; 8] = [
    "LIFE-5/contact-missing-principal",
    "LIFE-5/role-missing-principal",
    "AUDB-49/contact-not-overwritten",
    "AUDB-49/role-not-overwritten",
    "HOST-11/contact-records-kept",
    "HOST-11/role-records-kept",
    "HOST-11/contact-injection-no-partial",
    "HOST-11/role-injection-no-partial",
];

fn failed_ids(mode: Mode) -> BTreeSet<&'static str> {
    let run = block_on(run_cases("fake", || Fake::new(mode), &profile_cases()));
    assert_eq!(run.executed(), ALL.len());
    run.outcomes()
        .iter()
        .filter(|o| o.failure().is_some())
        .map(|o| o.id())
        .collect()
}

/// 変異と、少なくとも落ちるべきケース（`ALL` の添字）。
const MUTANTS: [(Mode, &[usize]); 13] = [
    (Mode::CreatesMissing, &[0, 1]),
    (Mode::RejectsButKeepsRow, &[0, 1]),
    (Mode::AlwaysConsumed, &[0, 1]),
    (Mode::OverwritesAndSucceeds, &[2, 3]),
    (Mode::OverwritesAndRejects, &[2, 3]),
    (Mode::FixedRole, &[3]),
    (Mode::DropsRecords, &[4, 5]),
    (Mode::KeepsFirstRecordOnly, &[4, 5]),
    (Mode::FixedKind, &[4, 5]),
    (Mode::RecordsOnRejection, &[2, 3]),
    (Mode::SeparateCommits, &[6, 7]),
    (Mode::InjectionIgnored, &[6, 7]),
    (Mode::RoleUnimplemented, &[1, 3, 5, 7]),
];

#[test]
fn every_mutant_fails_the_named_cases() {
    for (mode, expected) in MUTANTS {
        let failed = failed_ids(mode);
        for i in expected {
            assert!(failed.contains(ALL[*i]), "{mode:?} passed {}", ALL[*i]);
        }
    }
}

#[test]
fn every_case_is_the_target_of_some_mutant() {
    let covered: BTreeSet<usize> = MUTANTS
        .iter()
        .flat_map(|(_, c)| c.iter().copied())
        .collect();
    assert_eq!(covered, (0..ALL.len()).collect());
}

#[test]
fn correct_store_passes_every_case() {
    assert!(failed_ids(Mode::Correct).is_empty());
}

/// 本人の全ての表を入口で流す。
#[test]
fn the_suite_entry_passes() {
    block_on(fandhe_auth_db_tests::suite::principal("fake", || {
        Fake::new(Mode::Correct)
    }));
}

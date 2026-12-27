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
    RecordsOnTakenContact,
    RoleSaveDropsContact,
    ContactSaveDropsRole,
    SecondRecordReplaces,
    DowngradesAdministrator,
    SwallowsRecordError,
    FailureDropsHeldValues,
    ReadsThenWrites,
    MergesSameKind,
    ComparesRawContact,
    RetryableThenCorrect,
    RetryableAfterRecording,
    AlwaysRetryable,
}

/// 1 回だけ待ちを返し、同時に出した呼び出しの読みを書きより先にそろえる（割り込みの順は固定）。
fn yield_once() -> impl Future<Output = ()> + Send {
    let mut yielded = false;
    std::future::poll_fn(move |cx| {
        if yielded {
            return Poll::Ready(());
        }
        yielded = true;
        cx.waker().wake_by_ref();
        Poll::Pending
    })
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

type Rows = HashMap<Vec<u8>, Row>;

struct Fake {
    mode: Mode,
    rows: Mutex<Rows>,
    /// 本人ごとの呼び出しの回数（`Retryable` を返す模擬だけが使う）。
    calls: Mutex<HashMap<Vec<u8>, usize>>,
}

impl Fake {
    fn new(mode: Mode) -> Self {
        Self {
            mode,
            rows: Mutex::default(),
            calls: Mutex::default(),
        }
    }

    fn kinds(&self, given: Vec<ChangeKind>) -> Vec<ChangeKind> {
        match self.mode {
            Mode::DropsRecords => Vec::new(),
            Mode::KeepsFirstRecordOnly => given.into_iter().take(1).collect(),
            Mode::FixedKind => vec![ChangeKind::Issuance; given.len()],
            Mode::MergesSameKind => {
                let mut merged: Vec<ChangeKind> = Vec::new();
                for kind in given {
                    if !merged.contains(&kind) {
                        merged.push(kind);
                    }
                }
                merged
            }
            _ => given,
        }
    }

    fn write(
        &self,
        principal: &PrincipalId,
        write: Write,
        kinds: Vec<ChangeKind>,
        stop: Option<PrincipalWriteInjection>,
        seen: Option<Rows>,
    ) -> Result<(), StoreError> {
        let mut rows = self.rows.lock().map_err(|_| StoreError::Unknown)?;
        let key = principal.as_bytes().to_vec();
        let call = {
            let mut calls = self.calls.lock().map_err(|_| StoreError::Unknown)?;
            let n = calls.entry(key.clone()).or_default();
            *n += 1;
            *n
        };
        match self.mode {
            Mode::AlwaysRetryable => return Err(StoreError::Retryable),
            Mode::RetryableThenCorrect if call <= 3 => return Err(StoreError::Retryable),
            // 「やり直せ」と返しながら、記録だけは残す。
            Mode::RetryableAfterRecording if call == 1 => {
                rows.entry(key).or_default().records.extend(kinds);
                return Err(StoreError::Retryable);
            }
            _ => {}
        }
        let taken = match &write {
            Write::Contact(c) => rows
                .iter()
                // 一意は比較用キー（小文字）で判定する。
                .any(|(k, r)| {
                    *k != key
                        && r.contact.as_ref().is_some_and(|x| {
                            if self.mode == Mode::ComparesRawContact {
                                x == c
                            } else {
                                x.eq_ignore_ascii_case(c)
                            }
                        })
                }),
            Write::Role(_) => false,
        };
        // `seen` があれば、書く前に読んだ古い行で判定して行ごと書き戻す。
        let mut row = seen
            .as_ref()
            .unwrap_or(&rows)
            .get(&key)
            .cloned()
            .unwrap_or_default();
        let apply = |row: &mut Row, mode: Mode| match &write {
            Write::Contact(c) => {
                row.contact = Some(c.clone());
                if mode == Mode::ContactSaveDropsRole {
                    row.role = None;
                }
            }
            Write::Role(r) => {
                row.role = Some(if mode == Mode::FixedRole {
                    PrincipalRole::Member
                } else {
                    *r
                });
                if mode == Mode::RoleSaveDropsContact {
                    row.contact = None;
                }
            }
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
        // 他人の連絡先の拒否のときだけ、拒否とは別の単位で記録を残す。
        if self.mode == Mode::RecordsOnTakenContact && taken && !held {
            row.records.extend(kinds);
            rows.insert(key, row);
            return Err(StoreError::Rejected(Rejection::AlreadyRegistered));
        }
        let downgrade = self.mode == Mode::DowngradesAdministrator
            && matches!(write, Write::Role(PrincipalRole::Member))
            && row.role == Some(PrincipalRole::Administrator);
        if (held && !downgrade) || taken {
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
            Some(PrincipalWriteInjection::RecordWrite)
                if self.mode == Mode::SwallowsRecordError =>
            {
                rows.insert(key, row);
                Ok(())
            }
            Some(_) if self.mode == Mode::FailureDropsHeldValues => {
                let emptied = Row {
                    exists: true,
                    ..Row::default()
                };
                rows.insert(key, emptied);
                Err(StoreError::Unknown)
            }
            Some(at) if self.mode == Mode::SeparateCommits => {
                if at == PrincipalWriteInjection::AfterRecord {
                    row.records.extend(kinds);
                }
                rows.insert(key, row);
                Err(StoreError::Unknown)
            }
            Some(_) if self.mode != Mode::InjectionIgnored => Err(StoreError::Unknown),
            _ => {
                if self.mode == Mode::SecondRecordReplaces {
                    row.records.clear();
                }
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
        seen: Option<Rows>,
    ) -> Result<(), StoreError> {
        let (c, records) = registration.into_parts();
        let kinds = records.iter().map(|r| r.kind()).collect();
        let value = Write::Contact(c.contact().as_str().to_owned());
        self.write(c.principal(), value, kinds, stop, seen)
    }

    fn role(
        &self,
        assignment: Recorded<RoleAssignment>,
        stop: Option<PrincipalWriteInjection>,
        seen: Option<Rows>,
    ) -> Result<(), StoreError> {
        if self.mode == Mode::RoleUnimplemented {
            return Err(StoreError::Unknown);
        }
        let (c, records) = assignment.into_parts();
        let kinds = records.iter().map(|r| r.kind()).collect();
        self.write(c.principal(), Write::Role(c.role()), kinds, stop, seen)
    }

    /// 読んでから書く違反だけ、ここで行を読んで譲る。
    async fn read_first(&self) -> Result<Option<Rows>, StoreError> {
        if self.mode != Mode::ReadsThenWrites {
            return Ok(None);
        }
        let seen = self.rows.lock().map_err(|_| StoreError::Unknown)?.clone();
        yield_once().await;
        Ok(Some(seen))
    }
}

impl PrincipalStore for Fake {
    async fn register_principal_contact(
        &self,
        registration: Recorded<ContactRegistration>,
    ) -> Result<(), StoreError> {
        let seen = self.read_first().await?;
        self.contact(registration, None, seen)
    }
    async fn assign_principal_role(
        &self,
        assignment: Recorded<RoleAssignment>,
    ) -> Result<(), StoreError> {
        let seen = self.read_first().await?;
        self.role(assignment, None, seen)
    }
}

impl PrincipalWriteInterrupted for Fake {
    async fn register_principal_contact_interrupted(
        &self,
        registration: Recorded<ContactRegistration>,
        at: PrincipalWriteInjection,
    ) -> Result<(), StoreError> {
        self.contact(registration, Some(at), None)
    }
    async fn assign_principal_role_interrupted(
        &self,
        assignment: Recorded<RoleAssignment>,
        at: PrincipalWriteInjection,
    ) -> Result<(), StoreError> {
        self.role(assignment, Some(at), None)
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
    async fn stored_contact(&self, principal: &PrincipalId) -> Result<Option<String>, StoreError> {
        let rows = self.rows.lock().map_err(|_| StoreError::Unknown)?;
        Ok(rows
            .get(principal.as_bytes())
            .and_then(|r| r.contact.clone()))
    }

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

const ALL: [&str; 13] = [
    "LIFE-5/contact-missing-principal",
    "LIFE-5/role-missing-principal",
    "AUDB-49/contact-not-overwritten",
    "AUDB-49/role-not-overwritten",
    "HOST-11/contact-records-kept",
    "HOST-11/role-records-kept",
    "HOST-11/contact-injection-no-partial",
    "HOST-11/role-injection-no-partial",
    "AUDB-49/contact-then-role-kept",
    "AUDB-49/role-then-contact-kept",
    "AUDB-15/contact-same-principal-concurrent",
    "AUDB-15/role-same-principal-concurrent",
    "AUDB-15/contact-and-role-concurrent",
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

/// 変異と、ちょうど落ちるケース（`ALL` の添字）。
const EXACT: [(Mode, &[usize]); 10] = [
    (Mode::ComparesRawContact, &[2]),
    (Mode::RecordsOnTakenContact, &[2]),
    (Mode::RoleSaveDropsContact, &[7, 8, 12]),
    (Mode::ContactSaveDropsRole, &[6, 9]),
    (Mode::SecondRecordReplaces, &[6, 7, 8, 9, 12]),
    (Mode::DowngradesAdministrator, &[3, 11]),
    (Mode::SwallowsRecordError, &[6, 7]),
    (Mode::FailureDropsHeldValues, &[6, 7]),
    (Mode::ReadsThenWrites, &[10, 11, 12]),
    (Mode::MergesSameKind, &[4, 5]),
];

#[test]
fn these_mutants_fail_exactly_the_named_cases() {
    for (mode, expected) in EXACT {
        let named: BTreeSet<&str> = expected.iter().map(|i| ALL[*i]).collect();
        assert_eq!(failed_ids(mode), named, "{mode:?}");
    }
}

/// 同時のケースだけを流し、ケースごとの不合格の理由を返す（逐次のケースは `Retryable` をやり直さない）。
fn concurrent_failures(mode: Mode) -> Vec<Option<String>> {
    let table: Vec<_> = profile_cases()
        .into_iter()
        .filter(|c| c.id.starts_with("AUDB-15/"))
        .collect();
    assert_eq!(table.len(), 3);
    let run = block_on(run_cases("fake", || Fake::new(mode), &table));
    run.outcomes()
        .iter()
        .map(|o| o.failure().map(|f| f.to_string()))
        .collect()
}

#[test]
fn a_store_that_asks_for_a_retry_passes_the_concurrent_cases() {
    assert_eq!(
        concurrent_failures(Mode::RetryableThenCorrect),
        [None, None, None]
    );
}

#[test]
fn records_left_behind_a_retry_fail_by_their_count() {
    let failures = concurrent_failures(Mode::RetryableAfterRecording);
    for (failure, records) in failures.iter().zip(["records=2", "records=2", "records=3"]) {
        let failure = failure.as_deref().unwrap_or_default();
        assert!(failure.ends_with(records), "{failure}");
    }
}

#[test]
fn retries_past_the_limit_fail_the_concurrent_cases() {
    let failures = concurrent_failures(Mode::AlwaysRetryable);
    assert!(failures.iter().all(Option::is_some));
}

#[test]
fn every_case_is_the_target_of_some_mutant() {
    let covered: BTreeSet<usize> = MUTANTS
        .iter()
        .chain(EXACT.iter())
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

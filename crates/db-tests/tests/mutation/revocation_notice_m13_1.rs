//! 変異 M13-1: 失効の確定を commit した後に、通知を別のトランザクションで書く（TASK-602 4/6。ADB-13・AUDB-62）。
//!
//! 定義は `02-poc-plan.md` の ADB-13 の行。本物のケース表 `notice_cases()` を流して検知を確かめる。
//! 狙いは注入のケース `ADB-13/injection`。正常系 `ADB-13/normal` は変異でも合格する。
//! PG の表に当てる検知の全数は TASK-627。模擬での検知は `AUDB-62` の確定にも組込み先の合格にも数えない（ACPT-7）。
//! 失効から通知までの送信・再送は `RVPG-1`〜`RVPG-6`・`RVPG-28`〜`RVPG-37` が持ち、ここでは見ない。
//! 保存の模擬はセッション値を持たず、値から作った整数の印だけで引く。不合格の理由に ID を入れない（SECR-23〜27）。

use super::block_on;
use super::frame::{Detection, Mutant, MutationSummary, Shape, run_mutant};
use fandhe_auth_core::db_contract::{
    AgentRegistrationRevocation, CredentialRevocation, LeasedOutboxNotice, OutboxEntryId,
    OutboxSenderId, PrincipalRevocation, Recorded, Rejection, RevocationStore, SessionId,
    SessionRevocation, StoreError,
};
use fandhe_auth_db_tests::contract::revocation::notice::{
    NoticeFixture, RevocationEffects, RevocationInterruptedRevoke, RevocationNoticeReadBack,
    RevocationNoticeSeed, RevokeInjection, notice_cases,
};
use fandhe_auth_db_tests::runner::run_cases;
use std::collections::HashMap;
use std::future::{Future, ready};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::num::NonZeroU32;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

fn key(id: &SessionId) -> u64 {
    let mut h = DefaultHasher::new();
    id.expose().hash(&mut h);
    h.finish()
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum Target {
    Session(u64),
    Agent(Vec<u8>),
}

/// 印 → (本人, 失効済みか) の表と、通知・記録の列。
#[derive(Clone, Default)]
struct State {
    sessions: HashMap<u64, (Vec<u8>, bool)>,
    creds: HashMap<Vec<u8>, (Vec<u8>, bool)>,
    agents: HashMap<Vec<u8>, (Vec<u8>, bool)>,
    principals: Vec<Vec<u8>>,
    notices: Vec<Target>,
    records: Vec<i64>,
}

enum Op {
    Session(u64, i64),
    Principal(Vec<u8>, i64),
    Credential(Vec<u8>, Vec<u8>, Option<u64>, i64),
    Agent(Vec<u8>, i64),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Control,
    NoticeAfterCommit,
}

fn rejected() -> StoreError {
    StoreError::Rejected(Rejection::AlreadyConsumed)
}

fn stop_at(stop: Option<RevokeInjection>, at: RevokeInjection) -> Result<(), StoreError> {
    if stop == Some(at) {
        Err(StoreError::Unknown)
    } else {
        Ok(())
    }
}

/// 失効の確定。失効した宛先と時刻を返す。
fn revoke_rows(s: &mut State, op: Op) -> Result<(Vec<Target>, i64), StoreError> {
    let mut targets = Vec::new();
    let at = match op {
        Op::Session(k, at) => {
            match s.sessions.get_mut(&k) {
                Some(e) if !e.1 => e.1 = true,
                _ => return Err(rejected()),
            }
            targets.push(Target::Session(k));
            at
        }
        Op::Principal(p, at) => {
            if !s.principals.contains(&p) {
                return Err(rejected());
            }
            for (k, e) in s.sessions.iter_mut() {
                if e.0 == p && !e.1 {
                    e.1 = true;
                    targets.push(Target::Session(*k));
                }
            }
            for (id, e) in s.agents.iter_mut() {
                if e.0 == p && !e.1 {
                    e.1 = true;
                    targets.push(Target::Agent(id.clone()));
                }
            }
            at
        }
        Op::Credential(p, c, keep, at) => {
            match s.creds.get_mut(&c) {
                Some(e) if e.0 == p && !e.1 => e.1 = true,
                _ => return Err(rejected()),
            }
            for (k, e) in s.sessions.iter_mut() {
                if e.0 == p && !e.1 && Some(*k) != keep {
                    e.1 = true;
                    targets.push(Target::Session(*k));
                }
            }
            at
        }
        Op::Agent(id, at) => {
            match s.agents.get_mut(&id) {
                Some(e) if !e.1 => e.1 = true,
                _ => return Err(rejected()),
            }
            targets.push(Target::Agent(id));
            at
        }
    };
    Ok((targets, at))
}

/// トランザクションは作業用の写しに書き、成功したら本体へ戻す。commit の回数を数える。
/// 対照の変異の差は `mode` だけ。
struct Notices {
    state: Mutex<State>,
    mode: Mode,
    commits: AtomicUsize,
}

impl Notices {
    fn new(mode: Mode) -> Self {
        Self {
            state: Mutex::default(),
            mode,
            commits: AtomicUsize::new(0),
        }
    }

    fn commit(&self, g: &mut State, work: State) {
        *g = work;
        self.commits.fetch_add(1, Ordering::SeqCst);
    }

    fn run(&self, op: Op, stop: Option<RevokeInjection>) -> Result<(), StoreError> {
        let mut g = self.state.lock().map_err(|_| StoreError::Unknown)?;
        let mut tx1 = g.clone();
        let (targets, at) = revoke_rows(&mut tx1, op)?;
        stop_at(stop, RevokeInjection::AfterRevoke)?;
        tx1.records.push(at);
        match self.mode {
            Mode::Control => {
                tx1.notices.extend(targets);
                stop_at(stop, RevokeInjection::AfterNotice)?;
                stop_at(stop, RevokeInjection::BeforeCommit)?;
                self.commit(&mut g, tx1);
            }
            Mode::NoticeAfterCommit => {
                self.commit(&mut g, tx1);
                let mut tx2 = g.clone();
                tx2.notices.extend(targets);
                stop_at(stop, RevokeInjection::AfterNotice)?;
                stop_at(stop, RevokeInjection::BeforeCommit)?;
                self.commit(&mut g, tx2);
            }
        }
        Ok(())
    }
}

impl RevocationStore for Notices {
    fn revoke_principal_sessions_with_notice(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::PrincipalSessionsRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn lease_outbox_notice(
        &self,
        _: &OutboxSenderId,
        _: i64,
        _: NonZeroU32,
    ) -> impl Future<Output = Result<Option<LeasedOutboxNotice>, StoreError>> + Send {
        ready(Ok(None))
    }
    fn complete_outbox_notice(
        &self,
        _: &OutboxEntryId,
        _: i64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        ready(Ok(false))
    }
    fn revoke_session_with_notice(
        &self,
        r: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (c, _) = r.into_parts();
        ready(self.run(Op::Session(key(c.id()), c.at_ms()), None))
    }
    fn revoke_principal_with_notice(
        &self,
        r: Recorded<PrincipalRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (c, _) = r.into_parts();
        let op = Op::Principal(c.principal().as_bytes().to_vec(), c.at_ms());
        ready(self.run(op, None))
    }
    fn revoke_credential_with_notice(
        &self,
        r: Recorded<CredentialRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(self.run(credential_op(r), None))
    }
    fn revoke_agent_registration_with_notice(
        &self,
        r: Recorded<AgentRegistrationRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (c, _) = r.into_parts();
        ready(self.run(Op::Agent(c.id().as_bytes().to_vec(), c.at_ms()), None))
    }
}

fn credential_op(r: Recorded<CredentialRevocation>) -> Op {
    let (c, _) = r.into_parts();
    Op::Credential(
        c.principal().as_bytes().to_vec(),
        c.credential_id().as_bytes().to_vec(),
        c.keep_session().map(key),
        c.at_ms(),
    )
}

impl RevocationInterruptedRevoke for Notices {
    fn revoke_session_with_notice_interrupted(
        &self,
        r: Recorded<SessionRevocation>,
        at: RevokeInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (c, _) = r.into_parts();
        ready(self.run(Op::Session(key(c.id()), c.at_ms()), Some(at)))
    }
    fn revoke_principal_with_notice_interrupted(
        &self,
        r: Recorded<PrincipalRevocation>,
        at: RevokeInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (c, _) = r.into_parts();
        let op = Op::Principal(c.principal().as_bytes().to_vec(), c.at_ms());
        ready(self.run(op, Some(at)))
    }
    fn revoke_credential_with_notice_interrupted(
        &self,
        r: Recorded<CredentialRevocation>,
        at: RevokeInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(self.run(credential_op(r), Some(at)))
    }
    fn revoke_agent_registration_with_notice_interrupted(
        &self,
        r: Recorded<AgentRegistrationRevocation>,
        at: RevokeInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (c, _) = r.into_parts();
        ready(self.run(Op::Agent(c.id().as_bytes().to_vec(), c.at_ms()), Some(at)))
    }
}

impl RevocationNoticeSeed for Notices {
    fn seed_notice_fixture(
        &self,
        fx: &NoticeFixture,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let r = self.state.lock().map(|mut s| {
            let p = fx.principal().as_bytes().to_vec();
            s.principals.push(p.clone());
            for id in fx.sessions() {
                s.sessions.insert(key(id), (p.clone(), false));
            }
            s.creds
                .insert(fx.credential().as_bytes().to_vec(), (p.clone(), false));
            s.agents.insert(fx.agent().as_bytes().to_vec(), (p, false));
        });
        ready(r.map_err(|_| StoreError::Unknown))
    }
}

impl RevocationNoticeReadBack for Notices {
    fn count_revocation_effects(
        &self,
        fx: &NoticeFixture,
    ) -> impl Future<Output = Result<RevocationEffects, StoreError>> + Send {
        let r = self
            .state
            .lock()
            .map(|s| {
                let keys: Vec<u64> = fx.sessions().iter().map(key).collect();
                let agent = fx.agent().as_bytes().to_vec();
                RevocationEffects {
                    sessions_revoked: keys
                        .iter()
                        .filter(|k| s.sessions.get(k).is_some_and(|e| e.1))
                        .count(),
                    credentials_revoked: s
                        .creds
                        .get(fx.credential().as_bytes())
                        .filter(|e| e.1)
                        .into_iter()
                        .count(),
                    agents_revoked: s.agents.get(&agent).filter(|e| e.1).into_iter().count(),
                    notices: s
                        .notices
                        .iter()
                        .filter(|t| match t {
                            Target::Session(k) => keys.contains(k),
                            Target::Agent(a) => *a == agent,
                        })
                        .count(),
                    records: s.records.iter().filter(|a| **a == fx.at_ms()).count(),
                }
            })
            .map_err(|_| StoreError::Unknown);
        ready(r)
    }
}

const M13_1: Mutant = Mutant {
    id: "M13-1",
    shape: Shape::SeparateAutocommit,
    targets: &["ADB-13/injection"],
};

fn control() -> Notices {
    Notices::new(Mode::Control)
}

fn m13_1() -> Notices {
    Notices::new(Mode::NoticeAfterCommit)
}

fn detect(make: fn() -> Notices) -> Detection {
    block_on(run_mutant(
        ("control", control, &notice_cases()),
        (&M13_1, make, &notice_cases()),
    ))
}

#[test]
fn control_passes_notice_table() {
    let r = block_on(run_cases("control", control, &notice_cases()));
    assert_eq!((r.executed(), r.failed()), (2, 0));
}

#[test]
fn m13_1_is_detected() {
    assert_eq!(
        detect(m13_1),
        Detection::Detected {
            failed: vec!["ADB-13/injection"]
        }
    );
}

#[test]
fn m13_1_fails_with_revoked_without_notice() {
    let r = block_on(run_cases("m13_1", m13_1, &notice_cases()));
    let reason = r
        .outcomes
        .iter()
        .find(|o| o.id == "ADB-13/injection")
        .and_then(|o| o.failure.as_deref())
        .unwrap_or("");
    assert!(reason.contains("revoked without notice"), "{reason}");
}

#[test]
fn normal_case_alone_does_not_detect_m13_1() {
    let only_normal = || {
        notice_cases()
            .into_iter()
            .filter(|c| c.id == "ADB-13/normal")
            .collect::<Vec<_>>()
    };
    let d = block_on(async {
        let base = run_cases("control", control, &only_normal()).await;
        let mutated = run_cases("M13-1", m13_1, &only_normal()).await;
        (base.failed(), mutated.failed())
    });
    assert_eq!(d, (0, 0));
}

#[test]
fn control_as_mutant_is_undetected() {
    assert_eq!(detect(control), Detection::Undetected { failed: vec![] });
}

#[test]
fn m13_1_uses_two_commits() {
    for (mode, want) in [(Mode::Control, 1), (Mode::NoticeAfterCommit, 2)] {
        let store = Notices::new(mode);
        store.state.lock().unwrap().principals.push(vec![1]);
        store.run(Op::Principal(vec![1], 1), None).unwrap();
        assert_eq!(store.commits.load(Ordering::SeqCst), want);
    }
}

#[test]
fn summary_records_m13_1() {
    let mut summary = MutationSummary::default();
    summary.push(&M13_1, detect(m13_1));
    assert_eq!(summary.executed(), 1);
    assert_eq!(summary.undetected(), 0);
}

//! 失効と通知の原子性の契約ケース（AUDB-62）を、試験専用の偽の実装で確かめる（TASK-602 3/6）。
//! 偽の実装はプロセス内の状態だけで、原子性の証拠にならない（〔モック〕。ACPT-7・AUDB-15）。
//! 陰性対照（注入点で止めても書いた分を戻さない実装）で、注入のケースだけが不合格になることを確かめる。
//! セッション値は保持せず、値から作った整数の印だけで引く（SECR-23）。

use fandhe_auth_core::db_contract::{
    AgentRegistrationRevocation, CredentialRevocation, LeasedOutboxNotice, OutboxEntryId,
    OutboxSenderId, PrincipalRevocation, Recorded, Rejection, RevocationStore, SessionId,
    SessionRevocation, StoreError,
};
use fandhe_auth_db_tests::contract::revocation::notice::{
    NoticeFixture, RevocationEffects, RevocationInterruptedRevoke, RevocationNoticeReadBack,
    RevocationNoticeSeed, RevokeInjection, notice_cases,
};
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
use std::collections::HashMap;
use std::future::{Future, ready};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::num::NonZeroU32;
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

/// セッション値から作る印（値は保持しない）。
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

#[derive(Clone, Default)]
struct State {
    /// 印 → (本人, 失効済みか)。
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

fn stop_at(stop: Option<RevokeInjection>, at: RevokeInjection) -> Result<(), StoreError> {
    if stop == Some(at) {
        Err(StoreError::Unknown)
    } else {
        Ok(())
    }
}

fn rejected() -> StoreError {
    StoreError::Rejected(Rejection::AlreadyConsumed)
}

/// 失効 → 記録 → 通知の順に書き、注入点で止める。
fn apply(s: &mut State, op: Op, stop: Option<RevokeInjection>) -> Result<(), StoreError> {
    let mut targets: Vec<Target> = Vec::new();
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
    stop_at(stop, RevokeInjection::AfterRevoke)?;
    s.records.push(at);
    s.notices.extend(targets);
    stop_at(stop, RevokeInjection::AfterNotice)?;
    stop_at(stop, RevokeInjection::BeforeCommit)
}

/// `atomic` が偽なら、止めても書いた分を戻さない（陰性対照）。
struct Fake {
    state: Mutex<State>,
    atomic: bool,
}

impl Fake {
    fn new(atomic: bool) -> Self {
        Self {
            state: Mutex::default(),
            atomic,
        }
    }

    fn run(&self, op: Op, stop: Option<RevokeInjection>) -> Result<(), StoreError> {
        let mut g = self.state.lock().map_err(|_| StoreError::Unknown)?;
        if self.atomic {
            let mut work = g.clone();
            let r = apply(&mut work, op, stop);
            if r.is_ok() {
                *g = work;
            }
            r
        } else {
            apply(&mut g, op, stop)
        }
    }
}

impl RevocationStore for Fake {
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

impl RevocationInterruptedRevoke for Fake {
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

impl RevocationNoticeSeed for Fake {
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

impl RevocationNoticeReadBack for Fake {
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

fn run(atomic: bool) -> TableRun {
    block_on(run_cases("fake", || Fake::new(atomic), &notice_cases()))
}

#[test]
fn atomic_fake_passes_both_cases() {
    let r = run(true);
    assert_eq!((r.executed(), r.failed()), (2, 0));
}

#[test]
fn fake_that_keeps_partial_writes_fails_only_the_injection_case() {
    let r = run(false);
    assert_eq!((r.executed(), r.failed()), (2, 1));
    let bad: Vec<_> = r
        .outcomes()
        .iter()
        .filter(|o| o.failure().is_some())
        .map(|o| o.id())
        .collect();
    assert_eq!(bad, ["ADB-13/injection"]);
}

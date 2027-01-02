//! 停止・再開・削除の入口の試験。台帳・保存先・認可は〔モック〕で、充足や確定の根拠にしない（`ACPT-7`・`CG-2`）。

use core::future::Future;
use core::pin::pin;
use core::task::{Context, Waker};
use std::sync::Mutex;

use super::{
    OwnPrincipalDeleteRequest, PrincipalStateChangeError, PrincipalStateChangeRequest,
    PrincipalStateDeps, delete_own_principal_with_session, delete_principal_with_session,
    resume_principal_with_session, suspend_principal_with_session,
};
use crate::auth_event_sink::fake::{FakeAuthEventSink, Injected as SinkInjected};
use crate::auth_event_sink::{AuthEvent, SinkError};
use crate::db_contract::SessionScope;
use crate::db_contract::{
    ChangeKind, LedgerSeq, PrincipalDeletion, PrincipalId, PrincipalResumption, PrincipalState,
    PrincipalStateSnapshot, PrincipalStateStore, PrincipalSuspension, Recorded, Rejection,
    StoreError,
};
use crate::host_authorizer::audit::AdminAuditDeps;
use crate::host_authorizer::fake::{ALL_FAILURES, FakeHostAuthorizer, Injected};
use crate::host_authorizer::{
    ActorId, AdminAction, AuthorizeError, Decision, HostAuthorizer, ResourceId, principal_ref,
};
use crate::ledger_append_tests::{CountingLedger, REGISTERED};
use crate::ports::Clock;
use crate::reauth_gate::ReauthGateRefusal;
use crate::reauth_gate::fake_tests::{
    AUTH_AT, FRESH, FakeSessions, WINDOW, presented, principal, refusals,
};
use crate::session_value::completion_tests::block_on;

#[cfg(test)]
mod entry_bridge_tests;

const ADMIN: u8 = 1;
const TARGET: u8 = 2;
const ALLOW: Injected = Injected::Respond(Decision::Allow);

use PrincipalState::{Active, Deleted, Suspended};

struct FixedClock;

impl Clock for FixedClock {
    fn now(&self) -> i64 {
        FRESH
    }
}

/// 保存の呼び出しで渡った値。
#[derive(Debug, PartialEq, Eq)]
struct Written {
    to: PrincipalState,
    target: PrincipalId,
    version: Option<LedgerSeq>,
    kinds: Vec<ChangeKind>,
    with_record: bool,
}

/// 管理者と対象 1 人を持つ模擬の保存先。
struct States {
    admin: PrincipalState,
    target: Option<PrincipalState>,
    failure: Option<StoreError>,
    /// この本人の状態の読み取りだけを失敗させる。
    unreadable: Option<u8>,
    reads: Mutex<u32>,
    written: Mutex<Vec<Written>>,
}

impl States {
    fn of(target: Option<PrincipalState>) -> Self {
        Self {
            admin: Active,
            target,
            failure: None,
            unreadable: None,
            reads: Mutex::new(0),
            written: Mutex::new(Vec::new()),
        }
    }

    fn keep(&self, written: Written) -> Result<(), StoreError> {
        self.written.lock().unwrap().push(written);
        self.failure.map_or(Ok(()), Err)
    }
}

fn version() -> Option<LedgerSeq> {
    LedgerSeq::new(5)
}

#[cfg(test)]
impl PrincipalStateStore for States {
    fn principal_state(
        &self,
        who: &PrincipalId,
    ) -> impl Future<Output = Result<Option<PrincipalStateSnapshot>, StoreError>> + Send {
        *self.reads.lock().unwrap() += 1;
        if self.unreadable.map(principal).as_ref() == Some(who) {
            return std::future::ready(Err(StoreError::Unknown));
        }
        let state = if *who == principal(ADMIN) {
            Some(self.admin)
        } else if *who == principal(TARGET) {
            self.target
        } else {
            None
        };
        std::future::ready(Ok(state.map(|s| PrincipalStateSnapshot::new(s, version()))))
    }

    fn suspend_principal(
        &self,
        suspension: Recorded<PrincipalSuspension>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, records) = suspension.into_parts();
        std::future::ready(self.keep(Written {
            to: Suspended,
            target: change.principal().clone(),
            version: change.expected_version(),
            kinds: records.iter().map(|r| r.kind()).collect(),
            with_record: change.ledger_entry().is_some(),
        }))
    }

    fn resume_principal(
        &self,
        resumption: Recorded<PrincipalResumption>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, records) = resumption.into_parts();
        std::future::ready(self.keep(Written {
            to: Active,
            target: change.principal().clone(),
            version: change.expected_version(),
            kinds: records.iter().map(|r| r.kind()).collect(),
            with_record: change.ledger_entry().is_some(),
        }))
    }

    fn delete_principal(
        &self,
        deletion: Recorded<PrincipalDeletion>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, records) = deletion.into_parts();
        std::future::ready(self.keep(Written {
            to: Deleted,
            target: change.principal().clone(),
            version: change.expected_version(),
            kinds: records.iter().map(|r| r.kind()).collect(),
            with_record: change.ledger_entry().is_some(),
        }))
    }
}

struct Env {
    host: FakeHostAuthorizer,
    sink: FakeAuthEventSink,
    ledger: CountingLedger,
    states: States,
}

struct Call {
    sessions: FakeSessions,
    confirmed: bool,
    now_ms: i64,
    window: Option<std::time::Duration>,
    target: u8,
}

impl Call {
    fn new() -> Self {
        Self {
            sessions: FakeSessions::ok(ADMIN, AUTH_AT),
            confirmed: true,
            now_ms: FRESH,
            window: WINDOW,
            target: TARGET,
        }
    }
}

impl Env {
    fn new(target: Option<PrincipalState>) -> Self {
        Self {
            host: FakeHostAuthorizer::always(ALLOW),
            sink: FakeAuthEventSink::always(SinkInjected::Accept),
            ledger: CountingLedger::default(),
            states: States::of(target),
        }
    }

    fn run(&self, to: PrincipalState, call: &Call) -> Result<(), PrincipalStateChangeError> {
        let audit = AdminAuditDeps {
            host: &self.host,
            sink: &self.sink,
            clock: &FixedClock,
        };
        let deps = PrincipalStateDeps {
            ledger: &self.ledger,
            application: &REGISTERED,
            states: &self.states,
            writer: crate::db_contract::LedgerWriterId::new([9; 16]),
        };
        let presented = presented();
        let request = PrincipalStateChangeRequest {
            presented: &presented,
            target: principal(call.target),
            human_confirmed: call.confirmed,
            now_ms: call.now_ms,
            window: call.window,
        };
        if to == Deleted {
            block_on(delete_principal_with_session(
                &call.sessions,
                &audit,
                deps,
                request,
            ))
        } else if to == Suspended {
            block_on(suspend_principal_with_session(
                &call.sessions,
                &audit,
                deps,
                request,
            ))
        } else {
            block_on(resume_principal_with_session(
                &call.sessions,
                &audit,
                deps,
                request,
            ))
        }
    }

    /// 本人の削除。
    fn run_own(&self, call: &Call) -> Result<(), PrincipalStateChangeError> {
        block_on(self.own(&self.host, call))
    }

    async fn own<H: HostAuthorizer>(
        &self,
        host: &H,
        call: &Call,
    ) -> Result<(), PrincipalStateChangeError> {
        let audit = AdminAuditDeps {
            host,
            sink: &self.sink,
            clock: &FixedClock,
        };
        let deps = PrincipalStateDeps {
            ledger: &self.ledger,
            application: &REGISTERED,
            states: &self.states,
            writer: crate::db_contract::LedgerWriterId::new([9; 16]),
        };
        let presented = presented();
        let request = OwnPrincipalDeleteRequest {
            presented: &presented,
            now_ms: call.now_ms,
            window: call.window,
        };
        delete_own_principal_with_session(&call.sessions, &audit, deps, request).await
    }

    fn untouched(&self) -> bool {
        self.ledger.calls() == 0 && self.states.written.lock().unwrap().is_empty()
    }
}

/// 監査に届いた拒否の（操作, 理由）の語。
fn rejections(env: &Env) -> Vec<(&'static str, &'static str)> {
    env.sink
        .received()
        .iter()
        .map(|event| match event {
            AuthEvent::AdminActionRejected { detail } => (detail.operation(), detail.reason_code()),
            other => panic!("unexpected event {other:?}"),
        })
        .collect()
}

/// 管理者の操作の（変更先, 変更元）。
const CASES: [(PrincipalState, PrincipalState); 4] = [
    (Suspended, Active),
    (Active, Suspended),
    (Deleted, Active),
    (Deleted, Suspended),
];

fn kinds_of(to: PrincipalState) -> Vec<ChangeKind> {
    match to {
        Suspended => vec![ChangeKind::Suspension, ChangeKind::Revocation],
        Active => vec![ChangeKind::Resumption],
        _ => vec![ChangeKind::Deletion, ChangeKind::Revocation],
    }
}

// LIFE-49・AUDB-68: 成功は台帳に 1 件書き、読んだ版と記録を添えて 1 回だけ保存する。
#[test]
fn life_49_an_allowed_change_is_written_once_with_its_record() {
    for (to, from) in CASES {
        let env = Env::new(Some(from));
        assert!(env.run(to, &Call::new()).is_ok());
        let requests = env.host.requests();
        assert!(requests.len() == 1);
        let (actor, action, resource) = &requests[0];
        assert!(actor.as_str() == principal_ref(&principal(ADMIN)));
        assert!(resource.as_str() == principal_ref(&principal(TARGET)));
        let want = match to {
            Suspended => AdminAction::Suspend,
            Active => AdminAction::Resume,
            _ => AdminAction::Delete,
        };
        assert!(*action == want);
        assert_eq!(env.ledger.entries().len(), 1);
        let expected = Written {
            to,
            target: principal(TARGET),
            version: version(),
            kinds: kinds_of(to),
            with_record: true,
        };
        assert_eq!(*env.states.written.lock().unwrap(), vec![expected]);
    }
}

// LIFE-49・LIFE-50: 管理者の自己停止・自己削除は、認可が許可しても拒否し、読みも書きもしない。
#[test]
fn life_49_an_admin_cannot_suspend_or_delete_itself() {
    for (to, operation) in [(Suspended, "suspend"), (Deleted, "delete")] {
        // 再認証が古くても同じ拒否で、再認証は促さない。
        for now_ms in [FRESH, FRESH + 1] {
            let env = Env::new(Some(Active));
            let call = Call {
                target: ADMIN,
                now_ms,
                ..Call::new()
            };
            let Err(PrincipalStateChangeError::Refused {
                reauth: None,
                recorded: Ok(()),
                ..
            }) = env.run(to, &call)
            else {
                panic!("{operation}: not refused");
            };
            assert_eq!(*env.states.reads.lock().unwrap(), 0);
            assert!(env.untouched());
            assert_eq!(rejections(&env), [(operation, "self_target")]);
        }
        // 認可が拒否したときの理由は認可のまま。
        let mut env = Env::new(Some(Active));
        env.host = FakeHostAuthorizer::always(Injected::Respond(Decision::Deny));
        let call = Call {
            target: ADMIN,
            ..Call::new()
        };
        assert!(env.run(to, &call).is_err());
        assert!(env.untouched());
        assert_eq!(rejections(&env), [(operation, "host_denied")]);
    }
}

// SESS-38: 窓の外は、対象がいてもいなくても専用の誤りで、本人の状態を読まない。
#[test]
fn sess_38_a_stale_admin_is_told_to_reauthenticate_before_any_lookup() {
    for (to, from) in CASES {
        for target in [Some(from), None] {
            let env = Env::new(target);
            let call = Call {
                now_ms: FRESH + 1,
                ..Call::new()
            };
            let got = env.run(to, &call);
            assert!(matches!(
                got,
                Err(PrincipalStateChangeError::Refused {
                    reauth: Some(ReauthGateRefusal::ReauthRequired),
                    ..
                })
            ));
            assert_eq!(*env.states.reads.lock().unwrap(), 0);
            assert!(env.untouched());
        }
    }
}

// HOST-14: 認可の拒否・誤り、人の確認なし、関門の拒否は、読みも書きもしない。
#[test]
fn host_14_a_refused_change_writes_nothing() {
    for (to, from) in CASES {
        for failure in ALL_FAILURES {
            let mut env = Env::new(Some(from));
            env.host = FakeHostAuthorizer::always(failure);
            assert!(env.run(to, &Call::new()).is_err());
            assert!(env.untouched() && env.sink.calls() == 1);
        }
        let env = Env::new(Some(from));
        let call = Call {
            confirmed: false,
            ..Call::new()
        };
        let Err(PrincipalStateChangeError::Refused {
            reauth: None,
            refused,
            recorded,
        }) = env.run(to, &call)
        else {
            panic!("not refused");
        };
        assert!(refused.to_string() == "admin operation not permitted");
        assert!(recorded.is_ok());
        assert!(env.untouched());
        for case in refusals(ADMIN) {
            let env = Env::new(Some(from));
            let call = Call {
                sessions: case.sessions,
                now_ms: case.now_ms,
                window: case.window,
                ..Call::new()
            };
            let got = env.run(to, &call);
            let reauth = case.want == ReauthGateRefusal::ReauthRequired;
            match got {
                Err(PrincipalStateChangeError::Gate(g)) => assert!(!reauth && g == case.want),
                Err(PrincipalStateChangeError::Refused { reauth: got, .. }) => {
                    assert!(reauth && got == Some(case.want), "{}", case.label);
                }
                _ => panic!("{}", case.label),
            }
            assert!(env.untouched(), "{}", case.label);
            // 認可を問うのは窓切れだけ。復旧セッションは問う前に拒否する（`LIFE-29`）。
            assert!(
                env.host.requests().len() == usize::from(reauth),
                "{}",
                case.label
            );
        }
    }
}

// LIFE-50・THRT-25: 対象がいない・表に無い遷移・停止中や削除済みの管理者は、同じ拒否で何も書かない。
#[test]
fn life_50_unlisted_or_unknown_targets_look_the_same() {
    for (to, from) in CASES {
        // 削除は有効と停止中のどちらからも表にある。
        let other = match (to, from) {
            (Deleted, _) => None,
            (_, Active) => Some(Suspended),
            _ => Some(Active),
        };
        for target in [None, other, Some(Deleted)] {
            let env = Env::new(target);
            let got = env.run(to, &Call::new());
            assert!(matches!(got, Err(PrincipalStateChangeError::Denied)));
            assert!(env.untouched());
        }
        for admin in [Suspended, Deleted] {
            let mut env = Env::new(Some(from));
            env.states.admin = admin;
            let got = env.run(to, &Call::new());
            assert!(matches!(got, Err(PrincipalStateChangeError::Denied)));
            assert!(env.untouched());
        }
    }
}

// HOST-12・AUDB-49: 関門の後に失効したセッションは、判定の中の再確認で拒み、何も書かない。
#[test]
fn host_12_a_session_lost_after_the_gate_writes_nothing() {
    let recovery = Some(SessionScope::RecoveryPasskeyRegistration);
    for (to, from) in CASES {
        for later in [Ok(None), Ok(Some((Some(AUTH_AT), recovery)))] {
            let env = Env::new(Some(from));
            let mut call = Call::new();
            call.sessions.later_info = Some(later);
            let got = env.run(to, &call);
            assert!(matches!(
                got,
                Err(PrincipalStateChangeError::Gate(
                    ReauthGateRefusal::SessionInvalid
                ))
            ));
            assert_eq!(*env.states.reads.lock().unwrap(), 0);
            assert!(env.untouched());
        }
    }
}

// AUDB-28: 操作者・対象の状態を読めないときは `NotApplied` で、何も書かない。
#[test]
fn audb28_a_failed_state_read_writes_nothing() {
    for (to, from) in CASES {
        for unreadable in [ADMIN, TARGET] {
            let mut env = Env::new(Some(from));
            env.states.unreadable = Some(unreadable);
            let got = env.run(to, &Call::new());
            assert!(matches!(
                got,
                Err(PrincipalStateChangeError::NotApplied(StoreError::Unknown))
            ));
            assert!(env.untouched());
        }
    }
}

// AUDB-68: 台帳へ書けないときは DB を更新しない。
#[test]
fn audb68_a_failed_append_leaves_the_database_alone() {
    for (to, from) in CASES {
        let mut env = Env::new(Some(from));
        env.ledger = CountingLedger::failing(StoreError::Unknown);
        let got = env.run(to, &Call::new());
        assert!(matches!(
            got,
            Err(PrincipalStateChangeError::NotApplied(StoreError::Unknown))
        ));
        assert!(env.states.written.lock().unwrap().is_empty());
    }
}

// AUDB-28: 追記の後の失敗は、拒否とも成功とも区別し、再試行しない。
#[test]
fn audb28_a_failure_after_the_append_is_unconfirmed_and_not_retried() {
    let mismatch = StoreError::Rejected(Rejection::StateMismatch);
    for (to, from) in CASES {
        for failure in [StoreError::Unknown, StoreError::Retryable, mismatch] {
            let mut env = Env::new(Some(from));
            env.states.failure = Some(failure);
            let got = env.run(to, &Call::new());
            assert!(matches!(
                got,
                Err(PrincipalStateChangeError::Unconfirmed(e)) if e == failure
            ));
            assert_eq!(env.ledger.entries().len(), 1);
            assert_eq!(env.states.written.lock().unwrap().len(), 1);
        }
    }
}

/// 管理者が自分を削除する操作だけを拒否する組込み先。管理者による削除は許可する。
struct DenyOwnDeletion;

impl HostAuthorizer for DenyOwnDeletion {
    async fn authorize(
        &self,
        _: &ActorId,
        action: AdminAction,
        _: &ResourceId,
    ) -> Result<Decision, AuthorizeError> {
        Ok(match action {
            AdminAction::DeleteOwnPrincipal => Decision::Deny,
            _ => Decision::Allow,
        })
    }
}

fn own_refusal(got: Result<(), PrincipalStateChangeError>) -> Result<(), SinkError> {
    match got {
        Err(PrincipalStateChangeError::OwnDeletionRefused { recorded }) => recorded,
        other => panic!("not refused: {other:?}"),
    }
}

// LIFE-49・LIFE-50: 組込み先が拒否する管理者の自己削除は、`Delete` を許可していても読みも書きもしない。
#[test]
fn life_49_an_admin_refused_by_the_host_cannot_delete_itself() {
    let env = Env::new(None);
    let got = block_on(env.own(&DenyOwnDeletion, &Call::new()));
    assert_eq!(own_refusal(got), Ok(()));
    assert_eq!(*env.states.reads.lock().unwrap(), 0);
    assert!(env.untouched());
    assert_eq!(rejections(&env), [("delete_own", "host_denied")]);
}

// HOST-14・HOST-15: 認可の拒否・誤り・打ち切りは全て拒否する。監査の失敗は拒否を変えない。
#[test]
fn host_15_a_failed_authorization_never_deletes_the_principal_itself() {
    for failure in ALL_FAILURES {
        for sink in [SinkInjected::Accept, SinkInjected::Fail(SinkError::Unknown)] {
            let mut env = Env::new(None);
            env.host = FakeHostAuthorizer::always(failure);
            env.sink = FakeAuthEventSink::always(sink);
            let recorded = own_refusal(env.run_own(&Call::new()));
            assert_eq!(recorded.is_ok(), sink == SinkInjected::Accept);
            assert_eq!(*env.states.reads.lock().unwrap(), 0);
            assert!(env.untouched());
            assert_eq!(env.sink.calls(), 1);
        }
    }
}

// HOST-14: 認可の応答が無い間は進まず、何も書かない。
#[test]
fn host_14_an_unanswered_authorization_never_deletes_the_principal_itself() {
    let env = Env::new(None);
    let host = FakeHostAuthorizer::always(Injected::NoResponse);
    let call = Call::new();
    let mut pending = pin!(env.own(&host, &call));
    let mut context = Context::from_waker(Waker::noop());
    for _ in 0..3 {
        assert!(pending.as_mut().poll(&mut context).is_pending());
    }
    assert_eq!(*env.states.reads.lock().unwrap(), 0);
    assert!(env.untouched());
    assert_eq!(env.sink.calls(), 0);
}

// LIFE-49・AUDB-68: 本人の削除は自分について 1 回問い、台帳へ 1 件書いて 1 回だけ保存する。
#[test]
fn life_49_a_principal_deletes_itself_once() {
    let env = Env::new(None);
    assert!(env.run_own(&Call::new()).is_ok());
    let requests = env.host.requests();
    assert!(requests.len() == 1);
    let (actor, action, resource) = &requests[0];
    assert!(*action == AdminAction::DeleteOwnPrincipal);
    assert!(actor.as_str() == principal_ref(&principal(ADMIN)));
    assert!(resource.as_str() == actor.as_str());
    assert_eq!(env.sink.calls(), 0);
    assert_eq!(env.ledger.entries().len(), 1);
    let expected = Written {
        to: Deleted,
        target: principal(ADMIN),
        version: version(),
        kinds: kinds_of(Deleted),
        with_record: true,
    };
    assert_eq!(*env.states.written.lock().unwrap(), vec![expected]);
}

// LIFE-54・SESS-38: 本人の削除も、窓の外は状態を読まずに再認証を促す。関門の拒否は何も書かない。
#[test]
fn life_54_a_stale_principal_cannot_delete_itself() {
    for case in refusals(ADMIN) {
        let env = Env::new(None);
        let call = Call {
            sessions: case.sessions,
            now_ms: case.now_ms,
            window: case.window,
            ..Call::new()
        };
        assert!(
            matches!(env.run_own(&call), Err(PrincipalStateChangeError::Gate(g)) if g == case.want),
            "{}",
            case.label
        );
        assert_eq!(*env.states.reads.lock().unwrap(), 0, "{}", case.label);
        assert!(env.host.requests().is_empty(), "{}", case.label);
        assert!(env.untouched(), "{}", case.label);
    }
}

// LIFE-49・THRT-25: 停止中・削除済みの本人は、自分を削除できない。
#[test]
fn life_49_a_stopped_principal_cannot_delete_itself() {
    for state in [Suspended, Deleted] {
        let mut env = Env::new(None);
        env.states.admin = state;
        let got = env.run_own(&Call::new());
        assert!(matches!(got, Err(PrincipalStateChangeError::Denied)));
        assert!(env.untouched());
    }
}

// HOST-12・AUDB-28: 関門の後の失効と、読み取り・追記・保存の失敗を区別し、再試行しない。
#[test]
fn audb28_a_failed_self_deletion_is_classified_and_not_retried() {
    let env = Env::new(None);
    let mut call = Call::new();
    call.sessions.later_info = Some(Ok(None));
    assert!(matches!(
        env.run_own(&call),
        Err(PrincipalStateChangeError::Gate(
            ReauthGateRefusal::SessionInvalid
        ))
    ));
    assert!(env.untouched());

    let mut env = Env::new(None);
    env.states.unreadable = Some(ADMIN);
    assert!(matches!(
        env.run_own(&Call::new()),
        Err(PrincipalStateChangeError::NotApplied(StoreError::Unknown))
    ));
    assert!(env.untouched());

    let mut env = Env::new(None);
    env.ledger = CountingLedger::failing(StoreError::Unknown);
    assert!(matches!(
        env.run_own(&Call::new()),
        Err(PrincipalStateChangeError::NotApplied(StoreError::Unknown))
    ));
    assert!(env.states.written.lock().unwrap().is_empty());

    let mut env = Env::new(None);
    env.states.failure = Some(StoreError::Retryable);
    assert!(matches!(
        env.run_own(&Call::new()),
        Err(PrincipalStateChangeError::Unconfirmed(
            StoreError::Retryable
        ))
    ));
    assert_eq!(env.ledger.entries().len(), 1);
    assert_eq!(env.states.written.lock().unwrap().len(), 1);
}

//! 招待の取り消しと一覧の入口の試験。保存先・認可は〔モック〕で、充足や確定の根拠にしない（`ACPT-7`）。

use core::future::Future;
use std::sync::Mutex;

use super::{
    InvitationListError, InvitationListRequest, InvitationRevokeError, InvitationRevokeRequest,
    list_open_invitations_with_session, revoke_invitation_with_session,
};
use crate::auth_event_sink::AuthEvent;
use crate::auth_event_sink::fake::{FakeAuthEventSink, Injected as SinkInjected};
use crate::db_contract::{
    ChangeKind, InvitationHandle, InvitationRedemption, InvitationRevocation, InvitationStore,
    OpenInvitation, PresentedInvitation, PrincipalId, Recorded, RegistrationAttempt,
    RegistrationReplay, ReinvitationRedemption, Rejection, StoreError,
};
use crate::host_authorizer::audit::AdminAuditDeps;
use crate::host_authorizer::fake::{ALL_FAILURES, FakeHostAuthorizer, Injected};
use crate::host_authorizer::{AdminAction, Decision, ResourceId, principal_ref};
use crate::invitation::InviteRecord;
use crate::ports::Clock;
use crate::reauth_gate::ReauthGateRefusal;
use crate::reauth_gate::fake_tests::{
    AUTH_AT, FRESH, FakeSessions, WINDOW, presented, principal, refusals,
};
use crate::session_value::completion_tests::block_on;

const WHO: u8 = 1;
const ALLOW: Injected = Injected::Respond(Decision::Allow);
const HANDLE: &str = "AAAAAAAAAAAAAAAAAAAAAA";

struct FixedClock;

impl Clock for FixedClock {
    fn now(&self) -> i64 {
        FRESH
    }
}

/// 取り消しと一覧だけを受ける模擬の保存先。
#[derive(Default)]
struct RevokeMockStore {
    /// `Some` なら取り消しと一覧がこの誤りを返す。
    failure: Option<StoreError>,
    revoked: Mutex<Vec<(String, Vec<ChangeKind>)>>,
    listed: Mutex<Vec<i64>>,
}

impl RevokeMockStore {
    fn calls(&self) -> usize {
        self.revoked.lock().unwrap().len() + self.listed.lock().unwrap().len()
    }
}

#[cfg(test)]
impl InvitationStore for RevokeMockStore {
    fn revoke_invitation(
        &self,
        revocation: Recorded<InvitationRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, records) = revocation.into_parts();
        let kinds = records.iter().map(|r| r.kind()).collect();
        let handle = change.handle().as_str().to_owned();
        self.revoked.lock().unwrap().push((handle, kinds));
        std::future::ready(self.failure.map_or(Ok(()), Err))
    }
    fn list_open_invitations(
        &self,
        now_ms: i64,
    ) -> impl Future<Output = Result<Vec<OpenInvitation>, StoreError>> + Send {
        self.listed.lock().unwrap().push(now_ms);
        std::future::ready(self.failure.map_or(Ok(Vec::new()), Err))
    }
    async fn redeem_invitation(
        &self,
        _: Recorded<InvitationRedemption>,
        _: i64,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }
    async fn redeem_reinvitation(
        &self,
        _: Recorded<ReinvitationRedemption>,
        _: i64,
    ) -> Result<PrincipalId, StoreError> {
        Err(StoreError::Unknown)
    }
    async fn record_registration_attempt(
        &self,
        _: Recorded<RegistrationAttempt>,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }
    async fn match_registration_attempt(
        &self,
        _: &RegistrationReplay,
    ) -> Result<Option<PrincipalId>, StoreError> {
        Err(StoreError::Unknown)
    }
    async fn find_invitation(&self, _: &PresentedInvitation) -> Result<InviteRecord, StoreError> {
        Err(StoreError::Unknown)
    }
}

struct RevokeEnv {
    host: FakeHostAuthorizer,
    sink: FakeAuthEventSink,
    store: RevokeMockStore,
}

impl RevokeEnv {
    fn new(host: Injected) -> Self {
        Self {
            host: FakeHostAuthorizer::always(host),
            sink: FakeAuthEventSink::always(SinkInjected::Accept),
            store: RevokeMockStore::default(),
        }
    }

    fn deps(&self) -> AdminAuditDeps<'_, FakeHostAuthorizer, FakeAuthEventSink> {
        AdminAuditDeps {
            host: &self.host,
            sink: &self.sink,
            clock: &FixedClock,
        }
    }

    fn revoke(
        &self,
        sessions: &FakeSessions,
        confirmed: bool,
        now_ms: i64,
        window: Option<std::time::Duration>,
    ) -> Result<(), InvitationRevokeError> {
        let presented = presented();
        let request = InvitationRevokeRequest {
            presented: &presented,
            handle: InvitationHandle::new(HANDLE).expect("handle"),
            human_confirmed: confirmed,
            now_ms,
            window,
        };
        block_on(revoke_invitation_with_session(
            sessions,
            &self.deps(),
            request,
            &self.store,
        ))
    }

    fn list(
        &self,
        sessions: &FakeSessions,
        now_ms: i64,
    ) -> Result<Vec<OpenInvitation>, InvitationListError> {
        let presented = presented();
        let resource = ResourceId::new("tst-resource").expect("resource");
        let request = InvitationListRequest {
            presented: &presented,
            resource: &resource,
            now_ms,
        };
        block_on(list_open_invitations_with_session(
            sessions,
            &self.deps(),
            request,
            &self.store,
        ))
    }
}

// 認可に問う対象は取り消す識別子で、記録は `Revocation` の 1 件。
#[test]
fn an_allowed_revocation_asks_about_the_same_invitation() {
    let env = RevokeEnv::new(ALLOW);
    let sessions = FakeSessions::ok(WHO, AUTH_AT);
    assert!(env.revoke(&sessions, true, FRESH, WINDOW).is_ok());
    let requests = env.host.requests();
    assert!(requests.len() == 1);
    let (actor, action, resource) = &requests[0];
    assert!(actor.as_str() == principal_ref(&principal(WHO)));
    assert!(*action == AdminAction::RevokeInvitation);
    assert!(resource.as_str() == HANDLE);
    let revoked = env.store.revoked.lock().unwrap();
    assert!(*revoked == vec![(HANDLE.to_owned(), vec![ChangeKind::Revocation])]);
    assert!(env.sink.calls() == 0);
}

// 認可の拒否・誤り、確認なし、関門の拒否は保存先を呼ばない。
#[test]
fn a_refused_revocation_writes_nothing() {
    let sessions = FakeSessions::ok(WHO, AUTH_AT);
    for failure in ALL_FAILURES {
        let env = RevokeEnv::new(failure);
        assert!(env.revoke(&sessions, true, FRESH, WINDOW).is_err());
        assert!(env.store.calls() == 0 && env.sink.calls() == 1);
    }
    let env = RevokeEnv::new(ALLOW);
    assert!(env.revoke(&sessions, false, FRESH, WINDOW).is_err());
    assert!(env.store.calls() == 0 && env.sink.calls() == 1);
    for case in refusals(WHO) {
        let env = RevokeEnv::new(ALLOW);
        let got = env.revoke(&case.sessions, true, case.now_ms, case.window);
        let Err(InvitationRevokeError::Refused(error)) = got else {
            panic!("{}", case.label);
        };
        assert!(error.gate_refusal() == Some(case.want), "{}", case.label);
        assert!(env.store.calls() == 0, "{}", case.label);
    }
}

// 一覧は認可を問うてから 1 回読む。人の確認は求めない。
#[test]
fn an_allowed_list_reads_once() {
    let env = RevokeEnv::new(ALLOW);
    let sessions = FakeSessions::ok(WHO, AUTH_AT);
    assert!(env.list(&sessions, FRESH).is_ok());
    let requests = env.host.requests();
    assert!(requests.len() == 1 && requests[0].1 == AdminAction::ListInvitations);
    assert!(*env.store.listed.lock().unwrap() == vec![FRESH]);
    assert!(env.sink.calls() == 0);
}

#[test]
fn a_refused_list_reads_nothing_and_is_audited() {
    let sessions = FakeSessions::ok(WHO, AUTH_AT);
    for failure in ALL_FAILURES {
        let env = RevokeEnv::new(failure);
        let got = env.list(&sessions, FRESH);
        let Err(InvitationListError::Refused { refused, recorded }) = got else {
            panic!("not refused");
        };
        assert!(refused.to_string() == "admin operation not permitted");
        assert!(recorded.is_ok());
        assert!(env.store.calls() == 0);
        let events = env.sink.received();
        assert!(events.len() == 1);
        let AuthEvent::AdminActionRejected { detail, .. } = &events[0] else {
            panic!("kind");
        };
        assert!(detail.operation() == "list_invitations");
    }
    // 無いセッションは認可の前に拒否する。
    let env = RevokeEnv::new(ALLOW);
    let mut missing = FakeSessions::ok(WHO, AUTH_AT);
    missing.auth = Ok(None);
    let got = env.list(&missing, FRESH);
    assert!(matches!(
        got,
        Err(InvitationListError::Gate(ReauthGateRefusal::SessionInvalid))
    ));
    assert!(env.host.requests().is_empty() && env.store.calls() == 0);
}

// AUDB-28: 保存の拒否・失敗は成功にも空の一覧にも倒さず、再試行しない。
#[test]
fn a_store_failure_stays_a_failure() {
    let sessions = FakeSessions::ok(WHO, AUTH_AT);
    for failure in [
        StoreError::Rejected(Rejection::AlreadyConsumed),
        StoreError::Unknown,
    ] {
        let mut env = RevokeEnv::new(ALLOW);
        env.store.failure = Some(failure);
        let got = env.revoke(&sessions, true, FRESH, WINDOW);
        assert!(matches!(got, Err(InvitationRevokeError::Store(e)) if e == failure));
        let got = env.list(&sessions, FRESH);
        assert!(matches!(got, Err(InvitationListError::Store(e)) if e == failure));
        assert!(env.store.calls() == 2);
    }
}

fn _assert_send(sessions: &FakeSessions, env: &RevokeEnv) {
    fn send<T: Send>(_: &T) {}
    let presented = presented();
    let resource = ResourceId::new("tst-resource").expect("resource");
    let request = InvitationListRequest {
        presented: &presented,
        resource: &resource,
        now_ms: 0,
    };
    send(&list_open_invitations_with_session(
        sessions,
        &env.deps(),
        request,
        &env.store,
    ));
}

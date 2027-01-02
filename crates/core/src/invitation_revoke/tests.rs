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
    ChangeKind, Contact, InvitationHandle, InvitationListLimit, InvitationListPosition,
    InvitationRedemption, InvitationRevocation, InvitationStore, OpenInvitation,
    OpenInvitationList, PresentedInvitation, PrincipalId, PrincipalRole, Recorded,
    RegistrationAttempt, RegistrationReplay, ReinvitationRedemption, Rejection, SessionScope,
    StoreError,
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
    listed: Mutex<Vec<Listed>>,
    /// 一覧が返す行の識別子の番号。指定の件数や位置を無視する。
    rows: Vec<usize>,
    /// 一覧が続きありと返すか。
    more: bool,
}

/// 一覧に渡った件数・位置・時刻。
type Listed = (InvitationListLimit, InvitationListPosition, i64);

fn row_handle(n: usize) -> InvitationHandle {
    InvitationHandle::new(format!("{n:021}A")).expect("handle")
}

fn page(numbers: &[usize], more: bool) -> OpenInvitationList {
    let rows = numbers
        .iter()
        .map(|n| {
            let contact = Contact::new("tst@example.invalid".to_string()).expect("contact");
            OpenInvitation::new(row_handle(*n), contact, PrincipalRole::Member, FRESH + 1)
        })
        .collect();
    OpenInvitationList::new(rows, more).expect("page")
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
        limit: InvitationListLimit,
        position: &InvitationListPosition,
        now_ms: i64,
    ) -> impl Future<Output = Result<OpenInvitationList, StoreError>> + Send {
        let call = (limit, position.clone(), now_ms);
        self.listed.lock().unwrap().push(call);
        std::future::ready(
            self.failure
                .map_or_else(|| Ok(page(&self.rows, self.more)), Err),
        )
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
    ) -> Result<OpenInvitationList, InvitationListError> {
        let first = InvitationListPosition::first();
        self.list_page(sessions, InvitationListLimit::MAX, &first, now_ms)
    }

    fn list_page(
        &self,
        sessions: &FakeSessions,
        limit: InvitationListLimit,
        position: &InvitationListPosition,
        now_ms: i64,
    ) -> Result<OpenInvitationList, InvitationListError> {
        let presented = presented();
        let resource = ResourceId::new("tst-resource").expect("resource");
        let request = InvitationListRequest {
            presented: &presented,
            resource: &resource,
            limit,
            position,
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
        // 認可を問うのは窓切れだけ。復旧セッションは問う前に拒否する（`LIFE-29`）。
        let asked = usize::from(case.want == ReauthGateRefusal::ReauthRequired);
        assert!(env.host.requests().len() == asked, "{}", case.label);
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
    let listed = env.store.listed.lock().unwrap();
    let first = InvitationListPosition::first();
    assert!(*listed == vec![(InvitationListLimit::MAX, first, FRESH)]);
    assert!(env.sink.calls() == 0);
}

// 件数と位置はそのまま保存先へ渡る。上限を超える行・位置以前の行・件数に満たない続きありは外へ出さない。
#[test]
fn a_page_beyond_the_request_is_not_returned() {
    let sessions = FakeSessions::ok(WHO, AUTH_AT);
    let limit = InvitationListLimit::new(2).expect("limit");
    let after = InvitationListPosition::after(row_handle(5));
    for (rows, more, ok) in [
        (vec![6, 7], false, true),
        (vec![6, 7], true, true),
        (vec![6], false, true),
        (vec![6], true, false),
        (vec![6, 7, 8], false, false),
        (vec![5, 6], false, false),
        (vec![4], false, false),
    ] {
        let mut env = RevokeEnv::new(ALLOW);
        let len = rows.len();
        env.store.rows = rows;
        env.store.more = more;
        let got = env.list_page(&sessions, limit, &after, FRESH);
        assert!(*env.store.listed.lock().unwrap() == vec![(limit, after.clone(), FRESH)]);
        match got {
            Ok(page) => assert!(ok && page.rows().len() == len && page.next().is_some() == more),
            Err(InvitationListError::Store(StoreError::Unknown)) => assert!(!ok),
            Err(_) => panic!("unexpected error"),
        }
    }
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
    // LIFE-29: 復旧セッションも認可の前に拒否する。
    let env = RevokeEnv::new(ALLOW);
    let mut recovery = FakeSessions::ok(WHO, AUTH_AT);
    recovery.info = Ok(Some((
        Some(AUTH_AT),
        Some(SessionScope::RecoveryPasskeyRegistration),
    )));
    assert!(matches!(
        env.list(&recovery, FRESH),
        Err(InvitationListError::Gate(
            ReauthGateRefusal::RecoverySession
        ))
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
    let first = InvitationListPosition::first();
    let request = InvitationListRequest {
        presented: &presented,
        resource: &resource,
        limit: InvitationListLimit::MAX,
        position: &first,
        now_ms: 0,
    };
    send(&list_open_invitations_with_session(
        sessions,
        &env.deps(),
        request,
        &env.store,
    ));
}

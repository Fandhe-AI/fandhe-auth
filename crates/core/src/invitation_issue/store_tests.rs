//! 招待の発行の操作の試験（`LIFE-6`・`LIFE-7`・`IDLK-26`・`SESS-38`・`SECR-34`・`D-2026-12-27-1`・`D-2026-12-27-2`）。
//! 保存先・乱数・認可は〔モック〕で、充足や確定の根拠にしない（`ACPT-7`）。

use core::future::Future;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use super::{
    InvitationIssueRequest, InvitationStoreIssueError, InvitationWriteError, IssuedInvitation,
    NewInvitation, issue_and_store_invitation, lifetime::InvitationLifetime,
};
use crate::attempt_gate::AttemptDecision;
use crate::attempt_gate::fake::{FakeAttemptGate, Injected as GateInjected};
use crate::auth_config::AuthConfig;
use crate::auth_event_sink::AuthEvent;
use crate::auth_event_sink::fake::{FakeAuthEventSink, Injected as SinkInjected};
use crate::db_contract::{
    ChangeKind, Contact, InvitationIssuance, InvitationRedemption, InvitationStore,
    PhoneOnlyInvitation, PresentedInvitation, PrincipalId, PrincipalRole, Recorded,
    RegistrationAttempt, RegistrationReplay, ReinvitationRedemption, Rejection, StoreError,
};
use crate::host_authorizer::audit::AdminAuditDeps;
use crate::host_authorizer::fake::{ALL_FAILURES, FakeHostAuthorizer, Injected};
use crate::host_authorizer::{
    ActorId, AdminAction, AuthorizeError, Decision, HostAuthorizer, ResourceId,
};
use crate::invitation::{InviteRecord, check_value_reason};
use crate::ports::{Clock, Rng, RngError};
use crate::reauth_gate::ReauthGateRefusal;
use crate::reauth_gate::fake_tests::{AUTH_AT, FRESH, FakeSessions, WINDOW, presented, refusals};
use crate::session_value::completion_tests::block_on;

const WHO: u8 = 1;
const ALLOW: Injected = Injected::Respond(Decision::Allow);
const DAY_MS: i64 = 24 * 60 * 60 * 1_000;
const DAY: Duration = Duration::from_secs(24 * 60 * 60);
const PHONE: &str = "+12025550100";
const ADDRESS: &str = "new@example.invalid";

struct FixedClock;

impl Clock for FixedClock {
    fn now(&self) -> i64 {
        FRESH
    }
}

/// 呼ぶたびに違う値で埋める。`fail` なら失敗する。
#[derive(Default)]
struct CountingRng {
    calls: AtomicUsize,
    fail: bool,
    /// この回数だけ成功した後に失敗する。
    fail_after: Option<usize>,
}

impl Rng for CountingRng {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        let n = self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fail || self.fail_after.is_some_and(|ok| n >= ok) {
            return Err(RngError::Unavailable);
        }
        buf.fill(n as u8 + 1);
        Ok(())
    }
}

/// 発行だけを受ける模擬の保存先。受けた値は比較にだけ使う。
struct IssueStore {
    result: Result<(), StoreError>,
    received: Mutex<Vec<InvitationIssuance>>,
    kinds: Mutex<Vec<Vec<ChangeKind>>>,
}

impl IssueStore {
    fn returning(result: Result<(), StoreError>) -> Self {
        Self {
            result,
            received: Mutex::default(),
            kinds: Mutex::default(),
        }
    }

    fn calls(&self) -> usize {
        self.received.lock().unwrap().len()
    }
}

#[cfg(test)]
impl InvitationStore for IssueStore {
    fn issue_invitation(
        &self,
        issuance: Recorded<InvitationIssuance>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (issuance, records) = issuance.into_parts();
        let kinds = records.iter().map(|r| r.kind()).collect();
        self.kinds.lock().unwrap().push(kinds);
        self.received.lock().unwrap().push(issuance);
        std::future::ready(self.result)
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

fn lifetime(value: Duration) -> InvitationLifetime {
    let config = AuthConfig::new().with_invitation_ttl(value);
    InvitationLifetime::from_config(&config).expect("lifetime")
}

fn invitation(contact: &str) -> NewInvitation {
    NewInvitation {
        contact: Contact::new(contact.to_owned()),
        lifetime: InvitationLifetime::from_config(&AuthConfig::new()).expect("default lifetime"),
        phone_only: AuthConfig::new().phone_only_invitation(),
    }
}

/// 関門と認可に渡す条件。`ok` は通る条件。
struct IssueArgs<'a> {
    sessions: &'a FakeSessions,
    host: Injected,
    human_confirmed: bool,
    now_ms: i64,
    window: Option<std::time::Duration>,
}

impl<'a> IssueArgs<'a> {
    fn ok(sessions: &'a FakeSessions) -> Self {
        Self {
            sessions,
            host: ALLOW,
            human_confirmed: true,
            now_ms: FRESH,
            window: WINDOW,
        }
    }
}

fn issue(
    args: IssueArgs<'_>,
    new: NewInvitation,
    store: &IssueStore,
    rng: &CountingRng,
) -> Result<IssuedInvitation, InvitationStoreIssueError> {
    let host = FakeHostAuthorizer::always(args.host);
    issue_asking(&host, args, new, store, rng)
}

/// 認可の口を呼び出し側が持つ形。問い合わせの件数を見る。`args.host` は使わない。
fn issue_asking(
    host: &FakeHostAuthorizer,
    args: IssueArgs<'_>,
    new: NewInvitation,
    store: &IssueStore,
    rng: &CountingRng,
) -> Result<IssuedInvitation, InvitationStoreIssueError> {
    let IssueArgs {
        sessions,
        host: _,
        human_confirmed,
        now_ms,
        window,
    } = args;
    let sink = FakeAuthEventSink::always(SinkInjected::Accept);
    let presented = presented();
    let resource = ResourceId::new("tst-resource").expect("resource");
    let request = InvitationIssueRequest {
        presented: &presented,
        resource: &resource,
        role: PrincipalRole::Member,
        human_confirmed,
        now_ms,
        window,
    };
    let deps = AdminAuditDeps {
        host,
        sink: &sink,
        clock: &FixedClock,
    };
    block_on(issue_and_store_invitation(
        sessions, &deps, request, new, store, rng,
    ))
}

/// 関門・認可を通る要求で発行する。
fn issue_allowed(
    new: NewInvitation,
    store: &IssueStore,
    rng: &CountingRng,
) -> Result<IssuedInvitation, InvitationStoreIssueError> {
    let sessions = FakeSessions::ok(WHO, AUTH_AT);
    issue(IssueArgs::ok(&sessions), new, store, rng)
}

fn write_error(got: Result<IssuedInvitation, InvitationStoreIssueError>) -> InvitationWriteError {
    match got {
        Err(InvitationStoreIssueError::Write(error)) => error,
        _ => panic!("not a write error"),
    }
}

// LIFE-6・LIFE-7・SECR-34: 保存は 1 回で、返した平文は保存先が受けた値と同じ 43 文字の base64url。毎回違う。
#[test]
fn a_successful_issue_returns_the_stored_value_once() {
    let (store, rng) = (IssueStore::returning(Ok(())), CountingRng::default());
    let values: Vec<_> = (0..2)
        .map(|_| {
            issue_allowed(invitation(ADDRESS), &store, &rng)
                .expect("issued")
                .into_plaintext()
        })
        .collect();
    let received = store.received.lock().unwrap();
    assert!(received.len() == 2);
    for (value, issuance) in values.iter().zip(received.iter()) {
        assert!(value.expose() == issuance.invitation().secret().expose());
        assert!(value.expose().len() == 43);
        // 正準形: 末尾の余りの 2 ビットが 0（32 バイトを指す文字列が 1 通り）。
        assert!(value.expose().ends_with(|c| "AEIMQUYcgkosw048".contains(c)));
        // 発行した値は受け取りの形の検査を通る。
        let gate = FakeAttemptGate::always(GateInjected::Respond(AttemptDecision::Allow));
        assert!(block_on(check_value_reason(&gate, Some(value))).is_ok());
        assert!(
            value
                .expose()
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        );
        assert!(issuance.expires_at_ms() == FRESH + DAY_MS);
        assert!(issuance.role() == PrincipalRole::Member);
        assert!(issuance.acting_session().at_ms() == FRESH);
        // 識別子は値と別の乱数で、値を含まない。
        let handle = issuance.handle().expect("handle").as_str();
        assert!(!value.expose().contains(handle));
    }
    assert!(values[0].expose() != values[1].expose());
    assert!(received[0].handle() != received[1].handle());
}

// SESS-38: 関門・認可・人の確認のどの拒否でも、値を作らず保存先を呼ばない。
#[test]
fn a_refused_request_draws_no_value_and_writes_nothing() {
    let (store, rng) = (IssueStore::returning(Ok(())), CountingRng::default());
    // 認可の前の拒否は関門の理由を持つ。
    let refused = |got: Result<IssuedInvitation, InvitationStoreIssueError>| match got {
        Err(InvitationStoreIssueError::Refused(error)) => Some(error.gate_refusal()),
        _ => None,
    };
    for case in refusals(WHO) {
        let args = IssueArgs {
            now_ms: case.now_ms,
            window: case.window,
            ..IssueArgs::ok(&case.sessions)
        };
        let host = FakeHostAuthorizer::always(ALLOW);
        let got = issue_asking(&host, args, invitation(ADDRESS), &store, &rng);
        assert!(refused(got) == Some(Some(case.want)), "{}", case.label);
        // 認可を問うのは窓切れだけ。復旧セッションは問う前に拒否する（`LIFE-29`）。
        let asked = usize::from(case.want == ReauthGateRefusal::ReauthRequired);
        assert!(host.requests().len() == asked, "{}", case.label);
    }
    let sessions = FakeSessions::ok(WHO, AUTH_AT);
    for host in ALL_FAILURES {
        let args = IssueArgs {
            host,
            ..IssueArgs::ok(&sessions)
        };
        let got = issue(args, invitation(ADDRESS), &store, &rng);
        assert!(refused(got) == Some(None));
    }
    let args = IssueArgs {
        human_confirmed: false,
        ..IssueArgs::ok(&sessions)
    };
    let got = issue(args, invitation(ADDRESS), &store, &rng);
    assert!(refused(got) == Some(None));
    assert!(store.calls() == 0 && rng.calls.load(Ordering::SeqCst) == 0);
}

// IDLK-26: 連絡先の無い発行は 100 件とも拒否する。
#[test]
fn an_issue_without_a_contact_is_refused() {
    let (store, rng) = (IssueStore::returning(Ok(())), CountingRng::default());
    for _ in 0..100 {
        let new = NewInvitation {
            contact: None,
            ..invitation(ADDRESS)
        };
        let got = write_error(issue_allowed(new, &store, &rng));
        assert!(got == InvitationWriteError::ContactMissing);
    }
    assert!(store.calls() == 0 && rng.calls.load(Ordering::SeqCst) == 0);
}

// D-2026-12-27-2 の (3)(e): 電話番号は既定で拒否し、設定で明示に許したときだけ通る。
#[test]
fn a_phone_only_invitation_needs_the_explicit_setting() {
    let (store, rng) = (IssueStore::returning(Ok(())), CountingRng::default());
    let got = write_error(issue_allowed(invitation(PHONE), &store, &rng));
    assert!(got == InvitationWriteError::PhoneNotAllowed);
    assert!(store.calls() == 0 && rng.calls.load(Ordering::SeqCst) == 0);

    let config = AuthConfig::new().with_phone_only_invitation(PhoneOnlyInvitation::Allow);
    let new = NewInvitation {
        phone_only: config.phone_only_invitation(),
        ..invitation(PHONE)
    };
    assert!(issue_allowed(new, &store, &rng).is_ok());
    assert!(store.calls() == 1);
}

// HOST-2: 乱数の失敗では保存先を呼ばない。
#[test]
fn a_failed_rng_writes_nothing() {
    let store = IssueStore::returning(Ok(()));
    let failing = CountingRng {
        fail: true,
        ..CountingRng::default()
    };
    let got = write_error(issue_allowed(invitation(ADDRESS), &store, &failing));
    assert!(got == InvitationWriteError::Random(RngError::Unavailable));
    assert!(store.calls() == 0);

    // 値の後の識別子の乱数が失敗しても同じ。
    let second = CountingRng {
        fail_after: Some(1),
        ..CountingRng::default()
    };
    let got = write_error(issue_allowed(invitation(ADDRESS), &store, &second));
    assert!(got == InvitationWriteError::Random(RngError::Unavailable));
    assert!(store.calls() == 0 && second.calls.load(Ordering::SeqCst) == 2);
}

// AUDB-28: 保存の拒否・失敗では平文を返さず、再試行しない。
#[test]
fn a_failed_write_returns_no_value_and_is_not_retried() {
    for failure in [
        StoreError::Rejected(Rejection::AlreadyConsumed),
        StoreError::Rejected(Rejection::AlreadyRegistered),
        StoreError::Retryable,
        StoreError::Unknown,
    ] {
        let store = IssueStore::returning(Err(failure));
        let rng = CountingRng::default();
        let got = write_error(issue_allowed(invitation(ADDRESS), &store, &rng));
        assert!(got == InvitationWriteError::Store(failure));
        assert!(store.calls() == 1);
    }
}

// SECR-11・SECR-23: 表示に値と連絡先が出ない。
#[test]
fn debug_output_has_neither_the_value_nor_the_contact() {
    let (store, rng) = (IssueStore::returning(Ok(())), CountingRng::default());
    let issued = issue_allowed(invitation(ADDRESS), &store, &rng).expect("issued");
    assert!(format!("{issued:?}") == "IssuedInvitation(..)");
    let failed = IssueStore::returning(Err(StoreError::Unknown));
    let error = issue_allowed(invitation(ADDRESS), &failed, &rng).expect_err("failed");
    assert!(!format!("{error:?}").contains(ADDRESS));
    assert!(matches!(
        error,
        InvitationStoreIssueError::Write(InvitationWriteError::Store(StoreError::Unknown))
    ));
}

// LIFE-8・LIFE-17: 期限は「発行の時刻 + 設定の長さ」。7 日も通る。
#[test]
fn the_expiry_is_the_issue_time_plus_the_configured_lifetime() {
    for (ttl, want) in [(DAY, DAY_MS), (DAY * 7, DAY_MS * 7), (DAY / 2, DAY_MS / 2)] {
        let (store, rng) = (IssueStore::returning(Ok(())), CountingRng::default());
        let new = NewInvitation {
            lifetime: lifetime(ttl),
            ..invitation(ADDRESS)
        };
        assert!(issue_allowed(new, &store, &rng).is_ok());
        let received = store.received.lock().unwrap();
        assert!(received[0].expires_at_ms() == FRESH + want);
    }
}

// LIFE-17: 範囲の外の長さは、丸めずに作れない。
#[test]
fn a_lifetime_out_of_range_cannot_be_made() {
    let ns = Duration::from_nanos(1);
    for ttl in [Duration::ZERO, ns, DAY * 7 + ns] {
        let config = AuthConfig::new().with_invitation_ttl(ttl);
        assert!(InvitationLifetime::from_config(&config).is_none());
    }
    assert!(lifetime(DAY).expires_at_ms(i64::MAX - DAY_MS) == Some(i64::MAX));
    assert!(lifetime(DAY).expires_at_ms(i64::MAX - DAY_MS + 1).is_none());
}

// 期限が時刻の桁あふれになる発行は、乱数も保存先も呼ばない。
#[test]
fn an_overflowing_expiry_writes_nothing() {
    let (store, rng) = (IssueStore::returning(Ok(())), CountingRng::default());
    let now_ms = i64::MAX - 1;
    let sessions = FakeSessions::ok(WHO, now_ms);
    let args = IssueArgs {
        now_ms,
        ..IssueArgs::ok(&sessions)
    };
    let got = write_error(issue(args, invitation(ADDRESS), &store, &rng));
    assert!(got == InvitationWriteError::InvalidExpiry);
    assert!(store.calls() == 0 && rng.calls.load(Ordering::SeqCst) == 0);
}

/// 操作ごとに答える認可の模擬。`allowed` の操作だけを許可し、問われた操作を残す。
struct OnlyAllows {
    allowed: AdminAction,
    asked: Mutex<Vec<AdminAction>>,
}

impl OnlyAllows {
    fn new(allowed: AdminAction) -> Self {
        Self {
            allowed,
            asked: Mutex::default(),
        }
    }
}

impl HostAuthorizer for OnlyAllows {
    fn authorize(
        &self,
        _: &ActorId,
        action: AdminAction,
        _: &ResourceId,
    ) -> impl Future<Output = Result<Decision, AuthorizeError>> + Send {
        self.asked.lock().unwrap().push(action);
        let decision = if action == self.allowed {
            Decision::Allow
        } else {
            Decision::Deny
        };
        std::future::ready(Ok(decision))
    }
}

/// 役割を指定した発行 1 回。認可と監査の送り先を返り値と一緒に見る。
fn issue_as(
    role: PrincipalRole,
    host: &impl HostAuthorizer,
    sink: &FakeAuthEventSink,
    args: (&FakeSessions, i64, bool),
    store: &IssueStore,
    rng: &CountingRng,
) -> Result<IssuedInvitation, InvitationStoreIssueError> {
    let (sessions, now_ms, human_confirmed) = args;
    let presented = presented();
    let resource = ResourceId::new("tst-resource").expect("resource");
    let request = InvitationIssueRequest {
        presented: &presented,
        resource: &resource,
        role,
        human_confirmed,
        now_ms,
        window: WINDOW,
    };
    let deps = AdminAuditDeps {
        host,
        sink,
        clock: &FixedClock,
    };
    block_on(issue_and_store_invitation(
        sessions,
        &deps,
        request,
        invitation(ADDRESS),
        store,
        rng,
    ))
}

// HOST-14: 認可に問う操作・保存する役割・記録の種別は、同じ役割の値から決まる。
#[test]
fn the_role_decides_the_action_the_stored_role_and_the_record_kind() {
    for (role, action, kind) in [
        (
            PrincipalRole::Member,
            AdminAction::Invite,
            ChangeKind::Issuance,
        ),
        (
            PrincipalRole::Administrator,
            AdminAction::InviteAdministrator,
            ChangeKind::AdministratorInvitationIssuance,
        ),
    ] {
        let host = OnlyAllows::new(action);
        let sink = FakeAuthEventSink::always(SinkInjected::Accept);
        let sessions = FakeSessions::ok(WHO, AUTH_AT);
        let (store, rng) = (IssueStore::returning(Ok(())), CountingRng::default());
        let args = (&sessions, FRESH, true);
        assert!(issue_as(role, &host, &sink, args, &store, &rng).is_ok());
        assert!(*host.asked.lock().unwrap() == [action]);
        assert!(store.received.lock().unwrap()[0].role() == role);
        assert!(*store.kinds.lock().unwrap() == [vec![kind]]);
    }
}

// HOST-14・HOST-15: 一般の招待だけの許可では、管理者の招待は出ず、拒否の監査は管理者の語で 1 件。
#[test]
fn a_member_only_permission_never_issues_an_administrator_invitation() {
    let host = OnlyAllows::new(AdminAction::Invite);
    let sink = FakeAuthEventSink::always(SinkInjected::Accept);
    let sessions = FakeSessions::ok(WHO, AUTH_AT);
    let (store, rng) = (IssueStore::returning(Ok(())), CountingRng::default());
    let args = (&sessions, FRESH, true);
    let got = issue_as(
        PrincipalRole::Administrator,
        &host,
        &sink,
        args,
        &store,
        &rng,
    );
    assert!(matches!(got, Err(InvitationStoreIssueError::Refused(_))));
    assert!(store.calls() == 0 && rng.calls.load(Ordering::SeqCst) == 0);
    let events = sink.received();
    assert!(events.len() == 1);
    let AuthEvent::AdminActionRejected { detail, .. } = &events[0] else {
        panic!("not an admin rejection");
    };
    assert!(detail.operation() == "invite_administrator");

    let args = (&sessions, FRESH, true);
    assert!(issue_as(PrincipalRole::Member, &host, &sink, args, &store, &rng).is_ok());
}

// SESS-38: 管理者の招待も、窓切れと確認なしは拒否する。
#[test]
fn an_administrator_invitation_needs_recent_authentication_and_confirmation() {
    let host = OnlyAllows::new(AdminAction::InviteAdministrator);
    let sink = FakeAuthEventSink::always(SinkInjected::Accept);
    let sessions = FakeSessions::ok(WHO, AUTH_AT);
    let (store, rng) = (IssueStore::returning(Ok(())), CountingRng::default());
    for (now_ms, confirmed) in [(FRESH + 1, true), (FRESH, false)] {
        let args = (&sessions, now_ms, confirmed);
        let got = issue_as(
            PrincipalRole::Administrator,
            &host,
            &sink,
            args,
            &store,
            &rng,
        );
        assert!(matches!(got, Err(InvitationStoreIssueError::Refused(_))));
    }
    assert!(store.calls() == 0 && rng.calls.load(Ordering::SeqCst) == 0);
}

#[cfg(test)]
mod refusal_count_tests;

// SESS-38・THRT-25: 書き込みの時点の拒否は、関門の前に失効していたときと同じ外向きの値になる。
#[test]
fn a_refused_write_looks_like_an_invalid_session() {
    let outward = |sessions: &FakeSessions, result, host, new| {
        let store = IssueStore::returning(result);
        let args = IssueArgs {
            host,
            ..IssueArgs::ok(sessions)
        };
        let got = issue(args, new, &store, &CountingRng::default());
        got.err().and_then(|e| e.session_rejection())
    };
    let gone = FakeSessions {
        auth: Ok(None),
        ..FakeSessions::ok(WHO, AUTH_AT)
    };
    let before = outward(&gone, Ok(()), ALLOW, invitation(ADDRESS));
    assert!(before.is_some());
    let alive = || FakeSessions::ok(WHO, AUTH_AT);
    let consumed = Err(StoreError::Rejected(Rejection::AlreadyConsumed));
    assert!(outward(&alive(), consumed, ALLOW, invitation(ADDRESS)) == before);
    for error in [
        StoreError::Rejected(Rejection::AlreadyRegistered),
        StoreError::Retryable,
        StoreError::Unknown,
    ] {
        let got = outward(&alive(), Err(error), ALLOW, invitation(ADDRESS));
        assert!(got.is_none(), "{error:?}");
    }
    // 認可の拒否と入力の拒否は、セッションの無効ではない。
    let deny = Injected::Respond(Decision::Deny);
    assert!(outward(&alive(), Ok(()), deny, invitation(ADDRESS)).is_none());
    let mut missing = invitation(ADDRESS);
    missing.contact = None;
    assert!(outward(&alive(), Ok(()), ALLOW, missing).is_none());
}

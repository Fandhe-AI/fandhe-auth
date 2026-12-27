//! 招待の発行の操作の試験（`LIFE-6`・`LIFE-7`・`IDLK-26`・`SESS-38`・`SECR-34`・`D-2026-12-27-1`・`D-2026-12-27-2`）。
//! 保存先・乱数・認可は〔モック〕で、充足や確定の根拠にしない（`ACPT-7`）。

use core::future::Future;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::{
    InvitationIssueRequest, InvitationStoreIssueError, InvitationWriteError, IssuedInvitation,
    NewInvitation, issue_and_store_invitation,
};
use crate::auth_config::AuthConfig;
use crate::auth_event_sink::fake::{FakeAuthEventSink, Injected as SinkInjected};
use crate::db_contract::{
    Contact, InvitationIssuance, InvitationRedemption, InvitationStore, PhoneOnlyInvitation,
    PresentedInvitation, PrincipalId, Recorded, RegistrationAttempt, RegistrationReplay,
    ReinvitationRedemption, Rejection, StoreError,
};
use crate::host_authorizer::audit::AdminAuditDeps;
use crate::host_authorizer::fake::{ALL_FAILURES, FakeHostAuthorizer, Injected};
use crate::host_authorizer::{Decision, ResourceId};
use crate::invitation::InviteRecord;
use crate::ports::{Clock, Rng, RngError};
use crate::reauth_gate::fake_tests::{AUTH_AT, FRESH, FakeSessions, WINDOW, presented, refusals};
use crate::session_value::completion_tests::block_on;

const WHO: u8 = 1;
const ALLOW: Injected = Injected::Respond(Decision::Allow);
const EXPIRES: i64 = FRESH + 1_000;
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
}

impl Rng for CountingRng {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        let n = self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fail {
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
}

impl IssueStore {
    fn returning(result: Result<(), StoreError>) -> Self {
        Self {
            result,
            received: Mutex::default(),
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
        self.received.lock().unwrap().push(issuance.into_parts().0);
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

fn invitation(contact: &str) -> NewInvitation {
    NewInvitation {
        contact: Contact::new(contact.to_owned()),
        expires_at_ms: EXPIRES,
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
    let IssueArgs {
        sessions,
        host,
        human_confirmed,
        now_ms,
        window,
    } = args;
    let host = FakeHostAuthorizer::always(host);
    let sink = FakeAuthEventSink::always(SinkInjected::Accept);
    let presented = presented();
    let resource = ResourceId::new("tst-resource").expect("resource");
    let request = InvitationIssueRequest {
        presented: &presented,
        resource: &resource,
        human_confirmed,
        now_ms,
        window,
    };
    let deps = AdminAuditDeps {
        host: &host,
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
        assert!(
            value
                .expose()
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        );
        assert!(issuance.expires_at_ms() == EXPIRES);
        assert!(issuance.acting_session().at_ms() == FRESH);
    }
    assert!(values[0].expose() != values[1].expose());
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
        let got = issue(args, invitation(ADDRESS), &store, &rng);
        assert!(refused(got) == Some(Some(case.want)), "{}", case.label);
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

// AUDB-16・HOST-2: 期限が発行の時刻以前・乱数の失敗では保存先を呼ばない。
#[test]
fn a_bad_expiry_or_a_failed_rng_writes_nothing() {
    let (store, rng) = (IssueStore::returning(Ok(())), CountingRng::default());
    for expires_at_ms in [FRESH, FRESH - 1] {
        let new = NewInvitation {
            expires_at_ms,
            ..invitation(ADDRESS)
        };
        let got = write_error(issue_allowed(new, &store, &rng));
        assert!(got == InvitationWriteError::InvalidExpiry);
    }
    assert!(rng.calls.load(Ordering::SeqCst) == 0);
    let failing = CountingRng {
        fail: true,
        ..CountingRng::default()
    };
    let got = write_error(issue_allowed(invitation(ADDRESS), &store, &failing));
    assert!(got == InvitationWriteError::Random(RngError::Unavailable));
    assert!(store.calls() == 0);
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

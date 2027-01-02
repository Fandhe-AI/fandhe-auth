//! passkey の追加の入口の試験（`SESS-38`・`SESS-45`・`PKEY-14`）。保存先と検証の口は〔モック〕で、
//! 充足や確定の根拠にしない（`ACPT-7`）。

use std::future::{Future, ready};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use fandhe_auth_secret::SecretString;

use super::{
    PasskeyAddFinishError, PasskeyAddFinishRequest, PasskeyAddStartError, PasskeyAddStartRequest,
    finish_passkey_add, start_passkey_add,
};
use crate::authenticated_principal::{AuthenticatedPrincipal, CallerCredential};
use crate::db_contract::{
    CredentialAddition, CredentialId, CredentialName, CredentialStore, NewCredential,
    PrincipalHandle, PrincipalId, Rejection, SessionId, SessionStore, StoreError, StoredCredential,
};
use crate::invitation::{RegistrationResponseRejection, RegistrationVerifyPort};
use crate::passkey_state::consume_tests::MemStore;
use crate::passkey_state::{
    FinishStateError, FinishStateRejection, StateBinding, StateId, issue_state,
};
use crate::ports::fixed::FixedRng;
use crate::reauth_gate::fake_tests::{
    AUTH_AT, FRESH, FakeSessions, WINDOW, presented, principal, refusals,
};
use crate::reauth_gate::rejection::ReauthGateRejection;
use crate::session_value::completion_tests::block_on;

const WHO: u8 = 1;
const OTHER: u8 = 2;
const TTL: i64 = 10_000;

#[derive(Default)]
struct AddCredentials {
    /// 追加の呼び出しごとの（条件の本人が `WHO` か、条件のセッション、時刻）。
    registered: Mutex<Vec<(bool, SessionId, i64)>>,
    fails_with: Option<StoreError>,
}

impl AddCredentials {
    fn count(&self) -> usize {
        self.registered.lock().unwrap().len()
    }
}

#[cfg(test)]
impl CredentialStore for AddCredentials {
    async fn register_credential(&self, _: &NewCredential) -> Result<(), StoreError> {
        // 追加の入口は条件の無い書き込みを使わない。
        panic!("passkey の追加が条件の無い書き込みを呼んだ");
    }

    fn register_additional_credential(
        &self,
        addition: &CredentialAddition,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let acting = addition.acting();
        let own = addition.principal().as_bytes() == principal(WHO).as_bytes();
        self.registered
            .lock()
            .unwrap()
            .push((own, acting.session().clone(), acting.at_ms()));
        ready(self.fails_with.map_or(Ok(()), Err))
    }

    fn list_credentials(
        &self,
        _: &PrincipalId,
    ) -> impl Future<Output = Result<Vec<StoredCredential>, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn update_sign_count(
        &self,
        _: &PrincipalId,
        _: &CredentialId,
        _: u32,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn find_principal_by_handle(
        &self,
        _: &PrincipalHandle,
    ) -> impl Future<Output = Result<Option<PrincipalId>, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn rename_credential(
        &self,
        _: &PrincipalId,
        _: &CredentialId,
        _: &CredentialName,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }
}

struct AddVerifier {
    accepts: bool,
    calls: AtomicUsize,
}

impl AddVerifier {
    fn new(accepts: bool) -> Self {
        Self {
            accepts,
            calls: AtomicUsize::new(0),
        }
    }

    fn count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl RegistrationVerifyPort for AddVerifier {
    fn verify_registration(
        &self,
        _: &SecretString,
    ) -> Result<CredentialId, RegistrationResponseRejection> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.accepts {
            Ok(CredentialId::new(vec![7; 8]).expect("id"))
        } else {
            Err(RegistrationResponseRejection)
        }
    }
}

fn issued(states: &MemStore, binding: &StateBinding) -> StateId {
    let body = SecretString::new("tst-body");
    block_on(issue_state(
        states,
        &FixedRng::new(1),
        binding,
        &body,
        AUTH_AT,
        TTL,
    ))
    .expect("issued")
}

fn finish(
    sessions: &FakeSessions,
    states: &MemStore,
    credentials: &AddCredentials,
    verifier: &AddVerifier,
    state_id: &StateId,
    now_ms: i64,
    window: Option<std::time::Duration>,
) -> Result<(), PasskeyAddFinishError> {
    let presented = presented();
    let request = PasskeyAddFinishRequest {
        principal: AuthenticatedPrincipal::from_credential(CallerCredential::Session(&presented))
            .expect("session principal"),
        state_id,
        now_ms,
        window,
    };
    block_on(finish_passkey_add(
        sessions,
        states,
        credentials,
        verifier,
        request,
    ))
}

fn start(
    sessions: &FakeSessions,
    states: &MemStore,
    now_ms: i64,
    window: Option<std::time::Duration>,
) -> Result<StateId, PasskeyAddStartError> {
    let presented = presented();
    let body = SecretString::new("tst-body");
    let request = PasskeyAddStartRequest {
        principal: AuthenticatedPrincipal::from_credential(CallerCredential::Session(&presented))
            .expect("session principal"),
        body: &body,
        now_ms,
        ttl_ms: TTL,
        window,
    };
    block_on(start_passkey_add(
        sessions,
        states,
        &FixedRng::new(1),
        request,
    ))
}

// SESS-38・PKEY-14: 窓の内では start の state で finish が通り、本人はセッションの本人。
#[test]
fn a_recent_authentication_adds_once() {
    let sessions = FakeSessions::ok(WHO, AUTH_AT);
    let states = MemStore::default();
    let id = start(&sessions, &states, FRESH, WINDOW).expect("start");
    let credentials = AddCredentials::default();
    let verifier = AddVerifier::new(true);
    let got = finish(
        &sessions,
        &states,
        &credentials,
        &verifier,
        &id,
        FRESH,
        WINDOW,
    );
    assert!(got == Ok(()), "{got:?}");
    // 条件のセッションは、関門が提示値から引いたもの（値は失敗の表示に出さない）。
    let gate = block_on(sessions.authenticate_session(&presented(), FRESH))
        .expect("read")
        .expect("session");
    let registered = credentials.registered.lock().unwrap();
    assert!(registered.len() == 1);
    let (own, session, at_ms) = &registered[0];
    assert!(*own && *at_ms == FRESH);
    assert!(session.expose() == gate.session().expose());
    assert!(verifier.count() == 1);
}

// SESS-38・SESS-45: start の拒否は state を作らない。
#[test]
fn a_refused_start_issues_nothing() {
    for case in refusals(WHO) {
        let states = MemStore::default();
        let got = start(&case.sessions, &states, case.now_ms, case.window);
        let want = PasskeyAddStartError::Gate(case.want);
        assert!(matches!(&got, Err(e) if *e == want), "{}", case.label);
        // 同じ乱数の種で発行できれば、拒否の時点で行は作られていない。
        let binding = StateBinding::AddPasskey(principal(WHO));
        issued(&states, &binding);
        assert!(case.sessions.unused.load(Ordering::SeqCst) == 0);
    }
}

// SESS-38: finish の拒否は state を消費せず、検証も登録も呼ばない。
#[test]
fn a_refused_finish_keeps_the_state() {
    for case in refusals(WHO) {
        let states = MemStore::default();
        let id = issued(&states, &StateBinding::AddPasskey(principal(WHO)));
        let credentials = AddCredentials::default();
        let verifier = AddVerifier::new(true);
        let got = finish(
            &case.sessions,
            &states,
            &credentials,
            &verifier,
            &id,
            case.now_ms,
            case.window,
        );
        let want = Err(PasskeyAddFinishError::Gate(case.want));
        assert!(got == want, "{}: {got:?}", case.label);
        assert!(credentials.count() == 0 && verifier.count() == 0);
        assert!(case.sessions.unused.load(Ordering::SeqCst) == 0);
        let got = finish(
            &FakeSessions::ok(WHO, AUTH_AT),
            &states,
            &credentials,
            &verifier,
            &id,
            FRESH,
            WINDOW,
        );
        assert!(got == Ok(()), "{}: state not consumed: {got:?}", case.label);
    }
}

// PKEY-14: 別の本人・違う種類の state では credential が増えない。
#[test]
fn a_foreign_state_adds_nothing() {
    for (binding, want) in [
        (
            StateBinding::AddPasskey(principal(OTHER)),
            FinishStateRejection::PrincipalMismatch,
        ),
        (
            StateBinding::Reauth(principal(WHO)),
            FinishStateRejection::KindMismatch,
        ),
        (StateBinding::Register, FinishStateRejection::KindMismatch),
    ] {
        let states = MemStore::default();
        let id = issued(&states, &binding);
        let credentials = AddCredentials::default();
        let verifier = AddVerifier::new(true);
        let got = finish(
            &FakeSessions::ok(WHO, AUTH_AT),
            &states,
            &credentials,
            &verifier,
            &id,
            FRESH,
            WINDOW,
        );
        let want = PasskeyAddFinishError::State(FinishStateError::Rejected(want));
        assert!(got == Err(want), "{got:?}");
        assert!(credentials.count() == 0 && verifier.count() == 0);
    }
}

#[test]
fn a_rejected_response_or_failed_write_is_not_success() {
    for (accepts, fails_with, want, registrations) in [
        (false, None, PasskeyAddFinishError::ResponseInvalid, 0),
        (
            true,
            Some(StoreError::Unknown),
            PasskeyAddFinishError::Register(StoreError::Unknown),
            1,
        ),
        // 保存先の条件の拒否は成功にならず、再試行しない（`AUDB-30`）。
        (
            true,
            Some(StoreError::Rejected(Rejection::AlreadyConsumed)),
            PasskeyAddFinishError::Register(StoreError::Rejected(Rejection::AlreadyConsumed)),
            1,
        ),
    ] {
        let states = MemStore::default();
        let id = issued(&states, &StateBinding::AddPasskey(principal(WHO)));
        let credentials = AddCredentials {
            fails_with,
            ..AddCredentials::default()
        };
        let got = finish(
            &FakeSessions::ok(WHO, AUTH_AT),
            &states,
            &credentials,
            &AddVerifier::new(accepts),
            &id,
            FRESH,
            WINDOW,
        );
        assert!(got == Err(want), "{got:?}");
        assert!(credentials.count() == registrations, "no retry");
    }
}

// SESS-38・THRT-25: 書き込みの時点の拒否は、関門の前に失効していたときと同じ外向きの値になる。
#[test]
fn a_refused_write_looks_like_an_invalid_session() {
    let gone = FakeSessions {
        auth: Ok(None),
        ..FakeSessions::ok(WHO, AUTH_AT)
    };
    let before = finish_rejection(&gone, None);
    assert!(before.is_some());
    let consumed = StoreError::Rejected(Rejection::AlreadyConsumed);
    let alive = FakeSessions::ok(WHO, AUTH_AT);
    assert!(finish_rejection(&alive, Some(consumed)) == before);
    for error in [StoreError::Retryable, StoreError::Unknown] {
        let alive = FakeSessions::ok(WHO, AUTH_AT);
        assert!(finish_rejection(&alive, Some(error)).is_none());
    }
    // state の使用済みは、保存先の同じ値とは別の列挙子で、セッションの無効と読まない。
    let spent = PasskeyAddFinishError::State(FinishStateError::Store(consumed));
    assert!(spent.session_rejection().is_none());
    assert!(
        PasskeyAddFinishError::ResponseInvalid
            .session_rejection()
            .is_none()
    );
}

fn finish_rejection(
    sessions: &FakeSessions,
    fails_with: Option<StoreError>,
) -> Option<ReauthGateRejection> {
    let states = MemStore::default();
    let id = issued(&states, &StateBinding::AddPasskey(principal(WHO)));
    let credentials = AddCredentials {
        fails_with,
        ..AddCredentials::default()
    };
    let verifier = AddVerifier::new(true);
    let got = finish(
        sessions,
        &states,
        &credentials,
        &verifier,
        &id,
        FRESH,
        WINDOW,
    );
    got.expect_err("refused").session_rejection()
}

//! `session_logout` の単体試験（`SESS-27`・`AUDB-62`）。
//! 模擬の store は〔モック〕で、契約の充足の根拠にしない（契約の確かめは `db-tests`）。

use std::future::{Future, ready};
use std::num::NonZeroU32;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use super::{ClearSessionCookie, revoke_current_session};
use crate::db_contract::{
    AgentRegistrationRevocation, AuthenticatedSession, ChangeKind, CredentialRevocation,
    LeasedOutboxNotice, OutboxEntryId, OutboxSenderId, PrincipalId, PrincipalRevocation,
    PrincipalSessionsRevocation, Recorded, Rejection, RevocationStore, SessionId,
    SessionRevocation, StoreError,
};

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = std::pin::pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

/// 模擬が受けた対象の区別。識別子そのものは保持しない。
#[derive(Clone, Copy, PartialEq, Eq)]
enum Target {
    Current,
    Other,
}

const CURRENT: &str = "session-current";
const OTHER: &str = "session-other";

/// 2 件とも同じ本人のセッション。
fn session(id: &str) -> AuthenticatedSession {
    AuthenticatedSession::new(
        SessionId::new(id).expect("session id"),
        PrincipalId::new(vec![1]).expect("principal id"),
    )
}

struct Call {
    target: Target,
    at_ms: i64,
    kinds: Vec<ChangeKind>,
}

#[derive(Default)]
struct Fake {
    fail: Option<StoreError>,
    /// 陰性対照: 成功を返すが失効させない。
    ignores_revocation: bool,
    /// 失効時刻。添字は [`Target`]。
    revoked_at: Mutex<[Option<i64>; 2]>,
    calls: Mutex<Vec<Call>>,
    other_operations: Mutex<usize>,
}

impl Fake {
    fn failing(error: StoreError) -> Self {
        Self {
            fail: Some(error),
            ..Self::default()
        }
    }

    fn other<T>(&self) -> impl Future<Output = Result<T, StoreError>> + Send + use<T>
    where
        T: Send,
    {
        *self.other_operations.lock().unwrap() += 1;
        ready(Err(StoreError::Unknown))
    }

    fn ignoring_revocation() -> Self {
        Self {
            ignores_revocation: true,
            ..Self::default()
        }
    }

    fn revoked_at(&self) -> [Option<i64>; 2] {
        *self.revoked_at.lock().unwrap()
    }

    /// 契約の結果を模す。失効済みは拒否で、何も変えない。
    fn revoke(&self, target: Target, at_ms: i64) -> Result<(), StoreError> {
        if let Some(error) = self.fail {
            return Err(error);
        }
        if self.ignores_revocation {
            return Ok(());
        }
        let mut revoked_at = self.revoked_at.lock().unwrap();
        let slot = &mut revoked_at[target as usize];
        if slot.is_some() {
            return Err(StoreError::Rejected(Rejection::AlreadyConsumed));
        }
        *slot = Some(at_ms);
        Ok(())
    }

    fn other_count(&self) -> usize {
        *self.other_operations.lock().unwrap()
    }
}

#[cfg(test)]
impl RevocationStore for Fake {
    fn revoke_session_with_notice(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (revocation, records) = revocation.into_parts();
        let target = if revocation.id().expose() == CURRENT {
            Target::Current
        } else {
            Target::Other
        };
        self.calls.lock().unwrap().push(Call {
            target,
            at_ms: revocation.at_ms(),
            kinds: records.iter().map(|r| r.kind()).collect(),
        });
        ready(self.revoke(target, revocation.at_ms()))
    }

    fn lease_outbox_notice(
        &self,
        _: &OutboxSenderId,
        _: i64,
        _: NonZeroU32,
    ) -> impl Future<Output = Result<Option<LeasedOutboxNotice>, StoreError>> + Send {
        self.other()
    }

    fn complete_outbox_notice(
        &self,
        _: &OutboxEntryId,
        _: i64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        self.other()
    }

    fn revoke_principal_with_notice(
        &self,
        _: Recorded<PrincipalRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.other()
    }

    fn revoke_principal_sessions_with_notice(
        &self,
        _: Recorded<PrincipalSessionsRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.other()
    }

    fn revoke_credential_with_notice(
        &self,
        _: Recorded<CredentialRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.other()
    }

    fn revoke_agent_registration_with_notice(
        &self,
        _: Recorded<AgentRegistrationRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.other()
    }
}

/// 呼び出しがちょうど 1 件で、操作中のセッションを対象にしているか。
fn revoked_only_current(store: &Fake) -> bool {
    let calls = store.calls.lock().unwrap();
    matches!(calls.as_slice(), [call] if call.target == Target::Current)
}

/// 操作中のセッションだけが `at_ms` で失効しているか。
fn only_current_is_revoked(store: &Fake, at_ms: i64) -> bool {
    store.revoked_at() == [Some(at_ms), None]
}

#[test]
fn logout_revokes_only_the_current_session() {
    let store = Fake::default();
    assert!(store.revoked_at() == [None, None], "both active before");
    let got = block_on(revoke_current_session(&store, &session(CURRENT), 42));
    assert!(got.is_ok(), "revoked");
    assert!(
        only_current_is_revoked(&store, 42),
        "only the current session"
    );
}

#[test]
fn the_revocation_judgement_rejects_a_store_that_ignores_it() {
    let store = Fake::ignoring_revocation();
    let got = block_on(revoke_current_session(&store, &session(CURRENT), 42));
    assert!(got.is_ok(), "reported success");
    assert!(!only_current_is_revoked(&store, 42), "must fail");
}

#[test]
fn success_instructs_to_clear_the_cookie() {
    let store = Fake::default();
    let got = block_on(revoke_current_session(&store, &session(CURRENT), 1));
    assert!(got == Ok(ClearSessionCookie(())), "clear instructed");
}

#[test]
fn second_logout_is_rejected_without_instruction() {
    let store = Fake::default();
    let first = block_on(revoke_current_session(&store, &session(CURRENT), 1));
    assert!(first.is_ok(), "revoked");
    let second = block_on(revoke_current_session(&store, &session(CURRENT), 2));
    assert!(
        second == Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
        "rejected"
    );
    assert!(only_current_is_revoked(&store, 1), "first time is kept");
}

#[test]
fn calls_the_contract_once_for_the_current_session() {
    let store = Fake::default();
    let got = block_on(revoke_current_session(&store, &session(CURRENT), 42));
    assert!(got == Ok(ClearSessionCookie(())), "revoked");
    assert!(revoked_only_current(&store), "only the current session");
    let calls = store.calls.lock().unwrap();
    assert!(calls[0].at_ms == 42, "time as given");
    assert!(
        calls[0].kinds == [ChangeKind::Revocation],
        "revocation record only"
    );
    assert!(store.other_count() == 0, "no other operation");
}

#[test]
fn store_failures_stay_failures_without_retry() {
    for error in [
        StoreError::Unknown,
        StoreError::Retryable,
        StoreError::Rejected(Rejection::AlreadyConsumed),
    ] {
        let store = Fake::failing(error);
        let got = block_on(revoke_current_session(&store, &session(CURRENT), 1));
        assert!(got == Err(error), "failure is returned without instruction");
        assert!(store.revoked_at() == [None, None], "nothing revoked");
        assert!(revoked_only_current(&store), "no retry");
        assert!(store.other_count() == 0, "no other operation");
    }
}

#[test]
fn the_judgement_rejects_wrong_or_missing_calls() {
    let store = Fake::default();
    assert!(!revoked_only_current(&store), "no call must fail");
    let got = block_on(revoke_current_session(&store, &session(OTHER), 1));
    assert!(got == Ok(ClearSessionCookie(())), "revoked");
    assert!(!revoked_only_current(&store), "another session must fail");
}

//! 完了で値を新しくし旧い値を終わらせる入口の単体試験（`SESS-10`・`SESS-11`）。値は実行時に作る。
//! 模擬の保存先は〔モック〕で、契約の充足や確定の根拠にしない。

use std::future::{Future, ready};
use std::num::NonZeroU32;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use fandhe_auth_secret::SecretString;

use super::{CompletedLogin, SessionAuthError, SessionCreateError};
use super::{authenticate_presented_session, complete_login_session, session_value_hash};
use crate::db_contract::{
    AgentRegistrationRevocation, AuthenticatedSession, ChangeKind, CredentialRevocation,
    LeasedOutboxNotice, OutboxEntryId, OutboxSenderId, PresentedSession, PrincipalId,
    PrincipalRevocation, PrincipalSessionSummary, PrincipalSessionsRevocation, Recorded, Rejection,
    RevocationStore, SessionAuthentication, SessionId, SessionLineageId, SessionOriginRevocation,
    SessionReauthentication, SessionRecord, SessionRevocation, SessionScopeAssignment,
    SessionStore, StoreError,
};
use crate::dpop::thumbprint::Sha256Port;
use crate::ports::fixed::FixedRng;
use crate::ports::{Rng, RngError};

struct RingSha;

impl Sha256Port for RingSha {
    fn digest(&self, input: &[u8]) -> [u8; 32] {
        let d = ring::digest::digest(&ring::digest::SHA256, input);
        let mut out = [0u8; 32];
        out.copy_from_slice(d.as_ref());
        out
    }
}

struct FailingRng;

impl Rng for FailingRng {
    fn fill(&self, _: &mut [u8]) -> Result<(), RngError> {
        Err(RngError::Unavailable)
    }
}

const EXPIRY: i64 = 10_000;

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = std::pin::pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

/// 行の識別子。値のハッシュの 16 進（値と `SessionId` の関係は未決の仮置き）。
fn row_id(hash: [u8; 32]) -> SessionId {
    let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
    SessionId::new(hex).expect("non-empty")
}

struct Row {
    id: SessionId,
    lineage: Vec<u8>,
    principal: PrincipalId,
    expires_at_ms: i64,
    revoked: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Call {
    Authenticate,
    Revoke(ChangeKind),
    Insert(ChangeKind),
}

#[derive(Default)]
struct Model {
    rows: Mutex<Vec<Row>>,
    calls: Mutex<Vec<Call>>,
    authenticate_error: Option<StoreError>,
    revoke_error: Option<StoreError>,
    insert_error: Option<StoreError>,
    /// 失効を無視する（陰性対照）。
    ignores_revocation: bool,
    /// 照会が行を返した直後に、その行を別の要求が失効させる。
    revokes_after_lookup: bool,
}

impl Model {
    fn record(&self, call: Call) {
        self.calls.lock().unwrap().push(call);
    }

    fn take_calls(&self) -> Vec<Call> {
        std::mem::take(&mut *self.calls.lock().unwrap())
    }

    fn add(&self, value: &SecretString, principal: u8, expires_at_ms: i64, revoked: bool) {
        let hash = session_value_hash(value, &RingSha).expect("non-empty");
        let mut rows = self.rows.lock().unwrap();
        let lineage = vec![200, rows.len() as u8];
        rows.push(Row {
            id: row_id(hash.expose()),
            lineage,
            principal: person(principal),
            expires_at_ms,
            revoked,
        });
    }
}

#[cfg(test)]
impl SessionStore for Model {
    fn insert_session(
        &self,
        record: Recorded<SessionRecord>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (row, records) = record.into_parts();
        for r in &records {
            self.record(Call::Insert(r.kind()));
        }
        let id = row_id(row.value_hash().expose());
        let lineage = row.lineage().as_bytes().to_vec();
        let mut rows = self.rows.lock().unwrap();
        let result = if let Some(e) = self.insert_error {
            Err(e)
        } else if rows
            .iter()
            .any(|r| r.id.expose() == id.expose() || r.lineage == lineage)
        {
            Err(StoreError::Rejected(Rejection::AlreadyRegistered))
        } else {
            rows.push(Row {
                id,
                lineage,
                principal: PrincipalId::new(row.principal().as_bytes().to_vec()).unwrap(),
                expires_at_ms: row.expires_at_ms(),
                revoked: false,
            });
            Ok(())
        };
        ready(result)
    }

    fn authenticate_session(
        &self,
        presented: &PresentedSession,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<AuthenticatedSession>, StoreError>> + Send {
        self.record(Call::Authenticate);
        let id = row_id(
            session_value_hash(presented.secret(), &RingSha)
                .expect("non-empty")
                .expose(),
        );
        let found = self
            .rows
            .lock()
            .unwrap()
            .iter_mut()
            .find(|r| r.id.expose() == id.expose() && !r.revoked && now_ms < r.expires_at_ms)
            .map(|r| {
                r.revoked = self.revokes_after_lookup;
                AuthenticatedSession::new(r.id.clone(), r.principal.clone())
            });
        ready(match self.authenticate_error {
            Some(e) => Err(e),
            None => Ok(found),
        })
    }

    fn touch_session(
        &self,
        _: &SessionId,
        _: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn revoke_session(
        &self,
        _: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn revoke_sessions_by_connection(
        &self,
        _: Recorded<SessionOriginRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn record_session_reauthentication(
        &self,
        _: Recorded<SessionReauthentication>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn session_authentication(
        &self,
        _: &SessionId,
        _: i64,
    ) -> impl Future<Output = Result<Option<SessionAuthentication>, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn assign_session_scope(
        &self,
        _: Recorded<SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn list_principal_sessions(
        &self,
        _: &PrincipalId,
        _: Option<&SessionId>,
        _: i64,
    ) -> impl Future<Output = Result<Vec<PrincipalSessionSummary>, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }
}

impl RevocationStore for Model {
    fn revoke_session_with_notice(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, records) = revocation.into_parts();
        for r in &records {
            self.record(Call::Revoke(r.kind()));
        }
        let mut rows = self.rows.lock().unwrap();
        let row = rows
            .iter_mut()
            .find(|r| r.id.expose() == change.id().expose() && !r.revoked);
        let result = match (self.revoke_error, row) {
            (Some(e), _) => Err(e),
            (None, Some(row)) => {
                row.revoked = !self.ignores_revocation;
                Ok(())
            }
            (None, None) => Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
        };
        ready(result)
    }

    fn revoke_principal_sessions_with_notice(
        &self,
        _: Recorded<PrincipalSessionsRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn lease_outbox_notice(
        &self,
        _: &OutboxSenderId,
        _: i64,
        _: NonZeroU32,
    ) -> impl Future<Output = Result<Option<LeasedOutboxNotice>, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn complete_outbox_notice(
        &self,
        _: &OutboxEntryId,
        _: i64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn revoke_principal_with_notice(
        &self,
        _: Recorded<PrincipalRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn revoke_credential_with_notice(
        &self,
        _: Recorded<CredentialRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn revoke_agent_registration_with_notice(
        &self,
        _: Recorded<AgentRegistrationRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }
}

fn person(n: u8) -> PrincipalId {
    PrincipalId::new(vec![n]).expect("principal id")
}

fn presented(value: &SecretString) -> PresentedSession {
    PresentedSession::new(SecretString::new(value.expose().to_owned())).expect("non-empty")
}

/// 保存先に行を持たない値を作る（未知の値・攻撃者が決めた値の代わり）。
fn foreign_value(seed: u64) -> SecretString {
    let mut issued = super::issue_session_value(&FixedRng::new(seed), &RingSha).expect("issued");
    issued.take_plaintext().expect("plaintext once")
}

struct Request<'a> {
    rng: &'a dyn Rng,
    lineage: u8,
    principal: u8,
    at_ms: i64,
    expires_at_ms: i64,
}

fn run(
    model: &Model,
    old: Option<&SecretString>,
    request: Request<'_>,
) -> Result<SecretString, SessionCreateError> {
    let old = old.map(presented);
    let login = CompletedLogin {
        lineage: SessionLineageId::new(vec![request.lineage]).expect("lineage"),
        principal: person(request.principal),
        completed_at_ms: request.at_ms,
        expires_at_ms: request.expires_at_ms,
    };
    block_on(complete_login_session(
        model,
        model,
        request.rng,
        &RingSha,
        old.as_ref(),
        login,
    ))
}

/// 本人 1 の完了。`seed` は乱数と系譜 ID を兼ねる。
fn complete(
    model: &Model,
    old: Option<&SecretString>,
    seed: u8,
) -> Result<SecretString, SessionCreateError> {
    run(
        model,
        old,
        Request {
            rng: &FixedRng::new(u64::from(seed)),
            lineage: seed,
            principal: 1,
            at_ms: 100,
            expires_at_ms: EXPIRY,
        },
    )
}

fn authenticated(model: &Model, value: &SecretString) -> Result<PrincipalId, SessionAuthError> {
    let value = presented(value);
    block_on(authenticate_presented_session(model, Some(&value), 100))
        .map(|s| s.principal().clone())
}

fn rejected(model: &Model, value: &SecretString) -> bool {
    authenticated(model, value) == Err(SessionAuthError::Invalid)
}

/// 完了を続けて行い、毎回値が新しく、最新の値だけが認証できれば `true`。
fn each_completion_renews(model: &Model) -> bool {
    let mut values: Vec<SecretString> = Vec::new();
    for seed in 1..=4u8 {
        let new = complete(model, values.last(), seed).expect("completed");
        if values.iter().any(|v| v.expose() == new.expose()) {
            return false;
        }
        values.push(new);
        let (latest, old) = values.split_last().expect("non-empty");
        if authenticated(model, latest) != Ok(person(1)) || !old.iter().all(|v| rejected(model, v))
        {
            return false;
        }
    }
    true
}

// SESS-10: 完了のたびに値が新しくなり、旧い値は認証に成功しない。
#[test]
fn every_completion_renews_the_value_and_ends_the_old_one() {
    assert!(each_completion_renews(&Model::default()), "renewed");
}

// 陰性対照: 失効を無視する保存先では上の検査が違反になる。
#[test]
fn ignored_revocation_is_detected() {
    let model = Model {
        ignores_revocation: true,
        ..Model::default()
    };
    assert!(!each_completion_renews(&model), "must be detected");
}

#[test]
fn completion_without_a_presented_value_revokes_nothing() {
    let model = Model::default();
    let new = complete(&model, None, 1).expect("completed");
    assert!(
        model.take_calls() == [Call::Insert(ChangeKind::Issuance)],
        "insert only"
    );
    assert!(authenticated(&model, &new) == Ok(person(1)), "usable");
}

// SESS-11 の作りの前提: 提示値は新しい値にも行にもならない。
#[test]
fn unusable_presented_values_are_not_adopted() {
    let model = Model::default();
    let unknown = foreign_value(50);
    let expired = foreign_value(51);
    let revoked = foreign_value(52);
    model.add(&expired, 1, 100, false);
    model.add(&revoked, 1, EXPIRY, true);
    for (seed, old) in (1u8..).zip([&unknown, &expired, &revoked]) {
        let new = complete(&model, Some(old), seed).expect("completed");
        assert!(new.expose() != old.expose(), "new value");
        assert!(
            model.take_calls() == [Call::Authenticate, Call::Insert(ChangeKind::Issuance)],
            "nothing to revoke"
        );
        assert!(rejected(&model, old), "old value stays unusable");
        model.take_calls();
    }
}

// 復旧の後のログインは、復旧セッションに見立てた行の値を提示した完了で表す。
#[test]
fn presented_session_is_revoked_before_the_new_row_is_stored() {
    let model = Model::default();
    let old = foreign_value(60);
    model.add(&old, 1, EXPIRY, false);
    let new = complete(&model, Some(&old), 1).expect("completed");
    assert!(
        model.take_calls()
            == [
                Call::Authenticate,
                Call::Revoke(ChangeKind::Revocation),
                Call::Insert(ChangeKind::Issuance),
            ],
        "order"
    );
    assert!(rejected(&model, &old), "old value");
    assert!(authenticated(&model, &new) == Ok(person(1)), "new value");
}

#[test]
fn another_principals_presented_session_is_revoked() {
    let model = Model::default();
    let old = foreign_value(61);
    model.add(&old, 2, EXPIRY, false);
    let new = complete(&model, Some(&old), 1).expect("completed");
    assert!(rejected(&model, &old), "old value");
    assert!(
        authenticated(&model, &new) == Ok(person(1)),
        "this principal"
    );
}

#[test]
fn unconfirmed_end_of_the_old_session_issues_nothing() {
    for e in [
        StoreError::Unknown,
        StoreError::Retryable,
        StoreError::Rejected(Rejection::Expired),
    ] {
        for at_revoke in [false, true] {
            let model = Model {
                authenticate_error: (!at_revoke).then_some(e),
                revoke_error: at_revoke.then_some(e),
                ..Model::default()
            };
            let old = foreign_value(62);
            model.add(&old, 1, EXPIRY, false);
            let r = complete(&model, Some(&old), 1);
            assert!(
                r.err() == Some(SessionCreateError::Previous(e)),
                "previous error"
            );
            let want: &[Call] = if at_revoke {
                &[Call::Authenticate, Call::Revoke(ChangeKind::Revocation)]
            } else {
                &[Call::Authenticate]
            };
            assert!(model.take_calls() == want, "no retry and no insert");
        }
    }
}

#[test]
fn already_revoked_in_parallel_still_completes() {
    let model = Model {
        revokes_after_lookup: true,
        ..Model::default()
    };
    let old = foreign_value(63);
    model.add(&old, 1, EXPIRY, false);
    let new = complete(&model, Some(&old), 1).expect("completed");
    assert!(
        model.take_calls()
            == [
                Call::Authenticate,
                Call::Revoke(ChangeKind::Revocation),
                Call::Insert(ChangeKind::Issuance),
            ],
        "order"
    );
    assert!(rejected(&model, &old), "old value");
    assert!(authenticated(&model, &new) == Ok(person(1)), "new value");
}

#[test]
fn rng_failure_and_inverted_window_keep_the_old_session() {
    let model = Model::default();
    let old = foreign_value(64);
    model.add(&old, 1, EXPIRY, false);
    let fixed = FixedRng::new(1);
    let cases: [(&dyn Rng, i64, SessionCreateError); 2] = [
        (
            &FailingRng,
            EXPIRY,
            SessionCreateError::Random(RngError::Unavailable),
        ),
        (&fixed, 100, SessionCreateError::Window),
    ];
    for (rng, expires_at_ms, want) in cases {
        let r = run(
            &model,
            Some(&old),
            Request {
                rng,
                lineage: 1,
                principal: 1,
                at_ms: 100,
                expires_at_ms,
            },
        );
        assert!(r.err() == Some(want), "rejected");
        assert!(model.take_calls().is_empty(), "store untouched");
    }
    assert!(authenticated(&model, &old) == Ok(person(1)), "still valid");
}

#[test]
fn insert_failure_returns_no_value_and_leaves_the_old_one_ended() {
    let model = Model {
        insert_error: Some(StoreError::Unknown),
        ..Model::default()
    };
    let old = foreign_value(65);
    model.add(&old, 1, EXPIRY, false);
    let r = complete(&model, Some(&old), 1);
    assert!(
        r.err() == Some(SessionCreateError::Store(StoreError::Unknown)),
        "store error"
    );
    assert!(rejected(&model, &old), "old value");
}

#[test]
fn previous_error_debug_has_no_value() {
    let e = SessionCreateError::Previous(StoreError::Unknown);
    assert!(format!("{e:?}") == "Previous(Unknown)", "fixed debug");
}

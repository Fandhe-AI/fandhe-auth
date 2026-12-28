//! TASK-608 2/8: 本人の全セッションの失効と一覧の契約の形が crate の外から実装・呼び出せる（AUDB-47・SESS-28）。
//!
//! 〔モック〕。契約の形と読み方の確認だけで、AUDB-47（検討中）・SESS-28 の充足や確定の根拠にならない（ACPT-7）。
//! 他の本人に及ばないこと・通知の数・0 件の扱いをモデルで写す。

use std::future::Future;
use std::pin::pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::db_contract::{
    ChangeKind, PrincipalId, PrincipalRevocation, PrincipalSessionSummary,
    PrincipalSessionsRevocation, Recorded, Rejection, RevocationStore, SessionId,
    SessionRevocation, SessionStore, SessionTouchInterval, SessionTouchOutcome, StoreError,
};

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    match f.as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("future must complete immediately"),
    }
}

fn pid(n: u8) -> PrincipalId {
    PrincipalId::new(vec![n]).unwrap()
}

fn sid(label: &str) -> SessionId {
    SessionId::new(label).unwrap()
}

struct Row {
    label: SessionId,
    principal: u8,
    clients: usize,
    expires_at_ms: i64,
    revoked: bool,
}

/// 1 つのモデルで 2 つの trait を実装する。`notices` は積まれた通知の数。
#[derive(Default)]
struct Model {
    rows: Mutex<Vec<Row>>,
    notices: Mutex<usize>,
    records: Mutex<usize>,
}

impl Model {
    fn add(&self, label: &str, principal: u8, clients: usize, expires_at_ms: i64) {
        self.rows.lock().unwrap().push(Row {
            label: sid(label),
            principal,
            clients,
            expires_at_ms,
            revoked: false,
        });
    }
    fn live_count(&self, principal: u8) -> usize {
        let rows = self.rows.lock().unwrap();
        rows.iter()
            .filter(|r| r.principal == principal && !r.revoked)
            .count()
    }
    fn notices(&self) -> usize {
        *self.notices.lock().unwrap()
    }
    fn records(&self) -> usize {
        *self.records.lock().unwrap()
    }
}

impl SessionStore for Model {
    fn insert_session(
        &self,
        _record: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::SessionRecord,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn authenticate_session(
        &self,
        _presented: &fandhe_auth_core::db_contract::PresentedSession,
        _now_ms: i64,
    ) -> impl std::future::Future<
        Output = Result<
            Option<fandhe_auth_core::db_contract::AuthenticatedSession>,
            fandhe_auth_core::db_contract::StoreError,
        >,
    > + Send {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn touch_session(
        &self,
        _: &SessionId,
        _: i64,
        _: SessionTouchInterval,
    ) -> impl Future<Output = Result<SessionTouchOutcome, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn revoke_session(
        &self,
        _: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn revoke_sessions_by_connection(
        &self,
        _: Recorded<fandhe_auth_core::db_contract::SessionOriginRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn record_session_reauthentication(
        &self,
        _: Recorded<fandhe_auth_core::db_contract::SessionReauthentication>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn session_authentication(
        &self,
        _: &SessionId,
        _: i64,
    ) -> impl Future<
        Output = Result<Option<fandhe_auth_core::db_contract::SessionAuthentication>, StoreError>,
    > + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn assign_session_scope(
        &self,
        _: Recorded<fandhe_auth_core::db_contract::SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn list_principal_sessions(
        &self,
        principal: &PrincipalId,
        current: Option<&SessionId>,
        now_ms: i64,
    ) -> impl Future<Output = Result<Vec<PrincipalSessionSummary>, StoreError>> + Send {
        let rows = self.rows.lock().unwrap();
        let out = rows
            .iter()
            .filter(|r| {
                r.principal == principal.as_bytes()[0] && !r.revoked && now_ms < r.expires_at_ms
            })
            .map(|r| {
                // 照合は行の中で行い、現在のセッションの値は返さない。
                let is_current = current.is_some_and(|c| c.expose() == r.label.expose());
                PrincipalSessionSummary::new(1, Some(2), 3, r.expires_at_ms, is_current)
            })
            .collect();
        std::future::ready(Ok(out))
    }
}

impl RevocationStore for Model {
    fn lease_outbox_notice(
        &self,
        _: &fandhe_auth_core::db_contract::OutboxSenderId,
        _: i64,
        _: std::num::NonZeroU32,
    ) -> impl Future<
        Output = Result<Option<fandhe_auth_core::db_contract::LeasedOutboxNotice>, StoreError>,
    > + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn complete_outbox_notice(
        &self,
        _: &fandhe_auth_core::db_contract::OutboxEntryId,
        _: i64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn revoke_session_with_notice(
        &self,
        _: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn revoke_principal_with_notice(
        &self,
        _: Recorded<PrincipalRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn revoke_principal_sessions_with_notice(
        &self,
        revocation: Recorded<PrincipalSessionsRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, records) = revocation.into_parts();
        let who = change.principal().as_bytes()[0];
        let mut rows = self.rows.lock().unwrap();
        // 本人で絞った後に keep を除く。
        let known = rows.iter().any(|r| r.principal == who);
        if !known {
            return std::future::ready(Err(StoreError::Rejected(Rejection::AlreadyConsumed)));
        }
        let mut notices = 0;
        for r in rows.iter_mut().filter(|r| r.principal == who && !r.revoked) {
            if change
                .keep_session()
                .is_some_and(|k| k.expose() == r.label.expose())
            {
                continue;
            }
            r.revoked = true;
            notices += r.clients;
        }
        *self.notices.lock().unwrap() += notices;
        *self.records.lock().unwrap() += records.len();
        std::future::ready(Ok(()))
    }
    fn revoke_credential_with_notice(
        &self,
        _: Recorded<fandhe_auth_core::db_contract::CredentialRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn revoke_agent_registration_with_notice(
        &self,
        _: Recorded<fandhe_auth_core::db_contract::AgentRegistrationRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

fn rec(sessions: PrincipalSessionsRevocation) -> Recorded<PrincipalSessionsRevocation> {
    Recorded::new(sessions, ChangeKind::Revocation)
}

fn setup() -> Model {
    let m = Model::default();
    m.add("a1", 1, 2, 1_000);
    m.add("a2", 1, 1, 1_000);
    m.add("a3", 1, 1, 1_000);
    m.add("b1", 2, 1, 1_000);
    m
}

#[test]
fn keeps_one_and_revokes_the_rest_with_per_client_notices() {
    let m = setup();
    block_on(
        m.revoke_principal_sessions_with_notice(rec(PrincipalSessionsRevocation::new(
            pid(1),
            Some(sid("a1")),
            10,
        ))),
    )
    .unwrap();
    assert_eq!(m.live_count(1), 1);
    // a2・a3 の 1 件ずつ。keep の a1（2 クライアント）の分は 0 件。
    assert_eq!(m.notices(), 2);
    assert_eq!(m.records(), 1);
    let left = block_on(m.list_principal_sessions(&pid(1), Some(&sid("a1")), 10)).unwrap();
    assert_eq!(left.len(), 1);
    assert!(left[0].is_current());
}

#[test]
fn keep_of_another_principal_does_not_spare_and_does_not_touch_theirs() {
    let m = setup();
    block_on(
        m.revoke_principal_sessions_with_notice(rec(PrincipalSessionsRevocation::new(
            pid(1),
            Some(sid("b1")),
            10,
        ))),
    )
    .unwrap();
    assert_eq!(m.live_count(1), 0);
    assert_eq!(m.live_count(2), 1);
    assert_eq!(m.notices(), 4);
}

#[test]
fn no_keep_revokes_all_and_second_call_adds_no_notice() {
    let m = setup();
    let go =
        || {
            block_on(m.revoke_principal_sessions_with_notice(rec(
                PrincipalSessionsRevocation::new(pid(1), None, 10),
            )))
        };
    go().unwrap();
    assert_eq!(m.live_count(1), 0);
    let n = m.notices();
    go().unwrap();
    assert_eq!(m.notices(), n);
}

#[test]
fn unknown_principal_is_rejected_without_changes() {
    let m = setup();
    let r = block_on(m.revoke_principal_sessions_with_notice(rec(
        PrincipalSessionsRevocation::new(pid(9), None, 10),
    )));
    assert_eq!(r, Err(StoreError::Rejected(Rejection::AlreadyConsumed)));
    assert_eq!((m.notices(), m.records()), (0, 0));
    assert_eq!(m.live_count(1), 3);
}

#[test]
fn list_hides_expired_revoked_and_others_and_marks_only_own_current() {
    let m = setup();
    m.add("a4", 1, 1, 50);
    // now == expires_at は期限切れ。
    assert_eq!(
        block_on(m.list_principal_sessions(&pid(1), None, 50))
            .unwrap()
            .len(),
        3
    );
    assert_eq!(
        block_on(m.list_principal_sessions(&pid(1), None, 10))
            .unwrap()
            .len(),
        4
    );
    let other = block_on(m.list_principal_sessions(&pid(1), Some(&sid("b1")), 10)).unwrap();
    assert!(other.iter().all(|s| !s.is_current()));
    assert!(
        block_on(m.list_principal_sessions(&pid(9), None, 10))
            .unwrap()
            .is_empty()
    );
    block_on(
        m.revoke_principal_sessions_with_notice(rec(PrincipalSessionsRevocation::new(
            pid(1),
            Some(sid("a2")),
            10,
        ))),
    )
    .unwrap();
    let after = block_on(m.list_principal_sessions(&pid(1), Some(&sid("a2")), 10)).unwrap();
    assert_eq!(after.len(), 1);
    assert!(after[0].is_current());
}

#[test]
fn debug_output_never_contains_the_session_value() {
    let r = PrincipalSessionsRevocation::new(pid(1), Some(sid("secret-label-xyz")), 1);
    assert!(!format!("{r:?}").contains("secret-label-xyz"));
    let s = PrincipalSessionSummary::new(1, Some(2), 3, 4, true);
    assert!(!format!("{s:?}").contains("secret"));
}

//! `connection_revocation` の単体試験（`IDLK-10`・`AUDB-78`）。
//! 模擬の store は〔モック〕で、契約の充足の根拠にしない（契約の確かめは `db-tests`）。

use std::future::Future;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use super::{ConnectionRevokeError, revoke_established_by_connection};
use crate::db_contract::{
    AuthenticatedSession, ChangeKind, PresentedSession, PrincipalId, PrincipalSessionSummary,
    Recorded, Rejection, SessionAuthentication, SessionId, SessionOrigin, SessionOriginRevocation,
    SessionReauthentication, SessionRevocation, SessionScopeAssignment, SessionStore,
    SessionTouchInterval, SessionTouchOutcome, StoreError,
};
use crate::external_login::ConnectionId;

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = std::pin::pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

fn conn(v: &str) -> ConnectionId {
    ConnectionId::new(v).expect("connection id")
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Behavior {
    /// 接続と本人の指定に一致する行だけを失効させる。
    Matching,
    /// 何もしない（対照）。
    NoOp,
    /// 接続を見ずに全件を失効させる（対照）。
    All,
    Fail(StoreError),
}

/// `connection` が `None` の行は passkey など接続 ID の無い手段。
struct Row {
    connection: Option<ConnectionId>,
    principal: PrincipalId,
    revoked_at: Option<i64>,
}

struct Call {
    connection: Option<ConnectionId>,
    has_principal: bool,
    at_ms: i64,
    kinds: Vec<ChangeKind>,
}

pub(crate) struct Fake {
    behavior: Behavior,
    rows: Mutex<Vec<Row>>,
    calls: Mutex<Vec<Call>>,
    records: Mutex<usize>,
}

impl Fake {
    pub(crate) fn new(behavior: Behavior, rows: &[(Option<&str>, u8)]) -> Self {
        let rows = rows
            .iter()
            .map(|&(c, principal)| Row {
                connection: c.map(conn),
                principal: PrincipalId::new(vec![principal]).expect("principal id"),
                revoked_at: None,
            })
            .collect();
        Self {
            behavior,
            rows: Mutex::new(rows),
            calls: Mutex::new(Vec::new()),
            records: Mutex::new(0),
        }
    }

    /// 行を後から 1 件置き、行の番号を返す（確立を模す）。
    pub(crate) fn establish(&self, connection: Option<ConnectionId>, principal: u8) -> usize {
        let mut rows = self.rows.lock().unwrap();
        rows.push(Row {
            connection,
            principal: PrincipalId::new(vec![principal]).expect("principal id"),
            revoked_at: None,
        });
        rows.len() - 1
    }

    /// 行ごとのセッションの失効時刻。系譜は扱わない（確かめは `db-tests` の `AUDB-78/lineage`）。
    pub(crate) fn state(&self) -> Vec<Option<i64>> {
        let rows = self.rows.lock().unwrap();
        rows.iter().map(|r| r.revoked_at).collect()
    }

    fn apply(&self, revocation: Recorded<SessionOriginRevocation>) -> Result<(), StoreError> {
        let (target, records) = revocation.into_parts();
        let connection = match target.origin() {
            SessionOrigin::ExternalLogin(id) => Some(id.clone()),
            _ => None,
        };
        self.calls.lock().unwrap().push(Call {
            connection: connection.clone(),
            has_principal: target.principal().is_some(),
            at_ms: target.at_ms(),
            kinds: records.iter().map(|r| r.kind()).collect(),
        });
        match self.behavior {
            Behavior::Fail(e) => return Err(e),
            Behavior::NoOp => return Ok(()),
            Behavior::Matching | Behavior::All => {}
        }
        let mut changed = false;
        for row in self.rows.lock().unwrap().iter_mut() {
            let hit = self.behavior == Behavior::All
                || (row.connection == connection
                    && target.principal().is_none_or(|p| *p == row.principal));
            if hit && row.revoked_at.is_none() {
                row.revoked_at = Some(target.at_ms());
                changed = true;
            }
        }
        if changed {
            *self.records.lock().unwrap() += records.len();
        }
        Ok(())
    }
}

#[cfg(test)]
impl SessionStore for Fake {
    fn revoke_sessions_by_connection(
        &self,
        revocation: Recorded<SessionOriginRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(self.apply(revocation))
    }

    fn authenticate_session(
        &self,
        _presented: &PresentedSession,
        _now_ms: i64,
    ) -> impl Future<Output = Result<Option<AuthenticatedSession>, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn touch_session(
        &self,
        _id: &SessionId,
        _now_ms: i64,
        _interval: SessionTouchInterval,
    ) -> impl Future<Output = Result<SessionTouchOutcome, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn revoke_session(
        &self,
        _revocation: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn record_session_reauthentication(
        &self,
        _r: Recorded<SessionReauthentication>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn session_authentication(
        &self,
        _id: &SessionId,
        _now_ms: i64,
    ) -> impl Future<Output = Result<Option<SessionAuthentication>, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn assign_session_scope(
        &self,
        _a: Recorded<SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn list_principal_sessions(
        &self,
        _principal: &PrincipalId,
        _current: Option<&SessionId>,
        _now_ms: i64,
    ) -> impl Future<Output = Result<Vec<PrincipalSessionSummary>, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

/// 接続 C・D・passkey の各 3 件。先頭の 3 件が C。
const MIXED: [(Option<&str>, u8); 9] = [
    (Some("conn-c"), 1),
    (Some("conn-c"), 2),
    (Some("conn-c"), 3),
    (Some("conn-d"), 1),
    (Some("conn-d"), 2),
    (Some("conn-d"), 3),
    (None, 1),
    (None, 2),
    (None, 3),
];

/// C を失効させた後、C の行のセッションだけが失効しているか。
fn only_connection_c_revoked(store: &Fake) -> bool {
    let got = block_on(revoke_established_by_connection(store, conn("conn-c"), 100));
    got.is_ok()
        && store.state().iter().enumerate().all(
            |(i, &s)| {
                if i < 3 { s == Some(100) } else { s.is_none() }
            },
        )
}

#[test]
fn revokes_sessions_of_the_connection_only() {
    let store = Fake::new(Behavior::Matching, &MIXED);
    assert!(
        store.state().iter().all(Option::is_none),
        "nothing revoked before the call"
    );
    assert!(only_connection_c_revoked(&store), "only connection C");
}

#[test]
fn revokes_every_principal_of_the_connection() {
    let rows = [
        (Some("conn-c"), 1),
        (Some("conn-c"), 1),
        (Some("conn-c"), 2),
    ];
    let store = Fake::new(Behavior::Matching, &rows);
    let got = block_on(revoke_established_by_connection(&store, conn("conn-c"), 7));
    assert!(got == Ok(()), "revoked");
    assert!(
        store.state().iter().all(|&s| s == Some(7)),
        "all principals"
    );
}

#[test]
fn calls_the_contract_once_without_a_principal() {
    let store = Fake::new(Behavior::Matching, &MIXED);
    let got = block_on(revoke_established_by_connection(&store, conn("conn-c"), 42));
    assert!(got == Ok(()), "revoked");
    let calls = store.calls.lock().unwrap();
    assert!(calls.len() == 1, "one call");
    let call = &calls[0];
    assert!(call.connection == Some(conn("conn-c")), "given connection");
    assert!(!call.has_principal, "no principal filter");
    assert!(call.at_ms == 42, "time as given");
    assert!(call.kinds == [ChangeKind::Revocation], "revocation record");
}

#[test]
fn similar_connection_ids_are_untouched() {
    let rows = [
        (Some("Conn-c"), 1),
        (Some("conn-"), 1),
        (Some("conn-c2"), 1),
        (Some("conn-c "), 1),
    ];
    let store = Fake::new(Behavior::Matching, &rows);
    let got = block_on(revoke_established_by_connection(&store, conn("conn-c"), 7));
    assert!(got == Ok(()), "zero targets succeed");
    assert!(
        store.state().iter().all(Option::is_none),
        "exact match only"
    );
}

#[test]
fn repeated_or_empty_revocation_succeeds_without_changes() {
    let store = Fake::new(Behavior::Matching, &MIXED);
    let first = block_on(revoke_established_by_connection(&store, conn("conn-c"), 10));
    let state = store.state();
    let records = *store.records.lock().unwrap();
    let again = block_on(revoke_established_by_connection(&store, conn("conn-c"), 20));
    let none = block_on(revoke_established_by_connection(&store, conn("conn-x"), 30));
    assert!(
        first == Ok(()) && again == Ok(()) && none == Ok(()),
        "all succeed"
    );
    assert!(store.state() == state, "first revocation time is kept");
    assert!(*store.records.lock().unwrap() == records, "no extra record");
}

#[test]
fn store_failures_stay_failures_without_retry() {
    for error in [
        StoreError::Unknown,
        StoreError::Retryable,
        StoreError::Rejected(Rejection::AlreadyConsumed),
    ] {
        let store = Fake::new(Behavior::Fail(error), &MIXED);
        let got = block_on(revoke_established_by_connection(&store, conn("conn-c"), 1));
        assert!(
            got == Err(ConnectionRevokeError::Store(error)),
            "failure is returned"
        );
        assert!(store.calls.lock().unwrap().len() == 1, "no retry");
    }
}

#[test]
fn error_debug_has_no_connection_id() {
    let store = Fake::new(Behavior::Fail(StoreError::Unknown), &[]);
    let got = block_on(revoke_established_by_connection(
        &store,
        conn("marker-connection"),
        1,
    ));
    assert!(got.is_err(), "failed");
    assert!(
        !format!("{got:?}").contains("marker-connection"),
        "no identifier in Debug"
    );
}

#[test]
fn the_judgement_rejects_broken_stores() {
    for behavior in [Behavior::NoOp, Behavior::All] {
        let store = Fake::new(behavior, &MIXED);
        assert!(!only_connection_c_revoked(&store), "control must fail");
    }
}

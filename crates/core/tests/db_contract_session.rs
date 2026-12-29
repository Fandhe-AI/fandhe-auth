//! TASK-598 1/4: 認証セッションの延長・失効の操作が crate の外から実装・呼び出せる（AUDB-21）。
//!
//! 〔モック〕。契約の形が使えることの確認だけで、AUDB-21 の充足の根拠にならない。
//! 競合・変異は #756・#757。

use std::collections::HashMap;
use std::future::Future;
use std::pin::pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use fandhe_auth_core::auth_config::AuthConfig;

use fandhe_auth_core::db_contract::{
    ChangeKind, Recorded, Rejection, SessionId, SessionOriginRevocation, SessionRevocation,
    SessionStore, SessionTouchInterval, SessionTouchOutcome, StoreError,
};

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    match f.as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("future must complete immediately"),
    }
}

#[derive(Clone, Copy)]
struct Row {
    expires_at_ms: i64,
    last_active_at_ms: i64,
    idle_timeout_ms: i64,
    revoked_at_ms: Option<i64>,
}

#[derive(Default)]
struct Model {
    rows: Mutex<HashMap<String, Row>>,
    records: Mutex<Vec<ChangeKind>>,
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
    fn list_principal_sessions(
        &self,
        _: &fandhe_auth_core::db_contract::PrincipalId,
        _: Option<&fandhe_auth_core::db_contract::SessionId>,
        _: i64,
    ) -> impl std::future::Future<
        Output = Result<
            Vec<fandhe_auth_core::db_contract::PrincipalSessionSummary>,
            fandhe_auth_core::db_contract::StoreError,
        >,
    > + Send {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn touch_session(
        &self,
        id: &SessionId,
        now_ms: i64,
        interval: SessionTouchInterval,
    ) -> impl Future<Output = Result<SessionTouchOutcome, StoreError>> + Send {
        let mut rows = self.rows.lock().unwrap();
        let r = match rows.get_mut(id.expose()) {
            Some(row)
                if row.revoked_at_ms.is_none()
                    && now_ms < row.expires_at_ms
                    && now_ms < row.last_active_at_ms + row.idle_timeout_ms =>
            {
                if now_ms < row.last_active_at_ms + interval.as_millis() {
                    Ok(SessionTouchOutcome::Thinned)
                } else {
                    row.last_active_at_ms = now_ms;
                    Ok(SessionTouchOutcome::Recorded)
                }
            }
            _ => Err(StoreError::Rejected(Rejection::Expired)),
        };
        std::future::ready(r)
    }

    fn revoke_session(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (rev, recs) = revocation.into_parts();
        let mut rows = self.rows.lock().unwrap();
        let r = match rows.get_mut(rev.id().expose()) {
            Some(row) if row.revoked_at_ms.is_none() => {
                row.revoked_at_ms = Some(rev.at_ms());
                self.records
                    .lock()
                    .unwrap()
                    .extend(recs.iter().map(|c| c.kind()));
                Ok(())
            }
            _ => Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
        };
        std::future::ready(r)
    }

    // この Model は接続を持たない。接続 ID の失効は未対応（TASK-795 3/6 は db-tests の試験で確かめる）。
    fn revoke_sessions_by_connection(
        &self,
        _revocation: Recorded<SessionOriginRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn record_session_reauthentication(
        &self,
        _reauthentication: Recorded<fandhe_auth_core::db_contract::SessionReauthentication>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn session_authentication(
        &self,
        _id: &SessionId,
        _now_ms: i64,
    ) -> impl Future<
        Output = Result<Option<fandhe_auth_core::db_contract::SessionAuthentication>, StoreError>,
    > + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn assign_session_scope(
        &self,
        _assignment: Recorded<fandhe_auth_core::db_contract::SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

fn sid(b: u8) -> SessionId {
    SessionId::new(format!("s{b}")).unwrap()
}

fn setup() -> Model {
    let m = Model::default();
    m.rows.lock().unwrap().insert(
        "s1".to_string(),
        Row {
            expires_at_ms: 1_000,
            last_active_at_ms: 100,
            idle_timeout_ms: 10_000,
            revoked_at_ms: None,
        },
    );
    m
}

fn interval() -> SessionTouchInterval {
    let config = AuthConfig::new().with_session_touch_interval(Duration::from_millis(1));
    SessionTouchInterval::from_config(&config).unwrap()
}

fn touch(m: &Model, id: u8, now: i64) -> Result<SessionTouchOutcome, StoreError> {
    block_on(m.touch_session(&sid(id), now, interval()))
}

fn revoke(m: &Model, id: SessionId, at: i64) -> Result<(), StoreError> {
    block_on(m.revoke_session(Recorded::new(
        SessionRevocation::new(id, at),
        ChangeKind::Revocation,
    )))
}

fn row(m: &Model) -> Row {
    m.rows.lock().unwrap()["s1"]
}

#[test]
fn touch_moves_only_last_active() {
    let m = setup();
    assert_eq!(touch(&m, 1, 500), Ok(SessionTouchOutcome::Recorded));
    let r = row(&m);
    assert_eq!((r.last_active_at_ms, r.expires_at_ms), (500, 1_000));
}

#[test]
fn touch_never_moves_backwards() {
    let m = setup();
    assert_eq!(touch(&m, 1, 50), Ok(SessionTouchOutcome::Thinned));
    assert_eq!(row(&m).last_active_at_ms, 100);
}

#[test]
fn touch_rejects_uniformly_without_change() {
    let m = setup();
    let expired = Err(StoreError::Rejected(Rejection::Expired));
    assert_eq!(touch(&m, 1, 1_000), expired);
    assert_eq!(touch(&m, 1, 1_001), expired);
    assert_eq!(touch(&m, 9, 500), expired);
    m.rows
        .lock()
        .unwrap()
        .get_mut("s1")
        .unwrap()
        .idle_timeout_ms = 200;
    assert_eq!(touch(&m, 1, 300), expired);
    assert_eq!(row(&m).last_active_at_ms, 100);
}

#[test]
fn revoke_sets_time_once_and_records() {
    let m = setup();
    assert_eq!(revoke(&m, sid(1), 300), Ok(()));
    assert_eq!(row(&m).revoked_at_ms, Some(300));
    assert_eq!(*m.records.lock().unwrap(), [ChangeKind::Revocation]);
    let rejected = Err(StoreError::Rejected(Rejection::AlreadyConsumed));
    assert_eq!(revoke(&m, sid(1), 400), rejected);
    assert_eq!(revoke(&m, sid(9), 400), rejected);
    assert_eq!(row(&m).revoked_at_ms, Some(300));
    assert_eq!(m.records.lock().unwrap().len(), 1);
}

#[test]
fn touch_after_revoke_is_rejected() {
    let m = setup();
    revoke(&m, sid(1), 300).unwrap();
    assert_eq!(
        touch(&m, 1, 400),
        Err(StoreError::Rejected(Rejection::Expired))
    );
    assert_eq!(row(&m).last_active_at_ms, 100);
}

#[test]
fn session_id_debug_hides_value_and_rejects_empty() {
    assert!(SessionId::new("").is_none());
    let s = format!("{:?}", SessionId::new("x-123").unwrap());
    assert_eq!(s, "SessionId(..)");
}

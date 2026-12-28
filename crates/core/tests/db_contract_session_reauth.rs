//! TASK-610 3/8: 再認証の時刻とセッションのスコープの操作が crate の外から実装・呼び出せる（AUDB-49）。
//!
//! 〔モック〕。契約の形が使えることの確認だけで、AUDB-49（検討中）の充足の根拠にならない。
//! 記録の種別は未決で、ここでは `Issuance` を仮に使う。

use std::collections::HashMap;
use std::future::Future;
use std::pin::pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::db_contract::{
    ChangeKind, Recorded, Rejection, SessionAuthentication, SessionId, SessionOriginRevocation,
    SessionReauthentication, SessionRevocation, SessionScope, SessionScopeAssignment, SessionStore,
    SessionTouchInterval, SessionTouchOutcome, StoreError,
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
    created_at_ms: i64,
    expires_at_ms: i64,
    last_active_at_ms: i64,
    auth_time_ms: i64,
    revoked_at_ms: Option<i64>,
    scope: Option<SessionScope>,
}

#[derive(Default)]
struct Model {
    rows: Mutex<HashMap<String, Row>>,
    records: Mutex<usize>,
}

impl Model {
    fn live(row: &Row, now_ms: i64) -> bool {
        row.revoked_at_ms.is_none() && now_ms < row.expires_at_ms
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

    fn revoke_sessions_by_connection(
        &self,
        _revocation: Recorded<SessionOriginRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn record_session_reauthentication(
        &self,
        reauthentication: Recorded<SessionReauthentication>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (r, recs) = reauthentication.into_parts();
        let mut g = self.rows.lock().unwrap();
        let out = match g.get_mut(r.id().expose()) {
            Some(row)
                if Self::live(row, r.at_ms()) && row.scope == Some(SessionScope::Standard) =>
            {
                row.auth_time_ms = row.auth_time_ms.max(r.at_ms());
                *self.records.lock().unwrap() += recs.len();
                Ok(())
            }
            _ => Err(StoreError::Rejected(Rejection::Expired)),
        };
        std::future::ready(out)
    }

    fn session_authentication(
        &self,
        id: &SessionId,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<SessionAuthentication>, StoreError>> + Send {
        let g = self.rows.lock().unwrap();
        let out = g
            .get(id.expose())
            .filter(|row| Self::live(row, now_ms))
            .map(|row| SessionAuthentication::new(Some(row.auth_time_ms), row.scope));
        std::future::ready(Ok(out))
    }

    fn assign_session_scope(
        &self,
        assignment: Recorded<SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (a, recs) = assignment.into_parts();
        let mut g = self.rows.lock().unwrap();
        let out = match g.get_mut(a.id().expose()) {
            Some(row) if Self::live(row, a.at_ms()) => {
                if row.scope.is_some() {
                    Err(StoreError::Rejected(Rejection::AlreadyRegistered))
                } else {
                    row.scope = Some(a.scope());
                    *self.records.lock().unwrap() += recs.len();
                    Ok(())
                }
            }
            _ => Err(StoreError::Rejected(Rejection::Expired)),
        };
        std::future::ready(out)
    }
}

fn sid(b: u8) -> SessionId {
    SessionId::new(format!("s{b}")).unwrap()
}

fn setup() -> Model {
    let m = Model::default();
    let base = Row {
        created_at_ms: 10,
        expires_at_ms: 1_000,
        last_active_at_ms: 100,
        auth_time_ms: 10,
        revoked_at_ms: None,
        scope: None,
    };
    let mut g = m.rows.lock().unwrap();
    g.insert("s1".into(), base);
    g.insert(
        "s2".into(),
        Row {
            revoked_at_ms: Some(50),
            scope: Some(SessionScope::Standard),
            ..base
        },
    );
    // `s1` はスコープ未保存。再認証が通るのは `s3` だけ。
    g.insert(
        "s3".into(),
        Row {
            scope: Some(SessionScope::Standard),
            ..base
        },
    );
    drop(g);
    m
}

fn reauth(m: &Model, id: SessionId, at: i64) -> Result<(), StoreError> {
    block_on(m.record_session_reauthentication(Recorded::new(
        SessionReauthentication::new(id, at),
        ChangeKind::Issuance,
    )))
}

fn assign(m: &Model, id: SessionId, at: i64) -> Result<(), StoreError> {
    block_on(m.assign_session_scope(Recorded::new(
        SessionScopeAssignment::standard(id, at),
        ChangeKind::Issuance,
    )))
}

/// 復旧の開始が作る行の形（後からは付けられないので、模擬の行に直接書く）。
fn seed_recovery_scope(m: &Model, id: &str) {
    m.rows.lock().unwrap().get_mut(id).unwrap().scope =
        Some(SessionScope::RecoveryPasskeyRegistration);
}

fn read(m: &Model, id: &SessionId, now: i64) -> Option<SessionAuthentication> {
    block_on(m.session_authentication(id, now)).unwrap()
}

#[test]
fn reauth_moves_only_auth_time_sess13_sess18() {
    let m = setup();
    assert_eq!(reauth(&m, sid(3), 500), Ok(()));
    assert_eq!(read(&m, &sid(3), 600).unwrap().auth_time_ms(), Some(500));
    let r = m.rows.lock().unwrap()["s3"];
    assert_eq!(
        (r.created_at_ms, r.expires_at_ms, r.last_active_at_ms),
        (10, 1_000, 100)
    );
}

#[test]
fn reauth_never_moves_auth_time_backwards() {
    let m = setup();
    assert_eq!(reauth(&m, sid(3), 500), Ok(()));
    assert_eq!(reauth(&m, sid(3), 200), Ok(()));
    assert_eq!(read(&m, &sid(3), 600).unwrap().auth_time_ms(), Some(500));
}

#[test]
fn reauth_rejects_unknown_revoked_expired_alike_thrt25_audb16() {
    let m = setup();
    let want = Err(StoreError::Rejected(Rejection::Expired));
    assert_eq!(reauth(&m, sid(9), 500), want);
    // LIFE-29: スコープ未保存も同じ拒否。
    assert_eq!(reauth(&m, sid(1), 500), want);
    assert_eq!(reauth(&m, sid(2), 500), want);
    assert_eq!(reauth(&m, sid(3), 1_000), want);
    assert_eq!(reauth(&m, sid(3), 1_001), want);
    assert_eq!(*m.records.lock().unwrap(), 0);
    assert_eq!(m.rows.lock().unwrap()["s3"].auth_time_ms, 10);
}

#[test]
fn read_is_none_for_unknown_revoked_expired_thrt25() {
    let m = setup();
    assert!(read(&m, &sid(9), 500).is_none());
    assert!(read(&m, &sid(2), 500).is_none());
    assert!(read(&m, &sid(1), 1_000).is_none());
    assert!(read(&m, &sid(1), 999).is_some());
}

#[test]
fn scope_is_unset_until_assigned_then_saved_life29() {
    let m = setup();
    assert_eq!(read(&m, &sid(1), 500).unwrap().scope(), None);
    assert_eq!(assign(&m, sid(1), 500), Ok(()));
    assert_eq!(
        read(&m, &sid(1), 501).unwrap().scope(),
        Some(SessionScope::Standard)
    );
}

#[test]
fn scope_is_write_once_and_never_widened_life29() {
    let m = setup();
    let want = Err(StoreError::Rejected(Rejection::AlreadyRegistered));
    seed_recovery_scope(&m, "s1");
    assert_eq!(assign(&m, sid(1), 501), want);
    assert_eq!(
        read(&m, &sid(1), 503).unwrap().scope(),
        Some(SessionScope::RecoveryPasskeyRegistration)
    );
    assert_eq!(assign(&m, sid(3), 501), want);
    assert_eq!(*m.records.lock().unwrap(), 0);
}

// IDLK-16・LIFE-29: 公開の作り方は ID と時刻だけを取り、値は常に通常のスコープ。
#[test]
fn scope_assignment_cannot_carry_the_recovery_scope_idlk16() {
    let make: fn(SessionId, i64) -> SessionScopeAssignment = SessionScopeAssignment::standard;
    assert_eq!(make(sid(1), 1).scope(), SessionScope::Standard);
}

#[test]
fn scope_assign_rejects_unknown_revoked_expired_alike() {
    let m = setup();
    let want = Err(StoreError::Rejected(Rejection::Expired));
    assert_eq!(assign(&m, sid(9), 500), want);
    assert_eq!(assign(&m, sid(2), 500), want);
    assert_eq!(assign(&m, sid(1), 1_000), want);
    assert_eq!(*m.records.lock().unwrap(), 0);
}

#[test]
fn reauth_rejects_the_recovery_scope_life29() {
    let m = setup();
    seed_recovery_scope(&m, "s1");
    assert_eq!(
        reauth(&m, sid(1), 600),
        Err(StoreError::Rejected(Rejection::Expired))
    );
    let after = read(&m, &sid(1), 601).unwrap();
    assert_eq!(after.auth_time_ms(), Some(10));
    assert_eq!(
        after.scope(),
        Some(SessionScope::RecoveryPasskeyRegistration)
    );
}

#[test]
fn records_only_on_success_host11() {
    let m = setup();
    assert_eq!(reauth(&m, sid(3), 500), Ok(()));
    assert_eq!(assign(&m, sid(1), 500), Ok(()));
    assert_eq!(*m.records.lock().unwrap(), 2);
    let _ = reauth(&m, sid(9), 500);
    let _ = assign(&m, sid(1), 501);
    assert_eq!(*m.records.lock().unwrap(), 2);
}

#[test]
fn debug_does_not_expose_session_id_secr11() {
    let id = SessionId::new("secret-session-value").unwrap();
    let a = format!("{:?}", SessionReauthentication::new(id.clone(), 1));
    let b = format!("{:?}", SessionScopeAssignment::standard(id, 1));
    assert!(!a.contains("secret-session-value"));
    assert!(!b.contains("secret-session-value"));
}

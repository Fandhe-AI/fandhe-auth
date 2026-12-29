//! TASK-625 1/6: セッションの値から（セッション ID, 本人）を 1 回で引く操作が crate の外から実装・呼び出せる（AUDB-59）。
//!
//! 〔モック〕。契約の形が使えることの確認だけで、AUDB-59（検討中）の充足の根拠にならない。
//! 試験の値は実行時に作り、リテラルの秘密値を書かない（SECR-26・SECR-27）。

use std::future::Future;
use std::pin::pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::auth_config::AuthConfig;
use fandhe_auth_core::db_contract::{
    AuthenticatedSession, ChangeKind, PresentedSession, PrincipalId, PrincipalSessionSummary,
    Recorded, Rejection, SecretString, SessionAuthentication, SessionId, SessionOriginRevocation,
    SessionReauthentication, SessionRevocation, SessionScopeAssignment, SessionStore,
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

struct Row {
    /// 提示された値。照合のときだけ `expose` する（SECR-10・SECR-29）。
    presented: SecretString,
    id: SessionId,
    principal: Vec<u8>,
    last_active_at_ms: i64,
    expires_at_ms: i64,
    revoked_at_ms: Option<i64>,
}

/// 非公開で `Debug` は実装しない。
#[derive(Default)]
struct Model {
    rows: Mutex<Vec<Row>>,
}

fn unknown<T: Send + 'static>() -> impl Future<Output = Result<T, StoreError>> + Send {
    std::future::ready(Err(StoreError::Unknown))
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
        presented: &PresentedSession,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<AuthenticatedSession>, StoreError>> + Send {
        let g = self.rows.lock().unwrap();
        let out = g
            .iter()
            .find(|r| r.presented.expose() == presented.secret().expose())
            .filter(|r| r.revoked_at_ms.is_none() && now_ms < r.expires_at_ms)
            .and_then(|r| {
                Some(AuthenticatedSession::new(
                    SessionId::new(r.id.expose().to_owned())?,
                    PrincipalId::new(r.principal.clone())?,
                ))
            });
        std::future::ready(Ok(out))
    }

    fn touch_session(
        &self,
        id: &SessionId,
        now_ms: i64,
        interval: SessionTouchInterval,
    ) -> impl Future<Output = Result<SessionTouchOutcome, StoreError>> + Send {
        let mut g = self.rows.lock().unwrap();
        let row = g.iter_mut().find(|r| {
            r.id.expose() == id.expose() && r.revoked_at_ms.is_none() && now_ms < r.expires_at_ms
        });
        std::future::ready(match row {
            Some(r) if now_ms < r.last_active_at_ms + interval.as_millis() => {
                Ok(SessionTouchOutcome::Thinned)
            }
            Some(r) => {
                r.last_active_at_ms = now_ms;
                Ok(SessionTouchOutcome::Recorded)
            }
            None => Err(StoreError::Rejected(Rejection::Expired)),
        })
    }

    fn revoke_session(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (r, _) = revocation.into_parts();
        let mut g = self.rows.lock().unwrap();
        let out = match g
            .iter_mut()
            .find(|row| row.id.expose() == r.id().expose() && row.revoked_at_ms.is_none())
        {
            Some(row) => {
                row.revoked_at_ms = Some(r.at_ms());
                Ok(())
            }
            None => Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
        };
        std::future::ready(out)
    }

    fn revoke_sessions_by_connection(
        &self,
        _: Recorded<SessionOriginRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unknown()
    }

    fn record_session_reauthentication(
        &self,
        _: Recorded<SessionReauthentication>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unknown()
    }

    fn session_authentication(
        &self,
        _: &SessionId,
        _: i64,
    ) -> impl Future<Output = Result<Option<SessionAuthentication>, StoreError>> + Send {
        unknown()
    }

    fn assign_session_scope(
        &self,
        _: Recorded<SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        unknown()
    }

    fn list_principal_sessions(
        &self,
        _: &PrincipalId,
        _: Option<&SessionId>,
        _: i64,
    ) -> impl Future<Output = Result<Vec<PrincipalSessionSummary>, StoreError>> + Send {
        unknown()
    }
}

const PRINCIPAL: [u8; 4] = [7, 3, 9, 1];

fn presented(tag: &str) -> PresentedSession {
    PresentedSession::new(SecretString::new(format!("v-{tag}-{}", std::process::id()))).unwrap()
}

fn setup() -> Model {
    let m = Model::default();
    let mut g = m.rows.lock().unwrap();
    for (tag, expires) in [("live", 1_000), ("revoked", 1_000), ("expired", 500)] {
        g.push(Row {
            presented: SecretString::new(presented(tag).secret().expose().to_owned()),
            id: SessionId::new(format!("sid-{tag}")).unwrap(),
            principal: PRINCIPAL.to_vec(),
            last_active_at_ms: 100,
            expires_at_ms: expires,
            revoked_at_ms: None,
        });
    }
    drop(g);
    m
}

fn auth(m: &Model, tag: &str, now: i64) -> Option<AuthenticatedSession> {
    block_on(m.authenticate_session(&presented(tag), now)).unwrap()
}

fn interval() -> SessionTouchInterval {
    let config = AuthConfig::new().with_session_touch_interval(std::time::Duration::from_millis(1));
    SessionTouchInterval::from_config(&config).unwrap()
}

fn revoke(m: &Model, tag: &str, at: i64) {
    let id = SessionId::new(format!("sid-{tag}")).unwrap();
    block_on(m.revoke_session(Recorded::new(
        SessionRevocation::new(id, at),
        ChangeKind::Revocation,
    )))
    .unwrap();
}

#[test]
fn live_session_returns_session_and_principal_audb59() {
    let m = setup();
    let a = auth(&m, "live", 200).unwrap();
    assert_eq!(a.principal().as_bytes(), PRINCIPAL);
    assert_eq!(
        block_on(m.touch_session(a.session(), 200, interval())),
        Ok(SessionTouchOutcome::Recorded)
    );
}

#[test]
fn revoked_expired_and_unknown_are_all_none_audb21() {
    let m = setup();
    revoke(&m, "revoked", 150);
    assert!(auth(&m, "revoked", 200).is_none());
    assert!(auth(&m, "expired", 500).is_none());
    assert!(auth(&m, "expired", 499).is_some());
    assert!(auth(&m, "unknown", 200).is_none());
}

#[test]
fn revoke_after_authentication_makes_next_call_none() {
    let m = setup();
    let a = auth(&m, "live", 200).unwrap();
    revoke(&m, "live", 300);
    assert!(auth(&m, "live", 301).is_none());
    assert!(block_on(m.touch_session(a.session(), 301, interval())).is_err());
}

#[test]
fn authentication_is_read_only() {
    let m = setup();
    let _ = auth(&m, "live", 900);
    let g = m.rows.lock().unwrap();
    let live = presented("live");
    let row = g
        .iter()
        .find(|r| r.presented.expose() == live.secret().expose())
        .unwrap();
    assert_eq!(row.last_active_at_ms, 100);
    assert_eq!(row.revoked_at_ms, None);
}

#[test]
fn presented_session_rejects_empty_and_hides_value_secr11() {
    assert!(PresentedSession::new(SecretString::new(String::new())).is_none());
    let p = presented("dbg");
    let shown = format!("{p:?}");
    assert!(!shown.contains(p.secret().expose()));
    let m = setup();
    let a = auth(&m, "live", 200).unwrap();
    let shown = format!("{a:?}");
    assert!(!shown.contains("sid-live"));
    assert!(!shown.contains("7, 3, 9, 1"));
}

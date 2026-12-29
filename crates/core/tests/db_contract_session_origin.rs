//! AUDB-78 の前提の形（接続 ID の有無）が使えることの確認〔モック〕。AUDB-78 の充足の根拠にしない。

use fandhe_auth_core::db_contract::{
    PrincipalId, Recorded, SessionId, SessionOrigin, SessionOriginRevocation, SessionRevocation,
    SessionStore, SessionTouchInterval, SessionTouchOutcome, StoreError,
};
use fandhe_auth_core::external_login::ConnectionId;

fn cid(s: &str) -> ConnectionId {
    ConnectionId::new(s).unwrap()
}

fn connection_of(o: &SessionOrigin) -> Option<&str> {
    match o {
        SessionOrigin::ExternalLogin(id) => Some(id.as_str()),
        _ => None,
    }
}

#[test]
fn audb_78_external_login_has_connection_id() {
    let o = SessionOrigin::ExternalLogin(cid("conn-a"));
    assert_eq!(connection_of(&o), Some("conn-a"));
}

#[test]
fn audb_78_other_method_has_no_connection_id() {
    assert_eq!(connection_of(&SessionOrigin::OtherMethod), None);
}

#[test]
fn audb_78_equality() {
    let a = SessionOrigin::ExternalLogin(cid("a"));
    assert_eq!(a, SessionOrigin::ExternalLogin(cid("a")));
    assert_ne!(a, SessionOrigin::ExternalLogin(cid("b")));
    assert_ne!(a, SessionOrigin::OtherMethod);
}

#[test]
fn debug_does_not_show_connection_id() {
    let s = format!("{:?}", SessionOrigin::ExternalLogin(cid("SENTINEL-CONN")));
    assert!(!s.contains("SENTINEL-CONN"));
}

#[test]
fn session_store_with_connection_revocation_is_implementable() {
    struct Unit;
    impl SessionStore for Unit {
        fn insert_session(
            &self,
            _record: fandhe_auth_core::db_contract::Recorded<
                fandhe_auth_core::db_contract::SessionRecord,
            >,
        ) -> impl std::future::Future<
            Output = Result<(), fandhe_auth_core::db_contract::StoreError>,
        > + Send {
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
            _: &SessionId,
            _: i64,
            _: SessionTouchInterval,
        ) -> impl std::future::Future<Output = Result<SessionTouchOutcome, StoreError>> + Send
        {
            std::future::ready(Err(StoreError::Unknown))
        }
        fn revoke_session(
            &self,
            _: Recorded<SessionRevocation>,
        ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
            std::future::ready(Err(StoreError::Unknown))
        }
        fn revoke_sessions_by_connection(
            &self,
            _: Recorded<SessionOriginRevocation>,
        ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
            std::future::ready(Err(StoreError::Unknown))
        }

        fn record_session_reauthentication(
            &self,
            _reauthentication: Recorded<fandhe_auth_core::db_contract::SessionReauthentication>,
        ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
            std::future::ready(Err(StoreError::Unknown))
        }

        fn session_authentication(
            &self,
            _id: &SessionId,
            _now_ms: i64,
        ) -> impl std::future::Future<
            Output = Result<
                Option<fandhe_auth_core::db_contract::SessionAuthentication>,
                StoreError,
            >,
        > + Send {
            std::future::ready(Err(StoreError::Unknown))
        }

        fn assign_session_scope(
            &self,
            _assignment: Recorded<fandhe_auth_core::db_contract::SessionScopeAssignment>,
        ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
            std::future::ready(Err(StoreError::Unknown))
        }
    }
    fn _assert<T: SessionStore>() {}
    _assert::<Unit>();
}

#[test]
fn audb_78_origin_revocation_accepts_only_external_login() {
    let ext = SessionOrigin::ExternalLogin(cid("c"));
    let r = SessionOriginRevocation::new(ext.clone(), None, 7).unwrap();
    assert_eq!(r.origin(), &ext);
    assert!(r.principal().is_none());
    assert_eq!(r.at_ms(), 7);
    let p = PrincipalId::new(vec![1]).unwrap();
    let r = SessionOriginRevocation::new(ext, Some(p.clone()), 8).unwrap();
    assert_eq!(r.principal(), Some(&p));
    assert!(SessionOriginRevocation::new(SessionOrigin::OtherMethod, None, 7).is_none());
}

#[test]
fn origin_revocation_debug_does_not_show_values() {
    let r = SessionOriginRevocation::new(
        SessionOrigin::ExternalLogin(cid("SENTINEL-CONN")),
        Some(PrincipalId::new(b"SENTINEL-PRINCIPAL".to_vec()).unwrap()),
        1,
    )
    .unwrap();
    let s = format!("{r:?}");
    assert!(!s.contains("SENTINEL"));
}

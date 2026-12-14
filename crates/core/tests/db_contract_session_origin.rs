//! AUDB-78 の前提の形（接続 ID の有無）が使えることの確認〔モック〕。AUDB-78 の充足の根拠にしない。

use fandhe_auth_core::db_contract::{
    Recorded, SessionId, SessionOrigin, SessionRevocation, SessionStore, StoreError,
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
fn session_origin_adds_no_session_store_method() {
    struct Unit;
    impl SessionStore for Unit {
        fn touch_session(
            &self,
            _: &SessionId,
            _: i64,
        ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
            std::future::ready(Err(StoreError::Unknown))
        }
        fn revoke_session(
            &self,
            _: Recorded<SessionRevocation>,
        ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
            std::future::ready(Err(StoreError::Unknown))
        }
    }
    fn _assert<T: SessionStore>() {}
    _assert::<Unit>();
}

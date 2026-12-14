//! 接続 ID を保持するセッションのメモリ実装の試験（TASK-795 2/6。AUDB-78 の前提）。
//! 〔モック〕の確認で、AUDB-78 の充足・確定の根拠にしない（ACPT-7）。

mod store;

use fandhe_auth_core::db_contract::{
    ChangeKind, PrincipalId, Recorded, Rejection, SessionId, SessionOrigin, SessionRevocation,
    SessionStore, StoreError,
};
use fandhe_auth_core::external_login::ConnectionId;
use store::{Key, MemorySessionStore};

fn conn(s: &str) -> ConnectionId {
    ConnectionId::new(s).unwrap()
}

fn who(b: u8) -> PrincipalId {
    PrincipalId::new(vec![b]).unwrap()
}

/// 接続 ID を取り出す（`OtherMethod` と未知の列挙子は `None`）。
fn conn_of(o: &SessionOrigin) -> Option<ConnectionId> {
    match o {
        SessionOrigin::ExternalLogin(c) => Some(c.clone()),
        _ => None,
    }
}

#[test]
fn audb_78_external_login_session_keeps_connection_id() {
    let s = MemorySessionStore::new();
    assert!(s.establish(
        Key::new("a"),
        who(1),
        SessionOrigin::ExternalLogin(conn("c"))
    ));
    let o = s.origin_of(&Key::new("a")).unwrap();
    assert_eq!(conn_of(&o), Some(conn("c")));
}

#[test]
fn audb_78_other_method_session_has_no_connection_id() {
    let s = MemorySessionStore::new();
    assert!(s.establish(Key::new("a"), who(1), SessionOrigin::OtherMethod));
    let o = s.origin_of(&Key::new("a")).unwrap();
    assert_eq!(o, SessionOrigin::OtherMethod);
    assert_eq!(conn_of(&o), None);
}

#[test]
fn audb_78_sessions_by_connection_stay_distinct() {
    let s = MemorySessionStore::new();
    for i in 0..3 {
        assert!(s.establish(
            Key::new(&format!("c{i}")),
            who(1),
            SessionOrigin::ExternalLogin(conn("C"))
        ));
        assert!(s.establish(
            Key::new(&format!("d{i}")),
            who(2),
            SessionOrigin::ExternalLogin(conn("D"))
        ));
        assert!(s.establish(
            Key::new(&format!("p{i}")),
            who(1),
            SessionOrigin::OtherMethod
        ));
    }
    for i in 0..3 {
        let c = s.origin_of(&Key::new(&format!("c{i}"))).unwrap();
        assert_eq!(conn_of(&c), Some(conn("C")));
        let d = s.origin_of(&Key::new(&format!("d{i}"))).unwrap();
        assert_eq!(conn_of(&d), Some(conn("D")));
        let p = s.origin_of(&Key::new(&format!("p{i}"))).unwrap();
        assert_eq!(conn_of(&p), None);
    }
    assert_eq!(s.principal_of(&Key::new("c0")), Some(who(1)));
    assert_eq!(s.principal_of(&Key::new("d0")), Some(who(2)));
}

#[test]
fn establish_same_key_twice_keeps_first_origin() {
    let s = MemorySessionStore::new();
    assert!(s.establish(
        Key::new("a"),
        who(1),
        SessionOrigin::ExternalLogin(conn("C"))
    ));
    assert!(!s.establish(
        Key::new("a"),
        who(2),
        SessionOrigin::ExternalLogin(conn("D"))
    ));
    let o = s.origin_of(&Key::new("a")).unwrap();
    assert_eq!(conn_of(&o), Some(conn("C")));
    assert_eq!(s.principal_of(&Key::new("a")), Some(who(1)));
}

#[test]
fn unknown_key_has_no_origin() {
    let s = MemorySessionStore::new();
    assert_eq!(s.origin_of(&Key::new("x")), None);
    assert_eq!(s.principal_of(&Key::new("x")), None);
}

#[test]
fn debug_does_not_show_connection_or_principal() {
    let s = MemorySessionStore::new();
    s.establish(
        Key::new("sentinel-key"),
        PrincipalId::new(b"sentinel-principal".to_vec()).unwrap(),
        SessionOrigin::ExternalLogin(conn("sentinel-conn")),
    );
    let out = format!("{s:?} {:?}", Key::new("sentinel-key"));
    assert!(!out.contains("sentinel"));
}

#[test]
fn memory_store_satisfies_session_store() {
    fn assert_store<T: SessionStore + Send + Sync>() {}
    assert_store::<MemorySessionStore>();
}

/// ready な future を 1 回の poll で取り出す（試験用）。
fn now<T>(f: impl std::future::Future<Output = T>) -> T {
    let mut f = std::pin::pin!(f);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match f.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(v) => v,
        std::task::Poll::Pending => panic!("pending"),
    }
}

fn sid(s: &str) -> SessionId {
    SessionId::new(s).unwrap()
}

fn revocation(s: &str, at: i64) -> Recorded<SessionRevocation> {
    Recorded::new(SessionRevocation::new(sid(s), at), ChangeKind::Revocation)
}

fn is_rejected(r: &Result<(), StoreError>, want: Rejection) -> bool {
    matches!(r, Err(StoreError::Rejected(x)) if *x == want)
}

#[test]
fn touch_updates_and_never_decreases() {
    let s = MemorySessionStore::new();
    s.establish(Key::new("a"), who(1), SessionOrigin::OtherMethod);
    s.set_expiry(&Key::new("a"), 100);
    assert!(now(s.touch_session(&sid("a"), 10)).is_ok());
    assert!(now(s.touch_session(&sid("a"), 5)).is_ok());
    assert_eq!(s.last_active_of(&Key::new("a")), Some(10));
}

#[test]
fn touch_rejects_expired_unknown_and_revoked_alike() {
    let s = MemorySessionStore::new();
    s.establish(Key::new("a"), who(1), SessionOrigin::OtherMethod);
    s.set_expiry(&Key::new("a"), 100);
    // now == expires_at は期限切れ。
    assert!(is_rejected(
        &now(s.touch_session(&sid("a"), 100)),
        Rejection::Expired
    ));
    assert!(is_rejected(
        &now(s.touch_session(&sid("zz"), 1)),
        Rejection::Expired
    ));
    assert!(now(s.revoke_session(revocation("a", 20))).is_ok());
    assert!(is_rejected(
        &now(s.touch_session(&sid("a"), 30)),
        Rejection::Expired
    ));
    assert_eq!(s.last_active_of(&Key::new("a")), None);
}

#[test]
fn revoke_keeps_first_time_and_rejects_repeat_and_unknown() {
    let s = MemorySessionStore::new();
    s.establish(Key::new("a"), who(1), SessionOrigin::OtherMethod);
    assert!(now(s.revoke_session(revocation("a", 20))).is_ok());
    assert!(is_rejected(
        &now(s.revoke_session(revocation("a", 30))),
        Rejection::AlreadyConsumed
    ));
    assert!(is_rejected(
        &now(s.revoke_session(revocation("zz", 30))),
        Rejection::AlreadyConsumed
    ));
    assert_eq!(s.revoked_at_of(&Key::new("a")), Some(20));
}

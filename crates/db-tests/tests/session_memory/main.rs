//! 接続 ID を保持するセッションのメモリ実装の試験（TASK-795 2/6。AUDB-78 の前提）。
//! 〔モック〕の確認で、AUDB-78 の充足・確定の根拠にしない（ACPT-7）。

mod by_connection;
mod repeat_records;
mod store;

use fandhe_auth_core::db_contract::{
    ChangeKind, PrincipalId, Recorded, SessionOrigin, SessionOriginRevocation, SessionStore,
};
use fandhe_auth_core::external_login::ConnectionId;
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};
use store::{Key, MemorySessionStore};

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("future must complete immediately"),
    }
}

fn revoke(s: &MemorySessionStore, c: &str, p: Option<PrincipalId>, at: i64) {
    let r = SessionOriginRevocation::new(SessionOrigin::ExternalLogin(conn(c)), p, at).unwrap();
    block_on(s.revoke_sessions_by_connection(Recorded::new(r, ChangeKind::Revocation))).unwrap();
}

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

fn seed(s: &MemorySessionStore) {
    for i in 0..3 {
        s.establish(
            Key::new(&format!("c{i}")),
            who(1),
            SessionOrigin::ExternalLogin(conn("C")),
        );
        s.establish(
            Key::new(&format!("d{i}")),
            who(1),
            SessionOrigin::ExternalLogin(conn("D")),
        );
        s.establish(
            Key::new(&format!("p{i}")),
            who(1),
            SessionOrigin::OtherMethod,
        );
    }
}

#[test]
fn audb_78_revoke_by_connection_leaves_other_connections_and_methods() {
    let s = MemorySessionStore::new();
    seed(&s);
    revoke(&s, "C", None, 100);
    for i in 0..3 {
        assert_eq!(s.revoked_at_of(&Key::new(&format!("c{i}"))), Some(100));
        assert_eq!(s.revoked_at_of(&Key::new(&format!("d{i}"))), None);
        assert_eq!(s.revoked_at_of(&Key::new(&format!("p{i}"))), None);
    }
    assert_eq!(s.record_count(), 1);
}

#[test]
fn audb_78_revoke_with_principal_touches_only_that_principal() {
    let s = MemorySessionStore::new();
    s.establish(
        Key::new("pc"),
        who(1),
        SessionOrigin::ExternalLogin(conn("C")),
    );
    s.establish(
        Key::new("qc"),
        who(2),
        SessionOrigin::ExternalLogin(conn("C")),
    );
    s.establish(
        Key::new("pd"),
        who(1),
        SessionOrigin::ExternalLogin(conn("D")),
    );
    revoke(&s, "C", Some(who(1)), 5);
    assert_eq!(s.revoked_at_of(&Key::new("pc")), Some(5));
    assert_eq!(s.revoked_at_of(&Key::new("qc")), None);
    assert_eq!(s.revoked_at_of(&Key::new("pd")), None);
}

#[test]
fn audb_78_revoke_twice_keeps_first_time_and_records_once() {
    let s = MemorySessionStore::new();
    seed(&s);
    revoke(&s, "C", None, 100);
    revoke(&s, "C", None, 200);
    assert_eq!(s.revoked_at_of(&Key::new("c0")), Some(100));
    assert_eq!(s.record_count(), 1);
}

#[test]
fn audb_78_revoke_unknown_connection_is_ok_and_changes_nothing() {
    let s = MemorySessionStore::new();
    seed(&s);
    revoke(&s, "ZZ", None, 100);
    assert_eq!(s.record_count(), 0);
    assert_eq!(s.revoked_at_of(&Key::new("c0")), None);
}

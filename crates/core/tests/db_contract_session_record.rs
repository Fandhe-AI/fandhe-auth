//! 認証セッションの行の型の公開 API 試験（TASK-213 1/8。SESS-13・SECR-11）。

use fandhe_auth_core::db_contract::{
    PrincipalId, SessionHandle, SessionLineageId, SessionRecord, SessionValueHash,
};
use fandhe_auth_secret::SecretString;

fn hash_bytes() -> [u8; 32] {
    let mut b = [0u8; 32];
    for (i, x) in b.iter_mut().enumerate() {
        *x = 0xA0 + u8::try_from(i).unwrap();
    }
    b
}

fn record() -> SessionRecord {
    SessionRecord::at_login(
        SessionLineageId::new(vec![0xDE, 0xAD, 0xBE, 0xEF]).unwrap(),
        PrincipalId::new(vec![0xCA, 0xFE, 0xBA, 0xBE]).unwrap(),
        SessionValueHash::new(hash_bytes()),
        1_000,
        9_000,
    )
}

#[test]
fn at_login_sets_times_per_sess_13() {
    let r = record();
    assert_eq!(r.created_at_ms(), 1_000);
    assert_eq!(r.auth_time_ms(), Some(1_000));
    assert_eq!(r.last_active_at_ms(), 1_000);
    assert_eq!(r.expires_at_ms(), 9_000);
    assert_eq!(r.revoked_at_ms(), None);
}

#[test]
fn values_round_trip() {
    let r = record();
    assert_eq!(r.lineage().as_bytes(), [0xDE, 0xAD, 0xBE, 0xEF]);
    assert_eq!(r.principal().as_bytes(), [0xCA, 0xFE, 0xBA, 0xBE]);
    assert_eq!(r.value_hash().expose(), hash_bytes());
}

#[test]
fn empty_lineage_is_rejected() {
    assert!(SessionLineageId::new(vec![]).is_none());
}

// SESS-29: 識別子は既定で無く、付けた値がそのまま読める。空は作れず、Debug は値を出さない。
#[test]
fn handle_is_absent_by_default_and_round_trips() {
    assert!(record().handle().is_none());
    assert!(SessionHandle::new(SecretString::new(String::new())).is_none());
    let text = format!("h-{}", std::process::id());
    let handle = SessionHandle::new(SecretString::new(text.clone())).expect("non-empty");
    assert!(format!("{handle:?}{handle:#?}") == "SessionHandle(..)SessionHandle(..)");
    let r = record().with_handle(handle);
    assert!(r.handle().is_some_and(|h| h.secret().expose() == text));
    assert!(!format!("{r:?}").contains(&text), "record debug");
}

#[test]
fn debug_hides_values() {
    let r = record();
    let all = format!(
        "{r:?}{:?}{:?}{:?}",
        r.value_hash(),
        r.lineage(),
        r.principal()
    );
    for needle in [
        "a0a1a2", "A0A1A2", "deadbeef", "DEADBEEF", "cafebabe", "CAFEBABE", "oKGi", "3q2+7w",
        "yv66vg",
    ] {
        assert!(!all.contains(needle), "leaked {needle}");
    }
}

//! 認証セッションの行の型の公開 API 試験（TASK-213 1/8。SESS-13・SECR-11）。

use fandhe_auth_core::db_contract::{
    PrincipalId, PrincipalSessionSummary, SessionHandle, SessionLineageId, SessionRecord,
    SessionValueHash,
};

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
    assert!(SessionHandle::new(String::new()).is_none());
    let text = format!("h-{:0>19}A", std::process::id());
    let handle = SessionHandle::new(text.clone()).expect("canonical");
    assert!(format!("{handle:?}{handle:#?}") == "SessionHandle(..)SessionHandle(..)");
    let r = record().with_handle(handle);
    assert!(r.handle().is_some_and(|h| h.as_str() == text));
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

// SESS-29: 受けるのは 16 バイトの正準な base64url（22 文字）だけ。
#[test]
fn handle_accepts_only_the_generated_shape() {
    let ok = "A".repeat(22);
    assert!(SessionHandle::new(ok.clone()).is_some());
    for (name, bad) in [
        ("empty", String::new()),
        ("21 chars", "A".repeat(21)),
        ("23 chars", "A".repeat(23)),
        ("very long", "A".repeat(4096)),
        ("slash", format!("{}/A", "A".repeat(20))),
        ("plus", format!("{}+A", "A".repeat(20))),
        ("padding", format!("{}==", "A".repeat(20))),
        ("space", format!("{} A", "A".repeat(20))),
        ("non canonical tail", format!("{}B", "A".repeat(21))),
        ("non ascii", format!("{}\u{e9}", "A".repeat(20))),
    ] {
        assert!(SessionHandle::new(bad).is_none(), "{name}");
    }
}

// SESS-29: 一覧の行は識別子が既定で無く、付けても Debug に出ない。
#[test]
fn summary_handle_is_optional_and_hidden_in_debug() {
    let text = format!("s-{:0>19}A", std::process::id());
    let summary = PrincipalSessionSummary::new(1, Some(2), 3, 4, false);
    assert!(summary.handle().is_none());
    let summary = summary.with_handle(SessionHandle::new(text.clone()).expect("canonical"));
    assert!(summary.handle().is_some_and(|h| h.as_str() == text));
    let record = record().with_handle(SessionHandle::new(text.clone()).expect("canonical"));
    let shown = format!("{summary:?}{summary:#?}{record:?}{record:#?}");
    assert!(shown.contains("SessionHandle(..)"), "placeholder");
    assert!(!shown.contains(&text), "handle leaked");
}

//! 認証セッションの行の型の公開 API 試験（TASK-213 1/8。SESS-13・SECR-11）。

use fandhe_auth_core::db_contract::{
    PrincipalId, PrincipalSessionSummary, SessionHandle, SessionLineageId, SessionRecord,
    SessionRecordError, SessionValueHash,
};
use std::time::Duration;

const IDLE: Duration = Duration::from_secs(60 * 60);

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
        IDLE,
        1_000,
    )
    .unwrap()
}

/// 2 つの構築子に同じ時刻を渡した結果。
fn build_both(
    created: i64,
    expires: i64,
    now: i64,
) -> [Result<SessionRecord, SessionRecordError>; 2] {
    [
        SessionRecord::at_login,
        SessionRecord::at_login_without_active_auth,
    ]
    .map(|construct| {
        construct(
            SessionLineageId::new(vec![1]).unwrap(),
            PrincipalId::new(vec![2]).unwrap(),
            SessionValueHash::new(hash_bytes()),
            created,
            expires,
            IDLE,
            now,
        )
    })
}

/// 2 つの構築子に同じ無操作の期限を渡した結果。
fn build_both_idle(idle: Duration) -> [Result<SessionRecord, SessionRecordError>; 2] {
    [
        SessionRecord::at_login,
        SessionRecord::at_login_without_active_auth,
    ]
    .map(|construct| {
        construct(
            SessionLineageId::new(vec![1]).unwrap(),
            PrincipalId::new(vec![2]).unwrap(),
            SessionValueHash::new(hash_bytes()),
            1_000,
            9_000,
            idle,
            1_000,
        )
    })
}

// SESS-19: 長さは 1 ms 以上 1 時間以下で、1 ms 未満は切り捨てる。
#[test]
fn idle_timeout_boundaries_apply_to_both_constructors() {
    use SessionRecordError::{IdleTimeoutTooLong, IdleTimeoutTooShort};
    let nano = Duration::from_nanos(1);
    let milli = Duration::from_millis(1);
    let cases = [
        (Duration::ZERO, Err(IdleTimeoutTooShort)),
        (milli - nano, Err(IdleTimeoutTooShort)),
        (milli, Ok(1)),
        (milli + nano, Ok(1)),
        (IDLE, Ok(3_600_000)),
        (IDLE + nano, Err(IdleTimeoutTooLong)),
        (Duration::MAX, Err(IdleTimeoutTooLong)),
    ];
    for (idle, want) in cases {
        for got in build_both_idle(idle) {
            assert_eq!(got.map(|r| r.idle_timeout_ms()), want, "{idle:?}");
        }
    }
}

// SESS-18・HOST-17・D-2026-12-25-5・D-2026-12-26-1: 拒否と受理の境界。
#[test]
fn time_boundaries_apply_to_both_constructors() {
    use SessionRecordError::{CreatedInFuture, ExpiresNotAfterCreation, LifetimeTooLong};
    const T: i64 = 1_000_000;
    let cases: [(i64, i64, i64, Option<SessionRecordError>); 12] = [
        (T, T, T, Some(ExpiresNotAfterCreation)),
        (T, T - 1, T, Some(ExpiresNotAfterCreation)),
        (T, T + 1, T, None),
        (T, T + 86_399_999, T, None),
        (T, T + 86_400_000, T, None),
        (T, T + 86_400_001, T, Some(LifetimeTooLong)),
        (i64::MIN, i64::MAX, 0, Some(LifetimeTooLong)),
        (i64::MAX, i64::MIN, i64::MAX, Some(ExpiresNotAfterCreation)),
        (T, T + 1_000, T + 1, None),
        (T + 1, T + 1_000, T, Some(CreatedInFuture)),
        // 期限が過ぎた行は作れる（照会の側が拒否する）。
        (T, T + 1, T + 10, None),
        (T - 1, T + 1_000, T, None),
    ];
    for (created, expires, now, want) in cases {
        for got in build_both(created, expires, now) {
            assert_eq!(got.err(), want, "{created} {expires} {now}");
        }
    }
}

// SESS-13・IDLK-24: 通った行は渡した時刻のままで、auth_time の有無だけが違う。
#[test]
fn accepted_rows_keep_the_given_times() {
    let [with, without] = build_both(5, 7, 6).map(|r| r.unwrap());
    for row in [&with, &without] {
        assert_eq!((row.created_at_ms(), row.expires_at_ms()), (5, 7));
        assert_eq!(row.last_active_at_ms(), 5);
    }
    assert_eq!(with.auth_time_ms(), Some(5));
    assert_eq!(without.auth_time_ms(), None);
}

// SECR-23: 誤りの表示は固定の文字列で、値を載せない。
#[test]
fn record_error_shows_fixed_text() {
    for error in [
        SessionRecordError::CreatedInFuture,
        SessionRecordError::ExpiresNotAfterCreation,
        SessionRecordError::LifetimeTooLong,
        SessionRecordError::IdleTimeoutTooLong,
        SessionRecordError::IdleTimeoutTooShort,
    ] {
        let shown = format!("{error:?} {error}");
        assert!(!shown.chars().any(|c| c.is_ascii_digit()), "value shown");
    }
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

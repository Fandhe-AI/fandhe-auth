//! 発行・失効の門の試験（`AMTH-24`・`SESS-13`・`SESS-39`・`SESS-9`・`LIFE-29`）。〔モック〕の合格で `AMTH-24` を満たしたことにしない（`ACPT-7`）。

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use super::session_gate::{GateRefusal, SessionHolder, check_recent_auth, resolve_session};
use super::store_contract_tests::run;
use crate::db_contract::{AuthenticatedSession, PrincipalId, SessionScope, StoreError};
pub(super) use crate::reauth_gate::fake_tests::{FakeSessions, presented, principal};

assert_not_impl!(SessionHolder: Clone);
assert_not_impl!(SessionHolder: Default);
assert_not_impl!(SessionHolder: PartialEq);
assert_not_impl!(SessionHolder: core::fmt::Display);
assert_not_impl!(SessionHolder: Into<PrincipalId>);
assert_not_impl!(SessionHolder: Into<AuthenticatedSession>);

const NOW: i64 = 5_000;
const W: u64 = 1_000;

fn ms(n: u64) -> Option<Duration> {
    Some(Duration::from_millis(n))
}

fn holder(auth_time: i64) -> SessionHolder {
    let s = FakeSessions::ok(1, auth_time);
    run(resolve_session(&s, &presented(), NOW)).unwrap()
}

#[test]
fn amth24_resolve_session_returns_the_session_principal() {
    let s = FakeSessions::ok(7, NOW);
    let h = run(resolve_session(&s, &presented(), NOW)).unwrap();
    assert_eq!(h.principal(), &principal(7));
    assert_eq!(format!("{h:?}"), "SessionHolder(..)");
    assert_eq!(s.used.load(Ordering::SeqCst), 2);
    assert_eq!(s.unused.load(Ordering::SeqCst), 0);
}

#[test]
fn amth24_resolve_session_refuses_each_unusable_session() {
    type Case = (
        &'static str,
        Result<Option<PrincipalId>, StoreError>,
        Result<Option<(Option<i64>, Option<SessionScope>)>, StoreError>,
    );
    let std = Some((Some(NOW), Some(SessionScope::Standard)));
    let cases: [Case; 7] = [
        ("no session", Ok(None), Ok(std)),
        ("auth unknown", Err(StoreError::Unknown), Ok(std)),
        ("auth retryable", Err(StoreError::Retryable), Ok(std)),
        ("info none", Ok(Some(principal(1))), Ok(None)),
        (
            "info unknown",
            Ok(Some(principal(1))),
            Err(StoreError::Unknown),
        ),
        // LIFE-29・AUDB-49: スコープが未保存・復旧セッションは通常のセッションとして扱わない。
        (
            "scope unsaved",
            Ok(Some(principal(1))),
            Ok(Some((Some(NOW), None))),
        ),
        (
            "recovery",
            Ok(Some(principal(1))),
            Ok(Some((
                Some(NOW),
                Some(SessionScope::RecoveryPasskeyRegistration),
            ))),
        ),
    ];
    for (name, auth, info) in cases {
        let s = FakeSessions {
            auth,
            info,
            later_info: None,
            info_reads: AtomicUsize::new(0),
            used: AtomicUsize::new(0),
            unused: AtomicUsize::new(0),
        };
        let r = run(resolve_session(&s, &presented(), NOW));
        assert!(r.is_err(), "{name}");
        assert_eq!(s.unused.load(Ordering::SeqCst), 0, "{name}");
    }
}

#[test]
fn sess13_recent_auth_boundary_is_strict() {
    let w = i64::try_from(W).unwrap();
    // 経過 0 と W-1 は通り、W と W+1 は拒否する。
    assert!(check_recent_auth(&holder(NOW), NOW, ms(W)).is_ok());
    assert!(check_recent_auth(&holder(NOW - (w - 1)), NOW, ms(W)).is_ok());
    for elapsed in [w, w + 1] {
        assert!(matches!(
            check_recent_auth(&holder(NOW - elapsed), NOW, ms(W)),
            Err(GateRefusal::ReauthRequired)
        ));
    }
}

#[test]
fn sess13_recent_auth_refuses_future_and_overflow() {
    assert!(matches!(
        check_recent_auth(&holder(NOW + 1), NOW, ms(W)),
        Err(GateRefusal::ReauthRequired)
    ));
    assert!(matches!(
        check_recent_auth(&holder(i64::MIN), 1, ms(W)),
        Err(GateRefusal::ReauthRequired)
    ));
}

#[test]
fn sess39_unusable_window_is_refused() {
    for w in [None, ms(0), Some(Duration::MAX)] {
        assert!(matches!(
            check_recent_auth(&holder(NOW), NOW, w),
            Err(GateRefusal::WindowInvalid)
        ));
    }
}

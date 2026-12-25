//! 鮮度の関門の試験（`SESS-38`・`SESS-13`・`IDLK-24`・`LIFE-29`・`AUDB-49`）。〔モック〕の合格で行を満たしたことにしない（`ACPT-7`）。

use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use super::fake_tests::{FakeInfo, FakeSessions, presented, principal};
use super::{ReauthGateRefusal, require_fresh};
use crate::db_contract::{SessionScope, StoreError};

const NOW: i64 = 5_000;
const W: i64 = 1_000;

fn run<T>(f: impl Future<Output = T>) -> T {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

fn window() -> Option<Duration> {
    Some(Duration::from_millis(W.unsigned_abs()))
}

fn standard(auth_time: Option<i64>) -> FakeInfo {
    Ok(Some((auth_time, Some(SessionScope::Standard))))
}

fn sessions(info: FakeInfo) -> FakeSessions {
    FakeSessions {
        info,
        ..FakeSessions::ok(1, NOW)
    }
}

/// 関門を通した結果。通れば本人を確かめ、どの場合も使わない操作を呼んでいないことを確かめる。
fn judge(s: &FakeSessions, now: i64, window: Option<Duration>) -> Result<(), ReauthGateRefusal> {
    let out = run(require_fresh(s, &presented(), now, window));
    assert_eq!(s.unused.load(Ordering::SeqCst), 0);
    out.map(|h| assert_eq!(h.principal(), &principal(1)))
}

#[test]
fn sess38_passes_only_inside_the_window() {
    for elapsed in [0, W - 1] {
        let s = sessions(standard(Some(NOW - elapsed)));
        assert!(judge(&s, NOW, window()).is_ok(), "{elapsed}");
    }
    for auth_time in [NOW - W, NOW - W - 1, NOW + 1] {
        let s = sessions(standard(Some(auth_time)));
        assert!(
            matches!(
                judge(&s, NOW, window()),
                Err(ReauthGateRefusal::ReauthRequired)
            ),
            "{auth_time}"
        );
    }
    let s = sessions(standard(Some(i64::MIN)));
    assert!(matches!(
        judge(&s, 1, window()),
        Err(ReauthGateRefusal::ReauthRequired)
    ));
}

// IDLK-24: 起点が無ければ、時刻が 0 や負でも、表せる最大の窓でも通さない。
#[test]
fn idlk24_a_session_without_an_origin_never_passes() {
    let longest = Some(Duration::from_millis(i64::MAX.unsigned_abs()));
    for now in [i64::MIN, -1, 0, NOW, i64::MAX] {
        for w in [window(), longest] {
            let s = sessions(standard(None));
            assert!(
                matches!(judge(&s, now, w), Err(ReauthGateRefusal::ReauthRequired)),
                "{now}"
            );
        }
    }
}

#[test]
fn sess39_unusable_window_is_refused_with_or_without_an_origin() {
    for w in [None, Some(Duration::ZERO), Some(Duration::MAX)] {
        for auth_time in [None, Some(NOW)] {
            let s = sessions(standard(auth_time));
            assert!(matches!(
                judge(&s, NOW, w),
                Err(ReauthGateRefusal::WindowInvalid)
            ));
        }
    }
}

// LIFE-29・AUDB-49: 復旧とスコープ未保存は、起点の有無より先に「セッションが無効」。
#[test]
fn life29_restricted_sessions_are_invalid_with_or_without_an_origin() {
    for scope in [None, Some(SessionScope::RecoveryPasskeyRegistration)] {
        for auth_time in [None, Some(NOW)] {
            let s = sessions(Ok(Some((auth_time, scope))));
            assert!(matches!(
                judge(&s, NOW, window()),
                Err(ReauthGateRefusal::SessionInvalid)
            ));
        }
    }
}

#[test]
fn audb28_missing_session_and_store_failure_are_refused() {
    let none = FakeSessions {
        auth: Ok(None),
        used: AtomicUsize::new(0),
        ..FakeSessions::ok(1, NOW)
    };
    for s in [none, sessions(Ok(None))] {
        assert!(matches!(
            judge(&s, NOW, window()),
            Err(ReauthGateRefusal::SessionInvalid)
        ));
    }
    let failing = FakeSessions {
        auth: Err(StoreError::Unknown),
        ..FakeSessions::ok(1, NOW)
    };
    for s in [failing, sessions(Err(StoreError::Unknown))] {
        assert!(matches!(
            judge(&s, NOW, window()),
            Err(ReauthGateRefusal::SessionStore(StoreError::Unknown))
        ));
    }
}

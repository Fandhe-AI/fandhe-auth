//! 鮮度の関門の試験（`SESS-38`・`SESS-13`・`IDLK-24`・`LIFE-29`・`AUDB-49`）。〔モック〕の合格で行を満たしたことにしない（`ACPT-7`）。

use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use super::fake_tests::{FakeInfo, FakeSessions, presented, principal};
use super::rejection::ReauthGateRejection;
use super::{ReauthGateRefusal, require_fresh};
use crate::auth_config::DEFAULT_REAUTH_WINDOW;
use crate::db_contract::{Rejection, SessionScope, StoreError};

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
fn sess38_the_acting_session_is_the_one_that_was_looked_up() {
    let s = sessions(standard(Some(NOW)));
    let holder = run(require_fresh(&s, &presented(), NOW + 1, window())).expect("fresh");
    let acting = holder.into_acting_session();
    assert_eq!(acting.principal(), &principal(1));
    assert_eq!(acting.session().expose(), "tst-id");
    assert_eq!(acting.at_ms(), NOW + 1);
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

// IDLK-24: 起点が無ければ、時刻が 0 や負でも、受け付ける最大の窓でも通さない。
#[test]
fn idlk24_a_session_without_an_origin_never_passes() {
    let longest = Some(DEFAULT_REAUTH_WINDOW);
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
    let over = DEFAULT_REAUTH_WINDOW + Duration::from_nanos(1);
    for w in [None, Some(Duration::ZERO), Some(over), Some(Duration::MAX)] {
        for auth_time in [None, Some(NOW)] {
            let s = sessions(standard(auth_time));
            assert!(matches!(
                judge(&s, NOW, w),
                Err(ReauthGateRefusal::WindowInvalid)
            ));
        }
    }
}

fn recovery(auth_time: Option<i64>) -> FakeInfo {
    Ok(Some((
        auth_time,
        Some(SessionScope::RecoveryPasskeyRegistration),
    )))
}

// LIFE-29・AUDB-49: スコープ未保存は、起点の有無より先に「セッションが無効」。
#[test]
fn life29_unscoped_sessions_are_invalid_with_or_without_an_origin() {
    for auth_time in [None, Some(NOW)] {
        let s = sessions(Ok(Some((auth_time, None))));
        assert!(matches!(
            judge(&s, NOW, window()),
            Err(ReauthGateRefusal::SessionInvalid)
        ));
    }
}

// LIFE-29・SESS-45: 復旧セッションは、起点・窓の内外・窓の設定の不正によらず 403 の同じ種類。
#[test]
fn life29_recovery_sessions_are_refused_with_403_whatever_the_freshness() {
    let over = DEFAULT_REAUTH_WINDOW + Duration::from_nanos(1);
    let origins = [
        None,
        Some(NOW),
        Some(NOW - W + 1),
        Some(NOW - W),
        Some(NOW + 1),
    ];
    for auth_time in origins {
        for w in [window(), None, Some(Duration::ZERO), Some(over)] {
            let s = sessions(recovery(auth_time));
            assert!(matches!(
                judge(&s, NOW, w),
                Err(ReauthGateRefusal::RecoverySession)
            ));
            let out = outward(&s, NOW, w);
            let ReauthGateRejection::RecoverySession(e) = out else {
                panic!("recovery kind expected: {auth_time:?} {w:?}");
            };
            assert_eq!(e.status(), 403);
            assert_eq!(dedicated(out), None);
        }
    }
}

// SECR-23・AAUD-42: 出力は固定の文字列。
#[test]
fn life29_the_recovery_refusal_prints_fixed_text() {
    let s = sessions(recovery(Some(NOW)));
    let ReauthGateRejection::RecoverySession(e) = outward(&s, NOW, window()) else {
        panic!("recovery kind expected");
    };
    assert_eq!(
        e.to_string(),
        "a recovery session cannot perform this operation"
    );
    assert_eq!(format!("{e:?}"), "RecoverySessionRefused");
    assert!(std::error::Error::source(&e).is_none());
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

/// 拒否された関門の外向きの種類。
fn outward(s: &FakeSessions, now: i64, window: Option<Duration>) -> ReauthGateRejection {
    judge(s, now, window).expect_err("refused").fold()
}

/// 専用のエラーが持つ状態コードとコード。他の種類は持たない。
fn dedicated(rejection: ReauthGateRejection) -> Option<(u16, &'static str)> {
    match rejection {
        ReauthGateRejection::ReauthRequired(e) => Some((e.status(), e.code())),
        ReauthGateRejection::RecoverySession(_)
        | ReauthGateRejection::SessionInvalid
        | ReauthGateRejection::Unavailable => None,
    }
}

// SESS-45: 窓切れ・起点が未来・起点なしは専用のエラー。値は PoC の仮の値（TASK-34）。
#[test]
fn sess45_stale_authentication_gets_the_dedicated_error() {
    for auth_time in [Some(NOW - W), Some(NOW - W - 1), Some(NOW + 1), None] {
        let s = sessions(standard(auth_time));
        assert_eq!(
            dedicated(outward(&s, NOW, window())),
            Some((403, "reauth_required")),
            "{auth_time:?}"
        );
        assert_eq!(s.used.load(Ordering::SeqCst), 2);
    }
}

// SESS-45・LIFE-29: 再認証で直らない拒否は、状態コードが同じでも専用のコードを持たない。
#[test]
fn sess45_other_refusals_never_get_the_dedicated_error() {
    let unknown = FakeSessions {
        auth: Ok(None),
        ..FakeSessions::ok(1, NOW)
    };
    let mut invalid = vec![unknown, sessions(Ok(None))];
    for auth_time in [None, Some(NOW)] {
        invalid.push(sessions(Ok(Some((auth_time, None)))));
    }
    for s in invalid {
        let out = outward(&s, NOW, window());
        assert_eq!(out, ReauthGateRejection::SessionInvalid);
        assert_eq!(dedicated(out), None);
    }

    let failing = FakeSessions {
        auth: Err(StoreError::Unknown),
        ..FakeSessions::ok(1, NOW)
    };
    for s in [failing, sessions(Err(StoreError::Unknown))] {
        let out = outward(&s, NOW, window());
        assert_eq!(out, ReauthGateRejection::Unavailable);
        assert_eq!(dedicated(out), None);
    }
    let over = DEFAULT_REAUTH_WINDOW + Duration::from_nanos(1);
    for w in [None, Some(Duration::ZERO), Some(over), Some(Duration::MAX)] {
        let s = sessions(standard(Some(NOW)));
        let out = outward(&s, NOW, w);
        assert_eq!(out, ReauthGateRejection::Unavailable);
        assert_eq!(dedicated(out), None);
    }
}

// SECR-23・AAUD-42: 出力は固定の文字列で、本人の ID・時刻・窓を含まない。
#[test]
fn sess45_the_dedicated_error_prints_fixed_text() {
    let s = sessions(standard(None));
    let ReauthGateRejection::ReauthRequired(e) = outward(&s, NOW, window()) else {
        panic!("dedicated error expected");
    };
    assert_eq!(e.to_string(), "reauthentication required");
    assert_eq!(format!("{e:?}"), "ReauthRequired");
    assert!(std::error::Error::source(&e).is_none());
}

// SESS-38・SESS-45・THRT-25: 条件つきの書き込みの誤りは、使用済みの拒否だけを「セッションが無効」へ写す。
#[test]
fn sess38_only_one_write_rejection_means_an_invalid_session() {
    let rejections = [
        Rejection::AlreadyRegistered,
        Rejection::AlreadyConsumed,
        Rejection::Expired,
        Rejection::Reused,
        Rejection::CapacityReached,
        Rejection::AlreadyLinked,
        Rejection::LastLoginMethod,
        Rejection::Collision,
        Rejection::ActorNotAccepted,
        Rejection::DifferentLedger,
        Rejection::UnregisteredLedger,
        Rejection::LedgerRecordRequired,
        Rejection::StateMismatch,
    ];
    for rejection in rejections {
        let got = ReauthGateRejection::of_acting_write(StoreError::Rejected(rejection));
        let want = (rejection == Rejection::AlreadyConsumed)
            .then_some(ReauthGateRejection::SessionInvalid);
        assert!(got == want, "{rejection:?}: {got:?}");
    }
    for error in [StoreError::Retryable, StoreError::Unknown] {
        assert!(ReauthGateRejection::of_acting_write(error).is_none());
    }
}

//! 再認証の結果の検査の試験（`PLG-39`）。数値は要件の値ではない。

use std::time::Duration;

use super::FlowPurpose;
use super::reauth_check::{
    StepUpNotSatisfied as N, StepUpSatisfied, VerifiedAuthTime, check_step_up_result,
};
use crate::external_assertion::EvidenceKind;

const REQ: i64 = 1_000_000;
const NOW: i64 = 1_030_000;
const WIN: Duration = Duration::from_secs(60);

fn t(at: i64) -> Option<VerifiedAuthTime> {
    Some(VerifiedAuthTime::for_test(at))
}

fn run(
    kind: EvidenceKind,
    at: Option<i64>,
    req: i64,
    now: i64,
    win: Option<Duration>,
) -> Result<StepUpSatisfied, N> {
    check_step_up_result(FlowPurpose::StepUp, kind, at.and_then(t), req, now, win)
}

#[test]
fn plg_39_only_fresh_oidc_and_saml_satisfy() {
    let mut ok = 0;
    for kind in [EvidenceKind::Oidc, EvidenceKind::OAuth, EvidenceKind::Saml] {
        // (1) 再認証して時刻を返す
        // (2) 時刻なし (3) 古い値 (4) 無視（時刻なし・要求より前）
        let cases = [
            Some(REQ + 5_000),
            None,
            Some(NOW - 10_000_000),
            Some(REQ - 1),
        ];
        for (i, at) in cases.into_iter().enumerate() {
            let r = run(kind, at, REQ, NOW, Some(WIN));
            if r.is_ok() {
                ok += 1;
                assert_eq!(i, 0);
                assert_ne!(kind, EvidenceKind::OAuth);
            }
        }
    }
    assert_eq!(ok, 2);
}

#[test]
fn plg_39_oauth_is_unknown_even_with_time() {
    assert_eq!(
        run(EvidenceKind::OAuth, Some(REQ + 1), REQ, NOW, Some(WIN)).unwrap_err(),
        N::MethodWithoutSignedTime
    );
}

#[test]
fn plg_39_non_step_up_purposes_never_satisfy() {
    for p in [FlowPurpose::Login, FlowPurpose::Link] {
        let r = check_step_up_result(p, EvidenceKind::Oidc, t(REQ + 1), REQ, NOW, Some(WIN));
        assert_eq!(r.unwrap_err(), N::NotStepUp);
    }
}

#[test]
fn plg_39_boundaries() {
    let k = EvidenceKind::Oidc;
    assert!(run(k, Some(REQ), REQ, NOW, Some(WIN)).is_ok());
    assert!(run(k, Some(NOW), REQ, NOW, Some(WIN)).is_ok());
    assert_eq!(
        run(k, Some(NOW + 1), REQ, NOW, Some(WIN)).unwrap_err(),
        N::InFuture
    );
    assert_eq!(
        run(k, Some(REQ - 1), REQ, NOW, Some(WIN)).unwrap_err(),
        N::BeforeRequest
    );
    let w = 60_000;
    assert_eq!(
        run(k, Some(1_000_000), REQ, 1_000_000 + w, Some(WIN)).unwrap_err(),
        N::OutsideWindow
    );
    assert!(run(k, Some(1_000_000), REQ, 1_000_000 + w - 1, Some(WIN)).is_ok());
}

#[test]
fn plg_39_window_validation() {
    let k = EvidenceKind::Oidc;
    assert_eq!(
        run(k, Some(REQ), REQ, NOW, None).unwrap_err(),
        N::WindowUnset
    );
    for w in [Duration::ZERO, Duration::from_micros(999), Duration::MAX] {
        assert_eq!(
            run(k, Some(REQ), REQ, NOW, Some(w)).unwrap_err(),
            N::WindowInvalid
        );
    }
}

#[test]
fn plg_39_overflow_is_rejected_without_panic() {
    let r = run(
        EvidenceKind::Oidc,
        Some(i64::MIN),
        i64::MIN,
        i64::MAX,
        Some(WIN),
    );
    assert_eq!(r.unwrap_err(), N::Overflow);
}

#[test]
fn plg_39_result_carries_the_new_time() {
    let k = EvidenceKind::Saml;
    let a = run(k, Some(REQ + 1_000), REQ, NOW, Some(WIN)).unwrap();
    let b = run(k, Some(REQ + 2_000), REQ, NOW, Some(WIN)).unwrap();
    assert_eq!(a.auth_time_ms(), REQ + 1_000);
    assert_eq!(b.auth_time_ms(), REQ + 2_000);
}

#[test]
fn plg_39_grid_matches_formula_and_is_deterministic() {
    let win_ms = 60_000i64;
    let mut oks = 0;
    for req in (-3..=3).map(|x| x * 40_000) {
        for now in (-3..=3).map(|x| x * 40_000) {
            for at in (-6..=6).map(|x| x * 20_000) {
                let r = run(EvidenceKind::Oidc, Some(at), req, now, Some(WIN));
                let expect = at <= now && at >= req && now - at < win_ms;
                assert_eq!(r.is_ok(), expect, "req={req} now={now} at={at}");
                assert_eq!(r, run(EvidenceKind::Oidc, Some(at), req, now, Some(WIN)));
                oks += usize::from(expect);
            }
        }
    }
    assert!(oks > 0);
}

macro_rules! assert_not_impl {
    ($t:ty: $($bound:tt)+) => {
        const _: fn() = || {
            trait AmbiguousIfImpl<A> {
                fn some_item() {}
            }
            impl<T: ?Sized> AmbiguousIfImpl<()> for T {}
            impl<T: ?Sized + $($bound)+> AmbiguousIfImpl<u8> for T {}
            let _ = <$t as AmbiguousIfImpl<_>>::some_item;
        };
    };
}
assert_not_impl!(StepUpSatisfied: Default);
assert_not_impl!(VerifiedAuthTime: Default);
// 生の数値や照合前の観測値からは作れない。
assert_not_impl!(VerifiedAuthTime: From<i64>);
assert_not_impl!(
    VerifiedAuthTime: From<crate::external_assertion::verified_evidence::EvidenceAuthTime>
);

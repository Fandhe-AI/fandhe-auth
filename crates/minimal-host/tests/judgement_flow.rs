//! 最小の組込み先と代替だけで、本体の公開の判定を続けて流す試験（`LIB-5`・`LIB-7`）。結果は〔仮想〕〔モック〕で、確定に数えない（`ACPT-7`）。
//!
//! 通せない範囲（満たしたと読まない）:
//! - 本体の外部ログインの開始から完了（入口が非公開）。模擬の完了から本人への対応付けは試験の固定値。
//! - `AuthEventSink`（`AuthEvent` を core の外で作れない）と `Clock` の trait（非公開。時刻は期限の境界だけ）。
//! - 認証セッションの保存先の失敗の注入（`MemoryStore` に口が無い）。保存先の失敗は保留の保存先だけで確かめる。

mod flow;
#[allow(dead_code)]
mod support;

use fandhe_auth_core::attempt_gate::AttemptDecision;
use fandhe_auth_core::db_contract::{Rejection, StoreError};
use fandhe_auth_core::screen_access::AccessDecision;
use fandhe_auth_minimal_host::HostError;
use flow::{
    FailingPending, FixedGate, Method, Setup, Stop, flow, flow_with_gate, pending_step,
    port_failure_cases, session_count,
};
use support::{EXP, FAR, NOW};

#[test]
fn lib5_flow_passes_with_all_substitutes() {
    for method in [Method::Oidc, Method::OAuth] {
        let host = Setup {
            method,
            ..Setup::normal()
        }
        .started();
        let trace = flow(&host, EXP).unwrap();
        assert_eq!(trace.before_revoke, AccessDecision::Render, "{method:?}");
        assert_eq!(
            trace.after_revoke,
            AccessDecision::RedirectToLogin,
            "{method:?}"
        );
        assert_eq!(session_count(&host), 0, "{method:?}");
    }
}

#[test]
fn host26_denied_attempt_stops_at_the_invite_step() {
    let host = Setup::normal().started();
    let deny = FixedGate(AttemptDecision::Deny);
    assert_eq!(flow_with_gate(&host, &deny, EXP), Err(Stop::Invite));
    assert_eq!(session_count(&host), 0);
}

#[test]
fn lib5_flow_starts_only_while_accepting() {
    let mut host = Setup::normal().built();
    assert_eq!(flow(&host, EXP), Err(Stop::Accept(HostError::NotStarted)));
    assert_eq!(session_count(&host), 0);
    host.start().unwrap();
    host.stop().unwrap();
    assert_eq!(flow(&host, EXP), Err(Stop::Accept(HostError::Stopped)));
    assert_eq!(session_count(&host), 0);
}

#[test]
fn lib7_each_port_failure_stops_the_flow() {
    let normal = Setup::normal();
    for (setup, expected) in port_failure_cases() {
        assert!(flow(&normal.started(), EXP).is_ok(), "control: {setup:?}");
        let host = setup.started();
        assert_eq!(flow(&host, EXP), Err(expected), "{setup:?}");
        assert_eq!(session_count(&host), 0, "{setup:?}");
    }
}

#[test]
fn lib7_audb16_clock_boundary_decides_the_flow() {
    // 保留の期限は `EXP` で固定し、招待の期限だけを先へずらして、止まる段を分ける。
    for (invite_expires_at_ms, expired) in [(EXP, Stop::Invite), (FAR, Stop::PendingInvalid)] {
        for (now_ms, expected) in [
            (EXP - 1, None),
            (EXP, Some(expired.clone())),
            (EXP + 1, Some(expired.clone())),
        ] {
            let host = Setup {
                now_ms,
                ..Setup::normal()
            }
            .started();
            let stopped = flow(&host, invite_expires_at_ms).err();
            assert_eq!(stopped, expected, "{invite_expires_at_ms} {now_ms}");
            assert_eq!(session_count(&host), 0, "{invite_expires_at_ms} {now_ms}");
        }
    }
}

#[test]
fn lib7_storage_failure_is_not_shown_as_valid() {
    let host = Setup::normal().started();
    assert_eq!(pending_step(host.store(), NOW), Ok(()));
    for (error, expected) in [
        (StoreError::Retryable, Stop::PendingUnavailable),
        (StoreError::Unknown, Stop::PendingUnavailable),
        (
            StoreError::Rejected(Rejection::Expired),
            Stop::PendingInvalid,
        ),
    ] {
        let all = FailingPending {
            hold: Err(error),
            error,
        };
        assert_eq!(
            pending_step(&all, NOW),
            Err(Stop::PendingHold(error)),
            "{error:?}"
        );
        // 保存だけ通し、読み返しの失敗が `Shown` にならないことを見る。
        let find = FailingPending {
            hold: Ok(()),
            error,
        };
        assert_eq!(pending_step(&find, NOW), Err(expected), "{error:?}");
    }
}

#[test]
fn lib7_dpol3_same_clock_and_seed_reproduce_the_trace() {
    let trace = |seed| {
        let setup = Setup {
            seed,
            ..Setup::normal()
        };
        flow(&setup.started(), EXP).unwrap()
    };
    assert_eq!(trace(1), trace(1));
    assert!(trace(1).value_hash != trace(9).value_hash, "same hash");
}

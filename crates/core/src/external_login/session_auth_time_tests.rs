//! `session_auth_time` の試験（TASK-733 6/8）。試験の合格は `PLG-17`・`CLM-19` の確定を表さない（`ACPT-7`）。

use super::ConnectionId;
use super::session_acr::AcrUndecided;
use super::session_auth_time::{SessionAuthTime, SessionEstablishedAt, decide_session_auth_time};
use crate::access_claims::ClaimsBuildError;
use crate::db_contract::{
    PrincipalId, SessionAuthentication, SessionLineageId, SessionOrigin, SessionRecord,
    SessionScope, SessionValueHash,
};
use crate::ports::Clock;
use crate::ports::fixed::FixedClock;

const ESTABLISHED_MS: i64 = 1_700_000_000_000;
const LATER_MS: i64 = ESTABLISHED_MS + 30 * 60 * 1_000;

const SCOPES: [SessionScope; 2] = [
    SessionScope::Standard,
    SessionScope::RecoveryPasskeyRegistration,
];

fn external(id: &str) -> SessionOrigin {
    SessionOrigin::ExternalLogin(ConnectionId::new(id).expect("接続 ID"))
}

fn record(clock: &dyn Clock, active: bool) -> SessionRecord {
    let lineage = SessionLineageId::new(vec![1]).expect("系譜 ID");
    let principal = PrincipalId::new(vec![2]).expect("本人 ID");
    let hash = SessionValueHash::new([0; 32]);
    let now = clock.now();
    let expires = now + 3_600_000;
    if active {
        SessionRecord::at_login(lineage, principal, hash, now, expires)
    } else {
        SessionRecord::at_login_without_active_auth(lineage, principal, hash, now, expires)
    }
}

fn decide(
    origin: &SessionOrigin,
    record: &SessionRecord,
    auth_time_ms: Option<i64>,
    scope: Option<SessionScope>,
) -> Result<SessionAuthTime, AcrUndecided> {
    decide_session_auth_time(
        origin,
        &SessionAuthentication::new(auth_time_ms, scope),
        SessionEstablishedAt::of_record(record),
    )
}

#[test]
fn plg_17_external_login_uses_establishment_time() {
    let row = record(&FixedClock::new(ESTABLISHED_MS), false);
    let got = decide(
        &external("conn-a"),
        &row,
        row.auth_time_ms(),
        Some(SessionScope::Standard),
    );
    assert_eq!(got, Ok(SessionAuthTime::Establishment(ESTABLISHED_MS)));
}

#[test]
fn plg_17_later_clock_does_not_move_auth_time() {
    let row = record(&FixedClock::new(ESTABLISHED_MS), false);
    let later = FixedClock::new(LATER_MS);
    let got = decide(
        &external("conn-a"),
        &row,
        row.auth_time_ms(),
        Some(SessionScope::Standard),
    );
    assert_eq!(got, Ok(SessionAuthTime::Establishment(ESTABLISHED_MS)));
    assert_ne!(got, Ok(SessionAuthTime::Establishment(later.now())));
}

#[test]
fn sess_13_login_auth_time_equals_establishment() {
    let row = record(&FixedClock::new(ESTABLISHED_MS), true);
    let got = decide(
        &SessionOrigin::OtherMethod,
        &row,
        row.auth_time_ms(),
        Some(SessionScope::Standard),
    );
    assert_eq!(
        got,
        Ok(SessionAuthTime::ActiveAuthentication(row.created_at_ms()))
    );
}

#[test]
fn clm_19_reauthentication_time_wins_over_establishment() {
    let row = record(&FixedClock::new(ESTABLISHED_MS), false);
    for origin in [external("conn-a"), SessionOrigin::OtherMethod] {
        for scope in SCOPES {
            let got = decide(&origin, &row, Some(LATER_MS), Some(scope));
            assert_eq!(got, Ok(SessionAuthTime::ActiveAuthentication(LATER_MS)));
        }
    }
}

#[test]
fn plg_17_missing_scope_or_auth_is_undecided() {
    let row = record(&FixedClock::new(ESTABLISHED_MS), false);
    for origin in [external("conn-a"), SessionOrigin::OtherMethod] {
        for at in [None, Some(LATER_MS)] {
            let got = decide(&origin, &row, at, None);
            assert_eq!(got, Err(AcrUndecided::ScopeMissing));
        }
    }
    let recovery = Some(SessionScope::RecoveryPasskeyRegistration);
    let got = decide(&external("conn-a"), &row, None, recovery);
    assert_eq!(got, Err(AcrUndecided::NoActiveAuthentication));
    for scope in SCOPES {
        let got = decide(&SessionOrigin::OtherMethod, &row, None, Some(scope));
        assert_eq!(got, Err(AcrUndecided::NoActiveAuthentication));
    }
}

#[test]
fn idlk_24_decision_leaves_no_active_authentication() {
    let row = record(&FixedClock::new(ESTABLISHED_MS), false);
    let got = decide(
        &external("conn-a"),
        &row,
        row.auth_time_ms(),
        Some(SessionScope::Standard),
    );
    assert!(got.is_ok());
    assert_eq!(row.auth_time_ms(), None);
}

#[test]
fn plg_17_connection_id_does_not_change_result() {
    let row = record(&FixedClock::new(ESTABLISHED_MS), false);
    for id in ["conn-a", "0", "auth_time"] {
        let got = decide(&external(id), &row, None, Some(SessionScope::Standard));
        assert_eq!(got, Ok(SessionAuthTime::Establishment(ESTABLISHED_MS)));
    }
}

/// 引数はセッションの型だけで、外部の値（IdP の時刻・Assertion・素の整数）を受けない。
#[test]
fn plg_17_signature_takes_no_external_value() {
    let _: fn(
        &SessionOrigin,
        &SessionAuthentication,
        SessionEstablishedAt,
    ) -> Result<SessionAuthTime, AcrUndecided> = decide_session_auth_time;
    let _: fn(&SessionRecord) -> SessionEstablishedAt = SessionEstablishedAt::of_record;
}

#[test]
fn clm_19_claim_value_truncates_to_seconds() {
    for (ms, secs) in [
        (0, 0),
        (999, 0),
        (1_000, 1),
        (1_999, 1),
        (i64::MAX, 9_223_372_036_854_775),
    ] {
        for value in [
            SessionAuthTime::ActiveAuthentication(ms),
            SessionAuthTime::Establishment(ms),
        ] {
            assert_eq!(value.claim_value(), Ok(secs), "{ms}");
        }
    }
}

#[test]
fn clm_19_claim_value_rejects_negative_time() {
    for ms in [-1, -999, -1_000, i64::MIN] {
        for value in [
            SessionAuthTime::ActiveAuthentication(ms),
            SessionAuthTime::Establishment(ms),
        ] {
            assert_eq!(value.claim_value(), Err(ClaimsBuildError), "{ms}");
        }
    }
}

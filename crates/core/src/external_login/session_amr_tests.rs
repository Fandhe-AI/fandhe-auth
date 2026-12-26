//! `session_amr` の試験（TASK-733 5/8）。試験の合格は `PLG-17`・`CLM-23` の確定を表さない（`ACPT-7`）。

use super::ConnectionId;
use super::session_acr::{AcrUndecided, SessionAcr, decide_session_acr};
use super::session_amr::{SessionAmr, decide_session_amr};
use crate::db_contract::{SessionAuthentication, SessionOrigin, SessionScope};

const SCOPES: [Option<SessionScope>; 3] = [
    None,
    Some(SessionScope::Standard),
    Some(SessionScope::RecoveryPasskeyRegistration),
];

const AUTH_TIMES: [Option<i64>; 2] = [None, Some(1_000)];

fn external(id: &str) -> SessionOrigin {
    SessionOrigin::ExternalLogin(ConnectionId::new(id).expect("接続 ID"))
}

fn decide(
    origin: &SessionOrigin,
    auth_time_ms: Option<i64>,
    scope: Option<SessionScope>,
) -> Result<SessionAmr, AcrUndecided> {
    decide_session_amr(origin, &SessionAuthentication::new(auth_time_ms, scope))
}

fn claim_values(auth_time_ms: Option<i64>, scope: SessionScope) -> Option<&'static [&'static str]> {
    decide(&SessionOrigin::OtherMethod, auth_time_ms, Some(scope))
        .expect("決められる")
        .claim_values()
}

#[test]
fn clm_23_passkey_session_gets_pop_mfa() {
    let got = claim_values(Some(1_000), SessionScope::Standard);
    assert_eq!(got, Some(["pop", "mfa"].as_slice()));
}

#[test]
fn clm_23_recovery_session_omits_amr() {
    let got = claim_values(None, SessionScope::RecoveryPasskeyRegistration);
    assert_eq!(got, None);
}

#[test]
fn clm_37_recovery_after_reauth_still_omits_amr() {
    let got = claim_values(Some(2_000), SessionScope::RecoveryPasskeyRegistration);
    assert_eq!(got, None);
}

/// 認証時刻ありの通常のスコープ（passkey の再認証の後の形）も含む。
#[test]
fn plg_17_external_login_is_undecided() {
    for scope in SCOPES {
        for at in AUTH_TIMES {
            let got = decide(&external("conn-a"), at, scope);
            assert_eq!(got, Err(AcrUndecided::ExternalLogin));
        }
    }
}

#[test]
fn plg_17_connection_id_does_not_change_result() {
    for id in ["mfa", "pop", r#"["pop","mfa"]"#] {
        let got = decide(&external(id), Some(1_000), Some(SessionScope::Standard));
        assert_eq!(got, Err(AcrUndecided::ExternalLogin));
        assert!(!format!("{got:?}").contains(id));
    }
}

#[test]
fn plg_17_missing_scope_or_auth_is_undecided() {
    for at in AUTH_TIMES {
        let got = decide(&SessionOrigin::OtherMethod, at, None);
        assert_eq!(got, Err(AcrUndecided::ScopeMissing));
    }
    let got = decide(
        &SessionOrigin::OtherMethod,
        None,
        Some(SessionScope::Standard),
    );
    assert_eq!(got, Err(AcrUndecided::NoActiveAuthentication));
}

/// 引数はセッションの型だけで、外部の値（対応表の強度・Assertion・文字列）を受けない。
#[test]
fn plg_17_signature_takes_no_external_value() {
    let _: fn(&SessionOrigin, &SessionAuthentication) -> Result<SessionAmr, AcrUndecided> =
        decide_session_amr;
}

#[test]
fn plg_17_amr_agrees_with_acr() {
    for origin in [external("conn-a"), SessionOrigin::OtherMethod] {
        for scope in SCOPES {
            for at in AUTH_TIMES {
                let authentication = SessionAuthentication::new(at, scope);
                let acr = decide_session_acr(&origin, &authentication);
                let amr = decide_session_amr(&origin, &authentication);
                assert_eq!(amr.err(), acr.err());
                assert_eq!(
                    amr.is_ok_and(|amr| amr.claim_values().is_some()),
                    acr == Ok(SessionAcr::PasskeyUv)
                );
            }
        }
    }
}

#[test]
fn clm_23_claim_values_are_a_closed_set() {
    for amr in [SessionAmr::PasskeyUv, SessionAmr::Omitted] {
        // 列挙子が足されたらここがコンパイルできなくなる。`hwk`・`swk` は出さない。
        let expected: Option<&[&str]> = match amr {
            SessionAmr::PasskeyUv => Some(&["pop", "mfa"]),
            SessionAmr::Omitted => None,
        };
        assert_eq!(amr.claim_values(), expected);
    }
}

//! `session_acr` の試験（TASK-733 4/8）。試験の合格は `PLG-17`・`CLM-21` の確定を表さない（`ACPT-7`）。

use super::ConnectionId;
use super::session_acr::{AcrUndecided, SessionAcr, decide_session_acr};
use crate::access_claims::ClaimsBuildError;
use crate::db_contract::{SessionAuthentication, SessionOrigin, SessionScope};

const ISS: &str = "https://issuer.example.test";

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
) -> Result<SessionAcr, AcrUndecided> {
    decide_session_acr(origin, &SessionAuthentication::new(auth_time_ms, scope))
}

#[test]
fn clm_21_passkey_session_gets_passkey_uv() {
    let got = decide(
        &SessionOrigin::OtherMethod,
        Some(1_000),
        Some(SessionScope::Standard),
    );
    assert_eq!(got, Ok(SessionAcr::PasskeyUv));
}

#[test]
fn clm_37_recovery_session_stays_recovery() {
    for at in AUTH_TIMES {
        let got = decide(
            &SessionOrigin::OtherMethod,
            at,
            Some(SessionScope::RecoveryPasskeyRegistration),
        );
        assert_eq!(got, Ok(SessionAcr::Recovery));
    }
}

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
fn plg_17_external_login_after_reauth_is_not_passkey_uv() {
    let got = decide(
        &external("conn-a"),
        Some(2_000),
        Some(SessionScope::Standard),
    );
    assert_eq!(got, Err(AcrUndecided::ExternalLogin));
}

#[test]
fn plg_17_connection_id_does_not_change_result() {
    for id in [
        "conn-a",
        "passkey-uv",
        "https://issuer.example.test/acr/passkey-uv",
    ] {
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
    let _: fn(&SessionOrigin, &SessionAuthentication) -> Result<SessionAcr, AcrUndecided> =
        decide_session_acr;
}

#[test]
fn clm_21_claim_values_are_the_two_fixed_strings() {
    for acr in [SessionAcr::PasskeyUv, SessionAcr::Recovery] {
        // 列挙子が足されたらここがコンパイルできなくなる。
        let path = match acr {
            SessionAcr::PasskeyUv => "/acr/passkey-uv",
            SessionAcr::Recovery => "/acr/recovery",
        };
        for iss in [ISS, "https://other.example.test/tenant"] {
            assert_eq!(acr.claim_value(iss), Ok(format!("{iss}{path}")));
        }
    }
}

#[test]
fn clm_21_bad_issuer_is_refused() {
    for acr in [SessionAcr::PasskeyUv, SessionAcr::Recovery] {
        for iss in ["", "https://issuer.example.test/"] {
            assert_eq!(acr.claim_value(iss), Err(ClaimsBuildError));
        }
    }
}

use super::*;

const AUD: [&str; 1] = ["rs-one"];
const AMR: [&str; 1] = ["amr-value-q9"];

fn full() -> AccessTokenClaimsDraft<'static> {
    AccessTokenClaimsDraft {
        iss: Some("https://issuer.example.test"),
        sub: Some("subject-value-q1"),
        aud: Some(&AUD),
        iat: Some(1_700_000_111),
        exp: Some(1_700_000_999),
        jti: Some("jti-value-q2"),
        sid: Some("sid-value-q3"),
        client_id: Some("client-value-q4"),
        scope: Some("scope-value-q5"),
        auth_time: 1_700_000_050,
        acr: "acr-value-q8",
        amr: &AMR,
        auth_event_id: "event-value-q10",
    }
}

fn without(n: AccessClaimName) -> AccessTokenClaimsDraft<'static> {
    let mut d = full();
    match n {
        AccessClaimName::Iss => d.iss = None,
        AccessClaimName::Sub => d.sub = None,
        AccessClaimName::Aud => d.aud = None,
        AccessClaimName::Iat => d.iat = None,
        AccessClaimName::Exp => d.exp = None,
        AccessClaimName::Jti => d.jti = None,
        AccessClaimName::Sid => d.sid = None,
        AccessClaimName::ClientId => d.client_id = None,
        AccessClaimName::Scope => d.scope = None,
    }
    d
}

#[test]
fn names_match_the_nine_of_clm_1() {
    let got: Vec<&str> = AccessClaimName::ALL.iter().map(|n| n.as_str()).collect();
    assert_eq!(got, ACCESS_TOKEN_CLAIM_NAMES.to_vec());
}

#[test]
fn complete_draft_builds_the_same_claims_as_new() {
    let c = AccessTokenClaims::from_draft(full()).unwrap();
    assert_eq!(c.sub(), "subject-value-q1");
    assert_eq!(c.members().len(), 9);
}

#[test]
fn clm_29_each_missing_claim_refuses_issuance() {
    let mut issued = 0;
    let mut tried = 0;
    for n in AccessClaimName::ALL {
        tried += 1;
        match AccessTokenClaims::from_draft(without(n)) {
            Ok(_) => issued += 1,
            Err(e) => {
                assert_eq!(e.fault(), IssuanceFault::MissingClaim(n));
                assert!(e.is_server_side());
            }
        }
    }
    assert_eq!(tried, 9);
    assert_eq!(issued, 0);
}

#[test]
fn empty_values_are_invalid_not_missing() {
    let mut d = full();
    d.sub = Some("");
    assert_eq!(
        AccessTokenClaims::from_draft(d).unwrap_err().fault(),
        IssuanceFault::Invalid
    );
    let mut d = full();
    d.aud = Some(&[]);
    assert_eq!(
        AccessTokenClaims::from_draft(d).unwrap_err().fault(),
        IssuanceFault::Invalid
    );
}

#[test]
fn zero_times_are_values_not_missing() {
    let mut d = full();
    d.iat = Some(0);
    d.exp = Some(0);
    assert!(AccessTokenClaims::from_draft(d).is_ok());
}

#[test]
fn several_missing_reports_the_first_in_clm_1_order() {
    let mut d = full();
    d.scope = None;
    d.aud = None;
    d.jti = None;
    assert_eq!(
        AccessTokenClaims::from_draft(d).unwrap_err().fault(),
        IssuanceFault::MissingClaim(AccessClaimName::Aud)
    );
}

#[test]
fn debug_does_not_leak_values() {
    let shown = format!(
        "{:?} {:?}",
        full(),
        AccessTokenClaims::from_draft(without(AccessClaimName::Sub)).unwrap_err()
    );
    for v in [
        "subject-value-q1",
        "jti-value-q2",
        "client-value-q4",
        "1700000111",
    ] {
        assert!(!shown.contains(v));
    }
}

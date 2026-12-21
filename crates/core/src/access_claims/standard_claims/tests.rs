use super::super::{
    ACCESS_TOKEN_CLAIM_NAMES, AUTHN_CLAIM_NAMES, AccessTokenClaimParts, AccessTokenClaims,
};
use super::*;

// 期待は判定とは別に、試験側で持つ（OIDC Core 1.0 の 5.4 節）。
pub(super) const EXPECTED: [&str; 19] = [
    "name",
    "family_name",
    "given_name",
    "middle_name",
    "nickname",
    "preferred_username",
    "profile",
    "picture",
    "website",
    "gender",
    "birthdate",
    "zoneinfo",
    "locale",
    "updated_at",
    "email",
    "email_verified",
    "address",
    "phone_number",
    "phone_number_verified",
];

const FIXED_THIRTEEN: [&str; 13] = [
    "iss",
    "sub",
    "aud",
    "iat",
    "exp",
    "jti",
    "sid",
    "client_id",
    "scope",
    "auth_time",
    "acr",
    "amr",
    "https://issuer.example.test/claims/auth_event_id",
];

fn claims() -> AccessTokenClaims {
    AccessTokenClaims::new(AccessTokenClaimParts {
        iss: "https://issuer.example.test",
        sub: "subject-value-q1",
        aud: &["rs-one"],
        iat: 1_700_000_111,
        exp: 1_700_000_999,
        jti: "jti-value-q2",
        sid: "sid-value-q3",
        client_id: "client-value-q4",
        scope: "scope-value-q5",
        auth_time: 1_700_000_050,
        acr: "acr-value-q8",
        amr: &["amr-value-q9"],
        auth_event_id: "event-value-q10",
    })
    .unwrap()
}

#[test]
fn clm_24_standard_names_are_unique_and_as_expected() {
    assert_eq!(STANDARD_SCOPE_CLAIM_NAMES, EXPECTED);
    let mut sorted = EXPECTED.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), 19);
}

#[test]
fn clm_24_standard_names_are_detected() {
    for n in EXPECTED {
        assert!(is_standard_scope_claim_name(n), "{n}");
        assert!(is_standard_scope_claim_name(&n.to_uppercase()), "{n}");
        let url = format!("https://x.test/claims/{n}");
        assert!(is_standard_scope_claim_name(&url), "{n}");
    }
    assert!(is_standard_scope_claim_name("Email"));
}

#[test]
fn clm_24_non_standard_names_are_not_detected() {
    // `phone` は scope の名前でクレーム名ではない。`names` などは前方一致で誤って拒否しない。
    for n in [
        "sub",
        "acr",
        "amr",
        "auth_time",
        "aud",
        "names",
        "emails_count",
        "phone",
        "",
        "/",
        "https://x.test/claims/auth_event_id",
    ] {
        assert!(!is_standard_scope_claim_name(n), "{n}");
    }
}

#[test]
fn clm_24_fixed_names_are_not_standard() {
    for n in ACCESS_TOKEN_CLAIM_NAMES
        .iter()
        .chain(AUTHN_CLAIM_NAMES.iter())
    {
        assert!(!is_standard_scope_claim_name(n), "{n}");
    }
    for n in claims().claim_names() {
        assert!(!is_standard_scope_claim_name(n), "{n}");
    }
}

#[test]
fn clm_24_issued_claims_have_no_standard_claim() {
    let c = claims();
    let mut got = c.claim_names().to_vec();
    got.sort_unstable();
    let mut want = FIXED_THIRTEEN.to_vec();
    want.sort_unstable();
    assert_eq!(got, want);
    assert!(got.iter().all(|n| !EXPECTED.contains(n)));
    for user in ["sub", "auth_time", "acr", "amr"] {
        assert!(got.contains(&user), "{user}");
    }
}

#[test]
fn clm_24_json_payload_has_no_standard_claim_key() {
    let payload = claims().to_json_payload();
    let p = payload.expose();
    for n in EXPECTED {
        assert!(!p.contains(&format!("\"{n}\":")), "{n}");
    }
}

#[test]
fn clm_24_id_token_authn_is_three_authn_claims() {
    let authn = claims().id_token_authn();
    let names: Vec<&str> = authn.members().iter().map(|(n, _)| *n).collect();
    assert_eq!(names, ["auth_time", "acr", "amr"]);
    assert!(names.iter().all(|n| !is_standard_scope_claim_name(n)));
}

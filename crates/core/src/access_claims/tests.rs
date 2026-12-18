use super::*;

const NAMES: [&str; 9] = [
    "iss",
    "sub",
    "aud",
    "iat",
    "exp",
    "jti",
    "sid",
    "client_id",
    "scope",
];

fn parts<'a>(aud: &'a [&'a str]) -> AccessTokenClaimParts<'a> {
    AccessTokenClaimParts {
        iss: "https://issuer.example.test",
        sub: "subject-value-q1",
        aud,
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
    }
}

#[test]
fn claim_names_are_the_nine_of_clm_1() {
    assert_eq!(ACCESS_TOKEN_CLAIM_NAMES, NAMES);
    let mut sorted = ACCESS_TOKEN_CLAIM_NAMES.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), 9);
}

#[test]
fn clm_1_members_match_the_nine_names_exactly() {
    let c = AccessTokenClaims::new(parts(&["rs-one"])).unwrap();
    let names: Vec<&str> = c.members().iter().map(|(n, _)| *n).collect();
    assert_eq!(names, ACCESS_TOKEN_CLAIM_NAMES.to_vec());
}

#[test]
fn accessors_and_members_return_the_input() {
    let c = AccessTokenClaims::new(parts(&["rs-one"])).unwrap();
    assert_eq!(c.iss(), "https://issuer.example.test");
    assert_eq!(c.sub(), "subject-value-q1");
    assert_eq!(c.aud(), ["rs-one".to_owned()]);
    assert_eq!((c.iat(), c.exp()), (1_700_000_111, 1_700_000_999));
    assert_eq!(c.jti(), "jti-value-q2");
    assert_eq!(c.sid(), "sid-value-q3");
    assert_eq!(c.client_id(), "client-value-q4");
    assert_eq!(c.scope(), "scope-value-q5");
    let m = c.members();
    assert_eq!(m[0].1, ClaimValue::Str("https://issuer.example.test"));
    assert_eq!(m[3].1, ClaimValue::Int(1_700_000_111));
    assert_eq!(m[8].1, ClaimValue::Str("scope-value-q5"));

    let two = AccessTokenClaims::new(parts(&["rs-one", "rs-two"])).unwrap();
    assert_eq!(two.aud(), ["rs-one".to_owned(), "rs-two".to_owned()]);
    assert_eq!(two.members()[2].1, ClaimValue::StrList(two.aud()));
}

#[test]
fn clm_1_empty_sub_is_rejected() {
    let mut p = parts(&["rs-one"]);
    p.sub = "";
    assert_eq!(AccessTokenClaims::new(p), Err(ClaimsBuildError));
}

// 安全側の追加: CLM-1 が明示するのは sub のみで、jti を含む他の空も拒否する。
#[test]
fn other_empty_values_are_rejected() {
    let mut p = parts(&["rs-one"]);
    p.jti = "";
    assert!(AccessTokenClaims::new(p).is_err());
    let mut p = parts(&["rs-one"]);
    p.iss = "";
    assert!(AccessTokenClaims::new(p).is_err());
    let mut p = parts(&["rs-one"]);
    p.sid = "";
    assert!(AccessTokenClaims::new(p).is_err());
    let mut p = parts(&["rs-one"]);
    p.client_id = "";
    assert!(AccessTokenClaims::new(p).is_err());
    let mut p = parts(&["rs-one"]);
    p.scope = "";
    assert!(AccessTokenClaims::new(p).is_err());
    assert!(AccessTokenClaims::new(parts(&[])).is_err());
    assert!(AccessTokenClaims::new(parts(&["rs-one", ""])).is_err());
}

#[test]
fn debug_does_not_reveal_values() {
    let aud = ["audience-value-q6", "audience-value-q7"];
    let p = parts(&aud);
    let pd = format!("{p:?}");
    let c = AccessTokenClaims::new(p).unwrap();
    let cd = format!("{c:?}");
    let ed = format!("{:?}", ClaimsBuildError);
    let md = format!("{:?}", c.members());
    let ad = format!("{:?}", c.authn());
    let amd = format!("{:?}", c.additional_members());
    let id = format!("{:?}", c.id_token_authn());
    for out in [&pd, &cd, &ed, &md, &ad, &id] {
        for v in [
            "issuer.example",
            "subject-value-q1",
            "audience-value",
            "jti-value-q2",
            "sid-value-q3",
            "client-value-q4",
            "scope-value-q5",
            "1700000111",
            "1700000999",
            "acr-value",
            "amr-value",
            "event-value",
            "1700000050",
        ] {
            assert!(!out.contains(v), "{out} leaked {v}");
        }
    }
    // 名前は iss から組み立てるので、iss 以外の値だけを探す。
    for v in [
        "subject-value-q1",
        "acr-value",
        "amr-value",
        "event-value",
        "1700000050",
    ] {
        assert!(!amd.contains(v), "{amd} leaked {v}");
    }
}

#[test]
fn authn_claim_names_are_the_three_of_clm_2() {
    assert_eq!(AUTHN_CLAIM_NAMES, ["auth_time", "acr", "amr"]);
    for n in AUTHN_CLAIM_NAMES {
        assert!(!ACCESS_TOKEN_CLAIM_NAMES.contains(&n));
    }
}

#[test]
fn clm_2_access_claims_carry_auth_time_acr_amr_and_event_id() {
    let c = AccessTokenClaims::new(parts(&["rs-one"])).unwrap();
    assert_eq!(c.authn().auth_time(), 1_700_000_050);
    assert_eq!(c.authn().acr(), "acr-value-q8");
    assert_eq!(c.authn().amr(), ["amr-value-q9".to_owned()]);
    assert_eq!(c.auth_event_id(), "event-value-q10");
    let m = c.additional_members();
    let names: Vec<&str> = m.iter().map(|(n, _)| *n).collect();
    assert_eq!(
        names,
        [
            "auth_time",
            "acr",
            "amr",
            "https://issuer.example.test/claims/auth_event_id"
        ]
    );
    assert_eq!(m[0].1, ClaimValue::Int(1_700_000_050));
    assert_eq!(m[1].1, ClaimValue::Str("acr-value-q8"));
    assert_eq!(m[2].1, ClaimValue::StrList(c.authn().amr()));
    assert_eq!(m[3].1, ClaimValue::Str("event-value-q10"));
    assert_eq!(c.members().len(), 9);
}

#[test]
fn clm_2_id_token_authn_equals_access_token_authn() {
    let c = AccessTokenClaims::new(parts(&["rs-one"])).unwrap();
    let id = c.id_token_authn();
    assert_eq!(&id, c.authn());
    let names: Vec<&str> = id.members().iter().map(|(n, _)| *n).collect();
    assert_eq!(names, AUTHN_CLAIM_NAMES.to_vec());
    assert_eq!(id.members(), c.authn().members());
}

#[test]
fn clm_17_event_id_claim_name_is_built_from_iss() {
    let c = AccessTokenClaims::new(parts(&["rs-one"])).unwrap();
    let name = c.auth_event_id_claim_name();
    assert_eq!(name, format!("{}{}", c.iss(), AUTH_EVENT_ID_CLAIM_PATH));
    assert!(!name["https://".len()..].contains("//"));
    assert!(!ACCESS_TOKEN_CLAIM_NAMES.contains(&name));
    assert!(!AUTHN_CLAIM_NAMES.contains(&name));
}

// 安全側の追加: CLM-17 の名前に `//` を生じさせないため、末尾が `/` の iss を拒否する。
#[test]
fn clm_17_iss_with_trailing_slash_is_rejected() {
    let mut p = parts(&["rs-one"]);
    p.iss = "https://issuer.example.test/";
    assert_eq!(AccessTokenClaims::new(p), Err(ClaimsBuildError));
}

// 安全側の追加: CLM-2 の「常に持つ」を型で守るため、空の認証の値を拒否する。
#[test]
fn empty_authn_values_are_rejected() {
    let mut p = parts(&["rs-one"]);
    p.acr = "";
    assert!(AccessTokenClaims::new(p).is_err());
    let mut p = parts(&["rs-one"]);
    p.amr = &[];
    assert!(AccessTokenClaims::new(p).is_err());
    let mut p = parts(&["rs-one"]);
    p.amr = &["amr-value-q9", ""];
    assert!(AccessTokenClaims::new(p).is_err());
    let mut p = parts(&["rs-one"]);
    p.auth_event_id = "";
    assert!(AccessTokenClaims::new(p).is_err());

    let mk = |acr, amr| {
        AuthnClaims::new(AuthnClaimParts {
            auth_time: 1,
            acr,
            amr,
        })
    };
    assert!(mk("", &["x"]).is_err());
    assert!(mk("x", &[]).is_err());
    assert!(mk("x", &["x", ""]).is_err());
    assert!(mk("x", &["x"]).is_ok());
}

// CLM-3: 禁止パターン（期待は判定関数と独立に文字列で持つ）。
#[test]
fn clm_3_forbidden_names_are_detected() {
    for n in [
        "act",
        "act_x",
        "account_id",
        "org",
        "organization",
        "member_of",
        "consent",
        "tenant_id",
        "workspace",
        "roles",
        "group",
        "groups",
        "ORG_ID",
        "Groups",
        "https://x.test/claims/org_id",
    ] {
        assert!(is_forbidden_claim_name(n), "{n}");
    }
}

#[test]
fn clm_3_allowed_names_are_not_detected() {
    for n in [
        "actor",
        "acr",
        "amr",
        "grouping",
        "aud",
        "sub",
        "",
        "/",
        "a/",
        "https://x.test/claims/auth_event_id",
    ] {
        assert!(!is_forbidden_claim_name(n), "{n}");
    }
}

#[test]
fn clm_3_fixed_names_are_not_forbidden() {
    for n in ACCESS_TOKEN_CLAIM_NAMES
        .iter()
        .chain(AUTHN_CLAIM_NAMES.iter())
    {
        assert!(!is_forbidden_claim_name(n), "{n}");
    }
    let c = AccessTokenClaims::new(parts(&["rs-one"])).unwrap();
    assert!(!is_forbidden_claim_name(c.auth_event_id_claim_name()));
}

#[test]
fn clm_2_claim_names_are_thirteen_unique_in_member_order() {
    let c = AccessTokenClaims::new(parts(&["rs-one"])).unwrap();
    let names = c.claim_names();
    let expect: Vec<&str> = c
        .members()
        .iter()
        .map(|(n, _)| *n)
        .chain(c.additional_members().iter().map(|(n, _)| *n))
        .collect();
    assert_eq!(names.to_vec(), expect);
    let mut sorted = names.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), 13);
}

#[test]
fn clm_3_iss_producing_forbidden_name_is_rejected() {
    for iss in ["org.example", "Tenant.example.test", "role-issuer"] {
        let mut p = parts(&["rs-one"]);
        p.iss = iss;
        assert_eq!(AccessTokenClaims::new(p), Err(ClaimsBuildError), "{iss}");
    }
    let mut p = parts(&["rs-one"]);
    p.iss = "https://org.example.test";
    assert!(AccessTokenClaims::new(p).is_ok());
}

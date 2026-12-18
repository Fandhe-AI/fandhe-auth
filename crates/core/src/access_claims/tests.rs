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
    for out in [&pd, &cd, &ed, &md] {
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
        ] {
            assert!(!out.contains(v), "{out} leaked {v}");
        }
    }
}

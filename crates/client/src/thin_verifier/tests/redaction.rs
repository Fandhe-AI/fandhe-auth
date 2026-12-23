//! 値の秘匿（`SECR-11`・`SECR-12`）と拒否の綴り（`OCL-55`・`SIGN-5`）。

use super::*;

const MARK: &str = "MARKVALUE";

fn marked_claims() -> Vec<(String, ClaimValue)> {
    let mut c = claims(TokenKind::Id);
    c.push(("name".into(), s(MARK)));
    c
}

fn marked_jws() -> DecodedJws {
    jws_with("ES256", Some("JWT"), Some(MARK), marked_claims(), MARK)
}

fn assert_clean(label: &str, dbg: String) {
    assert!(!dbg.contains(MARK), "{label} leaks: {dbg}");
}

#[test]
fn debug_of_every_stage_hides_values() {
    let p = policy(TokenKind::Id);
    assert_clean(
        "PresentedToken",
        format!("{:?}", PresentedToken::new(SecretString::new(MARK))),
    );
    let shaped = check_shape(&p, PresentedToken::new(SecretString::new("MARKVALUE.b.c"))).unwrap();
    assert_clean("ShapeChecked", format!("{shaped:?}"));
    assert_clean("DecodedJws", format!("{:?}", marked_jws()));
    let segments = DecodedSegments {
        alg: MARK.to_owned(),
        typ: Some(MARK.to_owned()),
        kid: Some(MARK.to_owned()),
        claims: ClaimSet::new(marked_claims()).unwrap(),
    };
    assert_clean("DecodedSegments", format!("{segments:?}"));
    assert_clean(
        "ClaimSet",
        format!("{:?}", ClaimSet::new(marked_claims()).unwrap()),
    );
    let key = key_for(MARK, AllowedAlg::Es256);
    assert_clean("JwkEntry", format!("{key:?}"));
    let header = check_header(&p, marked_jws()).unwrap();
    assert_clean("HeaderChecked", format!("{header:?}"));
    let keys = [key];
    let sel = select_key(header, &keys).unwrap();
    assert_clean("KeySelected", format!("{sel:?}"));
    let acc = verify_signature(
        sel,
        &FakePort {
            alg: AllowedAlg::Es256,
            ok: true,
        },
    )
    .unwrap();
    assert_clean("SignatureAccepted", format!("{acc:?}"));
    let done = check_claims(acc, NOW).unwrap();
    assert_clean("AcceptedClaims", format!("{done:?}"));
}

#[test]
fn rejection_names_are_distinct_snake_case_and_match_display() {
    const ALL: [Rejection; 14] = [
        Rejection::TooLong,
        Rejection::Malformed,
        Rejection::AlgNotAllowed,
        Rejection::MissingKid,
        Rejection::UnknownKid,
        Rejection::KeyAlgMismatch,
        Rejection::TypMismatch,
        Rejection::BadSignature,
        Rejection::IssMismatch,
        Rejection::AudMismatch,
        Rejection::Expired,
        Rejection::NotYetValid,
        Rejection::MissingClaim,
        Rejection::ForbiddenClaim,
    ];
    // 変種を足したらこの match が壊れ、ALL の更新を促す。
    fn _exhaustive(r: Rejection) {
        match r {
            Rejection::TooLong
            | Rejection::Malformed
            | Rejection::AlgNotAllowed
            | Rejection::MissingKid
            | Rejection::UnknownKid
            | Rejection::KeyAlgMismatch
            | Rejection::TypMismatch
            | Rejection::BadSignature
            | Rejection::IssMismatch
            | Rejection::AudMismatch
            | Rejection::Expired
            | Rejection::NotYetValid
            | Rejection::MissingClaim
            | Rejection::ForbiddenClaim => {}
        }
    }
    let mut names: Vec<&str> = ALL.iter().map(|r| r.as_str()).collect();
    for r in ALL {
        let n = r.as_str();
        assert_eq!(r.to_string(), n);
        assert!(!n.is_empty() && n.chars().all(|c| c.is_ascii_lowercase() || c == '_'));
    }
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), 14);
}

#[test]
fn sign5_reason_spellings_are_fixed() {
    // SIGN-5・OCL-55: 7 種の理由の綴り（〔提案〕）。
    let pairs = [
        (Rejection::AlgNotAllowed, "alg_not_allowed"),
        (Rejection::UnknownKid, "unknown_kid"),
        (Rejection::KeyAlgMismatch, "key_alg_mismatch"),
        (Rejection::BadSignature, "bad_signature"),
        (Rejection::IssMismatch, "iss_mismatch"),
        (Rejection::AudMismatch, "aud_mismatch"),
        (Rejection::Expired, "expired"),
    ];
    for (r, n) in pairs {
        assert_eq!(r.as_str(), n);
    }
}

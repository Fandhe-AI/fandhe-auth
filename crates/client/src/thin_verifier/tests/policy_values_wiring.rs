//! `PolicyValues` から薄い検証部の方針への受け渡しを、組み立てから通す（`TASK-324` 6/6。`OCL-54`・
//! `SIGN-50`・`SIGN-6`・`OCL-59`）。値は架空。
//! 相手は `for_test` と偽の口〔モック〕で、本物の署名も解析も無い。
//! 通っても行の要求を満たしたことにならない（`ACPT-7`・`CG-2`）。

use super::*;
use crate::authorization_start::VerifiedIssuer;
use crate::policy_values::{PolicyValues, RegisteredAlgs};

const OTHER_AUD: &str = "svc-other";
const LIMIT: usize = 64;

fn registrations() -> [Vec<AllowedAlg>; 3] {
    [
        vec![AllowedAlg::Es256],
        vec![AllowedAlg::Rs256],
        ALGS.to_vec(),
    ]
}

fn values(aud: &str, algs: &[AllowedAlg]) -> PolicyValues {
    PolicyValues::from_registration(
        VerifiedIssuer::for_test(&ExpectedIssuer::new(ISS).unwrap()),
        ExpectedAudience::new(aud).unwrap(),
        RegisteredAlgs::new(algs.to_vec()),
    )
    .unwrap()
}

fn wired(aud: &str, algs: &[AllowedAlg]) -> VerifierPolicy {
    values(aud, algs).into_verifier_policy(LIMIT).unwrap()
}

/// 正しい署名の偽の口で `entries` を通し、結果と口の呼び出し回数を返す。
fn run_wired(
    policy: &VerifierPolicy,
    alg: AllowedAlg,
    typ: &str,
    entries: Vec<(String, ClaimValue)>,
) -> (Result<AcceptedClaims, Rejection>, usize) {
    let port = KeyBoundPort::new(alg);
    let j = jws_with(alg_name(alg), Some(typ), Some("k1"), entries, "sig-for-k1");
    let r = run_with(policy, j, &[key_for("k1", alg)], &port, NOW);
    (r, port.calls.get())
}

#[test]
fn ocl54_sign50_values_reach_the_verifier_policy_unchanged() {
    for algs in registrations() {
        let p = wired(AUD, &algs);
        assert_eq!(p.issuer, ExpectedIssuer::new(ISS).unwrap());
        assert_eq!(p.audience, ExpectedAudience::new(AUD).unwrap());
        assert_eq!(p.kind, PolicyKind::Access);
        assert_eq!(p.allowed, algs);
        assert_eq!(p.max_token_len, LIMIT);
    }
}

#[test]
fn ocl54_sign6_only_registered_algs_pass_the_wired_policy() {
    for algs in registrations() {
        let p = wired(AUD, &algs);
        for alg in ALGS {
            let (r, calls) = run_wired(&p, alg, TokenKind::Access.typ(), claims(TokenKind::Access));
            if algs.contains(&alg) {
                assert!(r.is_ok(), "registered={algs:?} alg={alg:?}");
                assert_eq!(calls, 1, "registered={algs:?} alg={alg:?}");
            } else {
                assert_eq!(r.err(), Some(Rejection::AlgNotAllowed), "alg={alg:?}");
                assert_eq!(calls, 0, "registered={algs:?} alg={alg:?}");
            }
        }
    }
}

#[test]
fn sign50_wired_policy_rejects_other_issuer_and_audience() {
    let k = TokenKind::Access;
    let alg = AllowedAlg::Es256;
    let own = wired(AUD, &[alg]);
    let other = wired(OTHER_AUD, &[alg]);
    let other_iss = with_claim(k, "iss", Some(s("https://other.example")));
    assert_eq!(
        run_wired(&own, alg, k.typ(), other_iss).0.err(),
        Some(Rejection::IssMismatch)
    );
    for (policy, token_aud) in [(&own, OTHER_AUD), (&other, AUD)] {
        let entries = with_claim(k, "aud", Some(s(token_aud)));
        assert_eq!(
            run_wired(policy, alg, k.typ(), entries).0.err(),
            Some(Rejection::AudMismatch)
        );
    }
    let entries = with_claim(k, "aud", Some(s(OTHER_AUD)));
    assert!(run_wired(&other, alg, k.typ(), entries).0.is_ok());
}

// SIGN-11: ID・Logout のトークンをアクセストークンとして受理しない。
#[test]
fn sign50_wired_policy_rejects_other_token_kinds() {
    let alg = AllowedAlg::Es256;
    let p = wired(AUD, &[alg]);
    for (kind, when_retyped) in [
        (TokenKind::Id, Rejection::MissingClaim),
        (TokenKind::Logout, Rejection::ForbiddenClaim),
    ] {
        let (r, calls) = run_wired(&p, alg, kind.typ(), claims(kind));
        assert_eq!(r.err(), Some(Rejection::TypMismatch), "{kind:?}");
        assert_eq!(calls, 0, "{kind:?}");
        let (r, _) = run_wired(&p, alg, TokenKind::Access.typ(), claims(kind));
        assert_eq!(r.err(), Some(when_retyped), "{kind:?}");
    }
}

#[test]
fn ocl59_wired_policy_requires_a_nonzero_length_limit() {
    assert_eq!(
        values(AUD, &ALGS).into_verifier_policy(0).err(),
        Some(PolicyRejected::MaxLenZero)
    );
    let p = wired(AUD, &ALGS);
    // 3 部分の形で、全体のバイト長だけを変える。
    let token = |len: usize| {
        let v = format!("{}.b.c", "a".repeat(len - 4));
        PresentedToken::new(SecretString::new(v.as_str()))
    };
    assert!(check_shape(&p, token(LIMIT)).is_ok());
    assert_eq!(
        check_shape(&p, token(LIMIT + 1)).err(),
        Some(Rejection::TooLong)
    );
}

//! `SIGN-50` の `aud`（検証するサービスごとの値）と `SIGN-5` の `aud` の不一致を固定する（`TASK-370` 4/8）。
//! 相手は `for_test` と偽の口で、本物の署名も解析も無い（`TODO(TASK-685)`・`TODO(TASK-672)`）。
//! 通っても `SIGN-50` を満たしたことにならない（`ACPT-7`・`CG-2`）。値は全て架空。

use super::*;

const SVC_A: &str = "svc-a";
const SVC_B: &str = "svc-b";

fn policy_for(aud: &str, kind: TokenKind, allowed: Vec<AllowedAlg>) -> VerifierPolicy {
    VerifierPolicy::new(
        ExpectedIssuer::new(ISS).unwrap(),
        ExpectedAudience::new(aud).unwrap(),
        policy_kind(kind),
        allowed,
        64,
    )
    .unwrap()
}

fn str_array(v: &[&str]) -> ClaimValue {
    ClaimValue::StrArray(v.iter().map(|x| SecretString::new(*x)).collect())
}

/// `aud` の値を `token_aud` にしたトークンを、`policy_aud` のサービスの方針で通す。
fn run_for(
    policy_aud: &str,
    kind: TokenKind,
    alg: AllowedAlg,
    token_aud: ClaimValue,
) -> Result<AcceptedClaims, Rejection> {
    let port = KeyBoundPort::new(alg);
    let p = policy_for(policy_aud, kind, vec![alg]);
    let entries = with_claim(kind, "aud", Some(token_aud));
    let j = jws_with(
        alg_name(alg),
        Some(kind.typ()),
        Some("k1"),
        entries,
        "sig-for-k1",
    );
    run_with(&p, j, &[key_for("k1", alg)], &port, NOW)
}

#[test]
fn sign50_aud_each_service_accepts_only_its_own_audience() {
    for alg in ALGS {
        let k = TokenKind::Access;
        assert!(run_for(SVC_A, k, alg, s(SVC_A)).is_ok(), "alg={alg:?}");
        assert!(run_for(SVC_B, k, alg, s(SVC_B)).is_ok(), "alg={alg:?}");
        assert_eq!(
            run_for(SVC_B, k, alg, s(SVC_A)).err(),
            Some(Rejection::AudMismatch),
            "alg={alg:?}"
        );
        assert_eq!(
            run_for(SVC_A, k, alg, s(SVC_B)).err(),
            Some(Rejection::AudMismatch),
            "alg={alg:?}"
        );
    }
}

#[test]
fn sign50_aud_per_service_holds_for_every_kind() {
    for kind in KINDS {
        let alg = AllowedAlg::Es256;
        assert!(run_for(SVC_A, kind, alg, s(SVC_A)).is_ok(), "{kind:?}");
        assert_eq!(
            run_for(SVC_A, kind, alg, s(SVC_B)).err(),
            Some(Rejection::AudMismatch),
            "{kind:?}"
        );
        assert_eq!(
            run_for(SVC_B, kind, alg, s(SVC_A)).err(),
            Some(Rejection::AudMismatch),
            "{kind:?}"
        );
    }
}

#[test]
fn sign50_aud_array_with_only_other_services_is_rejected() {
    let k = TokenKind::Access;
    let alg = AllowedAlg::Es256;
    for other in [str_array(&[SVC_B]), str_array(&[SVC_B, "svc-c"])] {
        assert_eq!(
            run_for(SVC_A, k, alg, other).err(),
            Some(Rejection::AudMismatch)
        );
    }
    assert!(run_for(SVC_A, k, alg, str_array(&[SVC_B, SVC_A])).is_ok());
}

#[test]
fn sign50_aud_near_miss_of_own_value_is_rejected() {
    let k = TokenKind::Access;
    let alg = AllowedAlg::Es256;
    for near in ["svc", "svc-a-x", "x-svc-a", "SVC-A"] {
        assert_eq!(
            run_for(SVC_A, k, alg, s(near)).err(),
            Some(Rejection::AudMismatch),
            "near miss of {} bytes",
            near.len()
        );
    }
}

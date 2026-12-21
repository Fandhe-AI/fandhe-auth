//! `SIGN-50` の 3 値（iss は https・typ は at+jwt・方式は ES256 と RS256）と、`SIGN-13` の (イ)
//! （本人トークンは `org_id` を要求しない）を、`TokenKind::Access` の経路で固定する（`TASK-370` 3/8）。
//! 相手は `for_test` と偽の口で、本物の署名も解析も無い（`TODO(TASK-685)`・`TODO(TASK-672)`）。
//! 通っても `SIGN-50` を満たしたことにならない（`ACPT-7`・`CG-2`）。

use super::*;

fn run_access(
    allowed: Vec<AllowedAlg>,
    alg: AllowedAlg,
    header_alg: &str,
    typ: Option<&str>,
    entries: Vec<(String, ClaimValue)>,
) -> (Result<AcceptedClaims, Rejection>, usize) {
    let port = KeyBoundPort::new(alg);
    let p = policy_with(TokenKind::Access, allowed);
    let j = jws_with(header_alg, typ, Some("k1"), entries, "sig-for-k1");
    let r = run_with(&p, j, &[key_for("k1", alg)], &port, NOW);
    (r, port.calls.get())
}

#[test]
fn sign50_issuer_production_entry_accepts_https_only() {
    for bad in [
        "http://issuer.example",
        "https://",
        "",
        "issuer.example",
        "ftp://issuer.example",
        "HTTPS://issuer.example",
    ] {
        assert_eq!(
            ExpectedIssuer::new(bad).err(),
            Some(PolicyRejected::IssuerNotHttps),
            "rejected input of {} bytes",
            bad.len()
        );
    }
    assert!(ExpectedIssuer::new("https://issuer.example").is_ok());
}

#[test]
fn sign50_access_token_with_http_iss_is_rejected() {
    for alg in ALGS {
        let mut entries = claims(TokenKind::Access);
        for (n, v) in &mut entries {
            if n == "iss" {
                *v = s("http://issuer.example");
            }
        }
        let (r, _) = run_access(
            ALGS.to_vec(),
            alg,
            alg_name(alg),
            Some(TokenKind::Access.typ()),
            entries,
        );
        assert_eq!(r.err(), Some(Rejection::IssMismatch), "alg={alg:?}");
    }
}

#[test]
fn sign50_access_typ_is_exactly_at_jwt() {
    assert_eq!(TokenKind::Access.typ(), "at+jwt");
    for typ in [
        None,
        Some("JWT"),
        Some("logout+jwt"),
        Some("AT+JWT"),
        Some("application/at+jwt"),
        Some("at+jwt "),
    ] {
        let (r, calls) = run_access(
            ALGS.to_vec(),
            AllowedAlg::Es256,
            "ES256",
            typ,
            claims(TokenKind::Access),
        );
        assert_eq!(r.err(), Some(Rejection::TypMismatch), "typ={typ:?}");
        assert_eq!(calls, 0, "typ={typ:?}");
    }
    let (r, _) = run_access(
        ALGS.to_vec(),
        AllowedAlg::Es256,
        "ES256",
        Some("at+jwt"),
        claims(TokenKind::Access),
    );
    assert!(r.is_ok());
}

#[test]
fn sign50_es256_and_rs256_are_both_accepted_on_access_path() {
    for alg in ALGS {
        let (r, calls) = run_access(
            ALGS.to_vec(),
            alg,
            alg_name(alg),
            Some(TokenKind::Access.typ()),
            claims(TokenKind::Access),
        );
        assert!(r.is_ok(), "alg={alg:?}");
        assert_eq!(calls, 1, "alg={alg:?}");
    }
}

#[test]
fn sign50_none_hs_and_other_algs_never_reach_the_port() {
    for name in [
        "none", "HS256", "HS384", "HS512", "ES384", "RS384", "PS256", "EdDSA",
    ] {
        let (r, calls) = run_access(
            ALGS.to_vec(),
            AllowedAlg::Es256,
            name,
            Some(TokenKind::Access.typ()),
            claims(TokenKind::Access),
        );
        assert_eq!(r.err(), Some(Rejection::AlgNotAllowed), "alg={name}");
        assert_eq!(calls, 0, "alg={name}");
    }
}

#[test]
fn sign50_sign13_access_does_not_require_org_claims() {
    assert!(
        TokenKind::Access
            .required_claims()
            .iter()
            .all(|n| !n.starts_with("org"))
    );
    assert!(
        claims(TokenKind::Access)
            .iter()
            .all(|(n, _)| !n.starts_with("org"))
    );
    let policies: [(Vec<AllowedAlg>, AllowedAlg); 4] = [
        (vec![AllowedAlg::Es256], AllowedAlg::Es256),
        (vec![AllowedAlg::Rs256], AllowedAlg::Rs256),
        (ALGS.to_vec(), AllowedAlg::Es256),
        (ALGS.to_vec(), AllowedAlg::Rs256),
    ];
    for (allowed, alg) in policies {
        let (r, calls) = run_access(
            allowed,
            alg,
            alg_name(alg),
            Some(TokenKind::Access.typ()),
            claims(TokenKind::Access),
        );
        assert!(r.is_ok(), "alg={alg:?}");
        assert_eq!(calls, 1, "alg={alg:?}");
    }
}

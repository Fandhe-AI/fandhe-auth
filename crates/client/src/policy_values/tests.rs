//! `PolicyValues` の試験（`TASK-324` 1/6・2/6。`OCL-54`・`SIGN-50`・`OCL-59`）。値は架空。
//! 通っても行の要求を満たしたことにならない（`ACPT-7`・`CG-2`）。

use super::*;

fn issuer() -> ExpectedIssuer {
    ExpectedIssuer::new("https://issuer.example").unwrap()
}

fn audience() -> ExpectedAudience {
    ExpectedAudience::new("https://service.example").unwrap()
}

#[test]
fn ocl54_sign50_the_four_values_are_read_back_as_given() {
    let lists = [
        vec![AllowedAlg::Es256],
        vec![AllowedAlg::Rs256],
        vec![AllowedAlg::Es256, AllowedAlg::Rs256],
    ];
    for allowed in lists {
        let v =
            PolicyValues::new(issuer(), audience(), TokenKind::Access, allowed.clone()).unwrap();
        assert_eq!(v.issuer(), &issuer());
        assert_eq!(v.audience(), &audience());
        assert_eq!(v.typ(), "at+jwt");
        assert_eq!(v.allowed(), allowed.as_slice());
    }
}

#[test]
fn ocl59_empty_allowlist_is_rejected_for_every_kind() {
    for kind in [TokenKind::Id, TokenKind::Access, TokenKind::Logout] {
        let r = PolicyValues::new(issuer(), audience(), kind, Vec::new());
        assert_eq!(r.err(), Some(PolicyRejected::NoAllowedAlg), "{kind:?}");
    }
}

#[test]
fn sign50_typ_is_fixed_by_the_token_kind() {
    let table = [
        (TokenKind::Id, "JWT"),
        (TokenKind::Access, "at+jwt"),
        (TokenKind::Logout, "logout+jwt"),
    ];
    for (kind, typ) in table {
        let v = PolicyValues::new(issuer(), audience(), kind, vec![AllowedAlg::Es256]).unwrap();
        assert_eq!(v.typ(), typ, "{kind:?}");
    }
}

const KINDS: [TokenKind; 3] = [TokenKind::Id, TokenKind::Access, TokenKind::Logout];

#[test]
fn ocl54_sign6_allowed_algs_are_exactly_the_registered_ones() {
    use AllowedAlg::{Es256, Rs256};
    let table: [(&[AllowedAlg], &[AllowedAlg]); 3] = [
        (&[Es256], &[Rs256]),
        (&[Rs256], &[Es256]),
        (&[Es256, Rs256], &[]),
    ];
    for kind in KINDS {
        for (registered, absent) in table {
            let v = PolicyValues::from_registration(
                issuer(),
                audience(),
                kind,
                RegisteredAlgs::new(registered.to_vec()),
            )
            .unwrap();
            assert_eq!(v.allowed(), registered, "{kind:?}");
            assert!(absent.iter().all(|a| !v.allowed().contains(a)), "{kind:?}");
        }
    }
}

#[test]
fn ocl59_unset_registration_is_rejected_without_a_default() {
    for kind in KINDS {
        let r = PolicyValues::from_registration(
            issuer(),
            audience(),
            kind,
            RegisteredAlgs::new(Vec::new()),
        );
        assert_eq!(r.err(), Some(PolicyRejected::NoAllowedAlg), "{kind:?}");
    }
}

#[test]
fn sign50_from_registration_keeps_iss_aud_typ() {
    let v = PolicyValues::from_registration(
        issuer(),
        audience(),
        TokenKind::Access,
        RegisteredAlgs::new(vec![AllowedAlg::Es256]),
    )
    .unwrap();
    assert_eq!(v.issuer(), &issuer());
    assert_eq!(v.audience(), &audience());
    assert_eq!(v.typ(), "at+jwt");
}

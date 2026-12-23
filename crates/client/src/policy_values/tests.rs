//! `PolicyValues` の試験（`TASK-324` 1/6・2/6。`OCL-54`・`SIGN-50`・`OCL-59`）。値は架空。
//! 通っても行の要求を満たしたことにならない（`ACPT-7`・`CG-2`）。

use super::*;
use crate::authorization_start::VerifiedIssuer;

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
        let v = PolicyValues::new(issuer(), audience(), allowed.clone()).unwrap();
        assert_eq!(v.issuer(), &issuer());
        assert_eq!(v.audience(), &audience());
        assert_eq!(v.typ(), "at+jwt");
        assert_eq!(v.allowed(), allowed.as_slice());
    }
}

#[test]
fn ocl59_empty_allowlist_is_rejected() {
    let r = PolicyValues::new(issuer(), audience(), Vec::new());
    assert_eq!(r.err(), Some(PolicyRejected::NoAllowedAlg));
}

fn registered(algs: &[AllowedAlg]) -> Result<PolicyValues, PolicyRejected> {
    PolicyValues::from_registration(
        VerifiedIssuer::for_test(&issuer()),
        audience(),
        RegisteredAlgs::new(algs.to_vec()),
    )
}

#[test]
fn ocl54_sign6_allowed_algs_are_exactly_the_registered_ones() {
    use AllowedAlg::{Es256, Rs256};
    let table: [(&[AllowedAlg], &[AllowedAlg]); 3] = [
        (&[Es256], &[Rs256]),
        (&[Rs256], &[Es256]),
        (&[Es256, Rs256], &[]),
    ];
    for (algs, absent) in table {
        let v = registered(algs).unwrap();
        assert_eq!(v.allowed(), algs);
        assert!(absent.iter().all(|a| !v.allowed().contains(a)));
    }
}

#[test]
fn ocl59_unset_registration_is_rejected_without_a_default() {
    assert_eq!(registered(&[]).err(), Some(PolicyRejected::NoAllowedAlg));
}

#[test]
fn sign50_from_registration_keeps_iss_aud_typ() {
    let v = registered(&[AllowedAlg::Es256]).unwrap();
    assert_eq!(v.issuer(), &issuer());
    assert_eq!(v.audience(), &audience());
    assert_eq!(v.typ(), "at+jwt");
}

// SIGN-50: `aud` は検証するサービスごとの値。
#[test]
fn sign50_each_service_keeps_only_its_own_audience() {
    let build = |aud: &str| {
        PolicyValues::from_registration(
            VerifiedIssuer::for_test(&issuer()),
            ExpectedAudience::new(aud).unwrap(),
            RegisteredAlgs::new(vec![AllowedAlg::Es256]),
        )
        .unwrap()
    };
    let a = build("https://a.example");
    let b = build("https://b.example");
    assert_eq!(
        a.audience(),
        &ExpectedAudience::new("https://a.example").unwrap()
    );
    assert_eq!(
        b.audience(),
        &ExpectedAudience::new("https://b.example").unwrap()
    );
    assert_ne!(a.audience(), b.audience());
    assert_eq!(a.issuer(), b.issuer());
}

#[test]
fn sign50_iss_aud_typ_do_not_depend_on_the_registered_algs() {
    use AllowedAlg::{Es256, Rs256};
    for algs in [&[Es256][..], &[Rs256][..], &[Es256, Rs256][..]] {
        let v = registered(algs).unwrap();
        assert_eq!(v.issuer(), &issuer(), "{algs:?}");
        assert_eq!(v.audience(), &audience(), "{algs:?}");
        assert_eq!(v.typ(), "at+jwt", "{algs:?}");
    }
}

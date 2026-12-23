//! 許可する署名方式の出どころを変える対照の試験（`TASK-324` 3/6。`OCL-54`・`SIGN-6`・`OCL-59`）。
//! (P) は登録の設定から作る入口、(D) は discovery の広告から作る、この試験の中だけのモデル〔モック〕。
//! (P) の入口は広告を引数に取らないので、広告を変えても結果が同じなのは構造上の当然である。
//! (D) は、同じ型に広告の列を渡せば結果が広告に従うこと、つまり型だけでは防げず走査（D11）が要ることを示す。
//! 値は架空。通っても行の要求を満たしたことにならない（`ACPT-7`・`CG-2`）。

use super::*;
use crate::policy_values::{PolicyValues, RegisteredAlgs};

const ADVERTISED: [&[&str]; 5] = [
    &[],
    &["ES256"],
    &["RS256"],
    &["ES256", "RS256"],
    &["none", "HS256"],
];

const REGISTERED: [&[AllowedAlg]; 3] = [
    &[AllowedAlg::Es256],
    &[AllowedAlg::Rs256],
    &[AllowedAlg::Es256, AllowedAlg::Rs256],
];

fn build(kind: TokenKind, algs: Vec<AllowedAlg>) -> Result<PolicyValues, PolicyRejected> {
    PolicyValues::from_registration(
        ExpectedIssuer::new(ISS).unwrap(),
        ExpectedAudience::new(AUD).unwrap(),
        kind,
        RegisteredAlgs::new(algs),
    )
}

#[test]
fn ocl54_sign6_registered_algs_do_not_follow_the_advertisement() {
    for advertised in ADVERTISED {
        for registered in REGISTERED {
            for kind in KINDS {
                let v = build(kind, registered.to_vec()).unwrap();
                assert_eq!(v.allowed(), registered, "{kind:?} {advertised:?}");
            }
        }
    }
}

#[test]
fn ocl54_sign6_control_advertised_algs_would_follow_the_advertisement() {
    use AllowedAlg::{Es256, Rs256};
    let expected: [&[AllowedAlg]; 5] = [&[], &[Es256], &[Rs256], &[Es256, Rs256], &[]];
    for (advertised, expected) in ADVERTISED.into_iter().zip(expected) {
        for kind in KINDS {
            let r = build(kind, allowed_from_discovery(advertised));
            if expected.is_empty() {
                assert_eq!(
                    r.err(),
                    Some(PolicyRejected::NoAllowedAlg),
                    "{advertised:?}"
                );
            } else {
                assert_eq!(r.unwrap().allowed(), expected, "{kind:?} {advertised:?}");
            }
        }
    }
}

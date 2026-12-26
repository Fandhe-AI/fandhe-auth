//! 許可する署名方式と `typ` の設定の必須（`OCL-59` の (b)・`TASK-322` 1/6・`OCL-52`・`SIGN-9`・`SIGN-10`）。
//! 未設定のまま検証部の方針を作る経路が無いことを、作れない形で固定する。

use super::*;

fn policy_from_names(kind: TokenKind, names: &[&str]) -> Result<VerifierPolicy, PolicyRejected> {
    // 登録の設定の名前の列から許可リストを組む想定。この試験用の組み立てが許可できない名前を落とすのは試験の都合で、不正名の扱い（除外か拒否か）は TASK-324 で決める。
    let allowed = names
        .iter()
        .filter_map(|n| AllowedAlg::from_exact_name(n))
        .collect();
    VerifierPolicy::new(
        ExpectedIssuer::new(ISS).unwrap(),
        ExpectedAudience::new(AUD).unwrap(),
        policy_kind(kind),
        allowed,
        64,
    )
}

#[test]
fn ocl59_empty_allowed_list_is_rejected_for_every_kind() {
    for kind in KINDS {
        assert_eq!(
            policy_from_names(kind, &[]).unwrap_err(),
            PolicyRejected::NoAllowedAlg
        );
    }
}

#[test]
fn ocl59_names_that_cannot_be_allowed_leave_the_list_empty() {
    // OCL-52: none・HS 系・表記ゆれは許可リストに入らず、未設定と同じく作れない。
    for kind in KINDS {
        for names in [
            &["none"][..],
            &["HS256", "HS384", "HS512"],
            &["es256", "rs256"],
            &[""],
            &["ES256 "],
            &["none", "HS256", "es256", ""],
        ] {
            assert_eq!(
                policy_from_names(kind, names).unwrap_err(),
                PolicyRejected::NoAllowedAlg
            );
        }
    }
}

#[test]
fn ocl59_a_list_with_a_valid_name_builds() {
    for kind in KINDS {
        assert!(policy_from_names(kind, &["ES256"]).is_ok());
        assert!(policy_from_names(kind, &["ES256", "RS256"]).is_ok());
    }
}

#[test]
fn ocl59_missing_typ_is_rejected_for_every_kind() {
    // SIGN-9: typ の無いヘッダは種別によらず typ_mismatch。
    for kind in KINDS {
        let p = policy(kind);
        let r = check_header(&p, jws_with("ES256", None, Some("k1"), vec![], "s"));
        assert_eq!(r.unwrap_err(), Rejection::TypMismatch);
    }
}

#[test]
fn ocl59_each_kind_accepts_only_its_own_typ() {
    // SIGN-9・SIGN-10: 自分の種別の typ だけを受ける。
    for kind in KINDS {
        let p = policy(kind);
        for other in KINDS {
            let r = check_header(
                &p,
                jws_with("ES256", Some(other.typ()), Some("k1"), vec![], "s"),
            );
            if other == kind {
                assert!(r.is_ok());
            } else {
                assert_eq!(r.unwrap_err(), Rejection::TypMismatch);
            }
        }
    }
}

#[test]
fn ocl59_each_kind_has_one_distinct_nonempty_typ() {
    let typs: Vec<&str> = KINDS.iter().map(|k| k.typ()).collect();
    assert!(typs.iter().all(|t| !t.is_empty()));
    for (i, a) in typs.iter().enumerate() {
        for b in &typs[i + 1..] {
            assert_ne!(a, b);
        }
    }
}

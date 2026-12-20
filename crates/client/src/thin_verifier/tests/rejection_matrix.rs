//! 拒否の表（`SIGN-5` の 10 区分・`SIGN-10`・`SIGN-11`）。種別 3 × 方式 2 の全ての組を流す。

use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Case {
    Valid,
    AlgNone,
    AlgHs256,
    AlgRewritten,
    AlgOutsideAllowlist,
    KeyAlgMismatch,
    UnknownKid,
    ForeignSignature,
    IssMismatch,
    AudMismatch,
    Expired,
}

const CASES: [Case; 11] = [
    Case::Valid,
    Case::AlgNone,
    Case::AlgHs256,
    Case::AlgRewritten,
    Case::AlgOutsideAllowlist,
    Case::KeyAlgMismatch,
    Case::UnknownKid,
    Case::ForeignSignature,
    Case::IssMismatch,
    Case::AudMismatch,
    Case::Expired,
];

fn expected(case: Case) -> Option<Rejection> {
    match case {
        Case::Valid => None,
        Case::AlgNone | Case::AlgHs256 | Case::AlgRewritten | Case::AlgOutsideAllowlist => {
            Some(Rejection::AlgNotAllowed)
        }
        Case::KeyAlgMismatch => Some(Rejection::KeyAlgMismatch),
        Case::UnknownKid => Some(Rejection::UnknownKid),
        Case::ForeignSignature => Some(Rejection::BadSignature),
        Case::IssMismatch => Some(Rejection::IssMismatch),
        Case::AudMismatch => Some(Rejection::AudMismatch),
        Case::Expired => Some(Rejection::Expired),
    }
}

/// 口に届く前に止まるべき区分。
fn stops_before_port(case: Case) -> bool {
    matches!(
        case,
        Case::AlgNone
            | Case::AlgHs256
            | Case::AlgRewritten
            | Case::AlgOutsideAllowlist
            | Case::KeyAlgMismatch
            | Case::UnknownKid
    )
}

/// 方針が `both` なら両方式を許可、でなければ `alg` だけを許可して 1 件流す。口の呼び出し回数も返す。
fn execute(
    kind: TokenKind,
    alg: AllowedAlg,
    both: bool,
    case: Case,
) -> (Result<AcceptedClaims, Rejection>, usize) {
    let allowed = if both { ALGS.to_vec() } else { vec![alg] };
    let p = policy_with(kind, allowed);
    let other = other_alg(alg);
    let mut header_alg = alg_name(alg).to_owned();
    let mut key = key_for("k1", alg);
    let mut sig = "sig-for-k1".to_owned();
    let mut entries = claims(kind);
    let mut port_alg = alg;
    match case {
        Case::Valid => {}
        Case::AlgNone => "none".clone_into(&mut header_alg),
        Case::AlgHs256 => "HS256".clone_into(&mut header_alg),
        Case::AlgRewritten => alg_name(other).clone_into(&mut header_alg),
        Case::AlgOutsideAllowlist => {
            alg_name(other).clone_into(&mut header_alg);
            key = key_for("k1", other);
            port_alg = other;
        }
        Case::KeyAlgMismatch => key = key_for("k1", other),
        Case::UnknownKid => key = key_for("other", alg),
        Case::ForeignSignature => "sig-for-other".clone_into(&mut sig),
        Case::IssMismatch => entries = with_claim(kind, "iss", Some(s("https://other.example"))),
        Case::AudMismatch => entries = with_claim(kind, "aud", Some(s("other"))),
        Case::Expired => entries = with_claim(kind, "exp", Some(ClaimValue::Int(NOW))),
    }
    let jws = jws_with(&header_alg, Some(kind.typ()), Some("k1"), entries, &sig);
    let port = KeyBoundPort::new(port_alg);
    let r = run_with(&p, jws, &[key], &port, NOW);
    (r, port.calls.get())
}

#[test]
fn sign5_ten_categories_by_kind_and_alg() {
    // SIGN-5: 10 区分 × 種別 3 × 方式 2。受理は正常系だけで、区分ごとに理由が決まる。
    let mut rejected = 0;
    let mut accepted = 0;
    for kind in KINDS {
        for alg in ALGS {
            for case in CASES {
                let (r, calls) = execute(kind, alg, false, case);
                match expected(case) {
                    None => {
                        assert!(r.is_ok(), "{kind:?} {alg:?} {case:?}");
                        assert_eq!(calls, 1);
                        accepted += 1;
                    }
                    Some(reason) => {
                        assert_eq!(r.err(), Some(reason), "{kind:?} {alg:?} {case:?}");
                        let want = usize::from(!stops_before_port(case));
                        assert_eq!(calls, want, "{kind:?} {alg:?} {case:?}");
                        rejected += 1;
                    }
                }
            }
        }
    }
    assert_eq!((accepted, rejected), (6, 60));
}

#[test]
fn sign5_both_algs_allowed_still_rejects_eight_categories() {
    // SIGN-5: 両方式を許可しても、方式の書き換え・許可リスト外の 2 区分を除く拒否 8 区分（正常系を足して 9 区分）は拒否のまま。
    let mut rejected = 0;
    for kind in KINDS {
        for alg in ALGS {
            for case in CASES {
                if matches!(case, Case::AlgRewritten | Case::AlgOutsideAllowlist) {
                    continue;
                }
                let (r, calls) = execute(kind, alg, true, case);
                match expected(case) {
                    None => assert!(r.is_ok(), "{kind:?} {alg:?}"),
                    Some(reason) => {
                        assert_eq!(r.err(), Some(reason), "{kind:?} {alg:?} {case:?}");
                        assert_eq!(calls, usize::from(!stops_before_port(case)));
                        rejected += 1;
                    }
                }
            }
        }
    }
    assert_eq!(rejected, 6 * 8);
}

#[test]
fn sign5_both_algs_allowed_accepts_either_header_alg() {
    // 両方式を許可した方針では、鍵の方式と揃ったヘッダの `alg` はどちらも通る。
    for kind in KINDS {
        for alg in ALGS {
            assert!(execute(kind, alg, true, Case::Valid).0.is_ok());
        }
    }
}

#[test]
fn sign5_reasons_distinguish_categories() {
    // SIGN-5: 区分の違いが理由で見分けられる（alg 系 4 区分は 1 つの理由にまとまる）。
    let mut reasons: Vec<Rejection> = CASES.iter().filter_map(|c| expected(*c)).collect();
    reasons.sort_by_key(|r| r.as_str());
    reasons.dedup();
    assert_eq!(reasons.len(), 7);
}

#[test]
fn sign10_typ_swap_is_rejected_even_if_iss_aud_match() {
    // SIGN-10: 別の種別の `typ`・クレームのトークンは、`iss`・`aud` が合っていても `typ_mismatch`。
    for policy_kind in KINDS {
        for token_kind in KINDS {
            if policy_kind == token_kind {
                continue;
            }
            for alg in ALGS {
                let p = policy_with(policy_kind, vec![alg]);
                let j = jws_with(
                    alg_name(alg),
                    Some(token_kind.typ()),
                    Some("k1"),
                    claims(token_kind),
                    "sig-for-k1",
                );
                let port = KeyBoundPort::new(alg);
                let r = run_with(&p, j, &[key_for("k1", alg)], &port, NOW);
                assert_eq!(
                    r.err(),
                    Some(Rejection::TypMismatch),
                    "{policy_kind:?} <- {token_kind:?}"
                );
                assert_eq!(port.calls.get(), 0);
            }
        }
    }
}

#[test]
fn sign11_claim_shape_swap_is_rejected() {
    // SIGN-11: `typ` を方針に合わせても、別の種別のクレームの集合は受理しない。
    for policy_kind in KINDS {
        for claims_kind in KINDS {
            if policy_kind == claims_kind {
                continue;
            }
            for alg in ALGS {
                let p = policy_with(policy_kind, vec![alg]);
                let j = jws_with(
                    alg_name(alg),
                    Some(policy_kind.typ()),
                    Some("k1"),
                    claims(claims_kind),
                    "sig-for-k1",
                );
                let port = KeyBoundPort::new(alg);
                let r = run_with(&p, j, &[key_for("k1", alg)], &port, NOW);
                assert!(
                    matches!(
                        r.err(),
                        Some(Rejection::ForbiddenClaim | Rejection::MissingClaim)
                    ),
                    "{policy_kind:?} <- {claims_kind:?}"
                );
            }
        }
    }
}

#[test]
fn sign5_hs_and_none_never_reach_the_port() {
    // SIGN-5・SIGN-50: JWKS の公開鍵を共有鍵として使う経路（鍵の取り違え）に届かない。
    for kind in KINDS {
        for alg in ALGS {
            for case in [Case::AlgNone, Case::AlgHs256] {
                assert_eq!(execute(kind, alg, true, case).1, 0);
            }
        }
    }
}

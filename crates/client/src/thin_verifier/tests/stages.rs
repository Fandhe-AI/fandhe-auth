//! 段ごとの境界と拒否の順序（`SIGN-5`・`SIGN-10`・`SIGN-11`・`SIGN-17`・`SIGN-50`・`OCL-52`・`OCL-55`・`DPOL-28`）。

use super::*;

fn tok(v: &str) -> PresentedToken {
    PresentedToken::new(SecretString::new(v))
}

fn header_of(
    p: &VerifierPolicy,
    alg: &str,
    typ: Option<&str>,
    kid: Option<&str>,
) -> Result<HeaderChecked, Rejection> {
    check_header(p, jws_with(alg, typ, kid, vec![], "sig-for-k1"))
}

// ---- 段 1: 長さと形 ----

#[test]
fn shape_length_boundary_is_counted_in_bytes() {
    // 上限（64）ちょうどは通り、65 は too_long。上限はバイト長で数える。
    let p = policy(TokenKind::Id);
    assert!(check_shape(&p, tok(&format!("{}.b.c", "a".repeat(60)))).is_ok());
    assert_eq!(
        check_shape(&p, tok(&format!("{}.b.c", "a".repeat(61)))).unwrap_err(),
        Rejection::TooLong
    );
    // 64 バイト（文字数は 24）は通り、67 バイトは文字数が少なくても too_long。
    assert!(check_shape(&p, tok(&format!("{}.b.c", "あ".repeat(20)))).is_ok());
    assert_eq!(
        check_shape(&p, tok(&format!("{}.b.c", "あ".repeat(21)))).unwrap_err(),
        Rejection::TooLong
    );
}

#[test]
fn shape_rejects_empty_parts() {
    // 先頭・末尾の `.`・空の部分は malformed
    let p = policy(TokenKind::Id);
    for v in [".b.c", "a.b.", "a..c", "..", "...", "a.b.c."] {
        assert_eq!(
            check_shape(&p, tok(v)).unwrap_err(),
            Rejection::Malformed,
            "{v}"
        );
    }
}

#[test]
fn shape_stops_alg_none_with_empty_signature_before_header() {
    // SIGN-5・SIGN-50: `alg=none` の署名が空の形は段 1 の malformed で止まる（段 2 には届かない）。
    // 表の alg_not_allowed との関係は記録の未決。ここは今の事実だけを固定する。
    let p = policy(TokenKind::Id);
    assert_eq!(
        check_shape(&p, tok("a.b.")).unwrap_err(),
        Rejection::Malformed
    );
}

// ---- 方針の値 ----

#[test]
fn issuer_requires_lowercase_https_and_a_host() {
    // SIGN-50
    for v in [
        "HTTPS://a",
        " https://a",
        "https://",
        "http://a",
        "",
        "https:/a",
    ] {
        assert_eq!(
            ExpectedIssuer::new(v).unwrap_err(),
            PolicyRejected::IssuerNotHttps,
            "{v}"
        );
    }
    assert!(ExpectedIssuer::new("https://a").is_ok());
}

#[test]
fn audience_must_be_non_empty() {
    assert_eq!(
        ExpectedAudience::new("").unwrap_err(),
        PolicyRejected::AudienceEmpty
    );
    assert!(ExpectedAudience::new("svc").is_ok());
}

#[test]
fn allowed_alg_is_exact_name_only() {
    // SIGN-50・OCL-52: none・HS 系・他の非対称・空白・別表記は表せない。
    for v in [
        "ES256 ", " ES256", "RS384", "PS256", "EdDSA", "", "HS512", "none", "NONE", "Es256",
    ] {
        assert_eq!(AllowedAlg::from_exact_name(v), None, "{v:?}");
    }
    assert_eq!(
        AllowedAlg::from_exact_name("ES256"),
        Some(AllowedAlg::Es256)
    );
}

// ---- 段 2: ヘッダ ----

#[test]
fn header_rejection_order_is_alg_then_typ_then_kid() {
    // DPOL-28: alg → typ → kid の順に止まる。
    let p = policy(TokenKind::Access);
    assert_eq!(
        header_of(&p, "none", Some("JWT"), None).unwrap_err(),
        Rejection::AlgNotAllowed
    );
    assert_eq!(
        header_of(&p, "ES256", Some("JWT"), None).unwrap_err(),
        Rejection::TypMismatch
    );
    assert_eq!(
        header_of(&p, "ES256", Some("at+jwt"), None).unwrap_err(),
        Rejection::MissingKid
    );
    assert!(header_of(&p, "ES256", Some("at+jwt"), Some("k1")).is_ok());
}

#[test]
fn header_typ_is_case_sensitive_exact() {
    // SIGN-9・SIGN-10
    let p = policy(TokenKind::Access);
    for typ in ["AT+JWT", "At+Jwt", "application/at+jwt", "at+jwt ", ""] {
        assert_eq!(
            header_of(&p, "ES256", Some(typ), Some("k1")).unwrap_err(),
            Rejection::TypMismatch,
            "{typ:?}"
        );
    }
    let p = policy(TokenKind::Id);
    assert_eq!(
        header_of(&p, "ES256", Some("jwt"), Some("k1")).unwrap_err(),
        Rejection::TypMismatch
    );
}

#[test]
fn header_alg_is_exact_name_and_both_allowed_pass() {
    let p = policy(TokenKind::Id);
    for alg in ["es256", "ES256 ", "HS256", "none", "ES384", ""] {
        assert_eq!(
            header_of(&p, alg, Some("JWT"), Some("k1")).unwrap_err(),
            Rejection::AlgNotAllowed,
            "{alg:?}"
        );
    }
    let both = policy_with(TokenKind::Id, ALGS.to_vec());
    for alg in ["ES256", "RS256"] {
        assert!(header_of(&both, alg, Some("JWT"), Some("k1")).is_ok());
    }
}

// ---- 段 3: 鍵 ----

fn selected_header(kind: TokenKind) -> HeaderChecked {
    let p = policy(kind);
    check_header(&p, jws(kind, claims(kind))).unwrap()
}

#[test]
fn key_selection_rejects_unusable_keys() {
    let h = || selected_header(TokenKind::Id);
    let mut k = key();
    k.kty_matches = false;
    assert_eq!(select_key(h(), &[k]).unwrap_err(), Rejection::UnknownKid);
    let mut k = key();
    k.alg = None;
    assert_eq!(
        select_key(h(), &[k]).unwrap_err(),
        Rejection::KeyAlgMismatch
    );
    // use・kty の不適合は alg の不一致より先に見る
    let mut k = key();
    k.use_sig = false;
    k.alg = None;
    assert_eq!(select_key(h(), &[k]).unwrap_err(), Rejection::UnknownKid);
}

#[test]
fn key_selection_kid_is_exact_match() {
    // SIGN-5
    let h = || selected_header(TokenKind::Id);
    for kid in ["K1", "k", "k1 ", " k1", "k1\0", ""] {
        assert_eq!(
            select_key(h(), &[key_for(kid, AllowedAlg::Es256)]).unwrap_err(),
            Rejection::UnknownKid,
            "{kid:?}"
        );
    }
}

#[test]
fn key_selection_picks_the_single_matching_key() {
    let keys = [
        key_for("k0", AllowedAlg::Rs256),
        key_for("k1", AllowedAlg::Es256),
        key_for("k2", AllowedAlg::Es256),
    ];
    let sel = selected("sig-for-k1", &keys);
    let port = KeyBoundPort::new(AllowedAlg::Es256);
    assert!(verify_signature(sel, &port).is_ok());
    assert_eq!(port.last_kid.borrow().as_deref(), Some("k1"));
}

#[test]
fn key_selection_duplicate_kid_is_malformed_even_if_one_is_unusable() {
    let mut bad = key();
    bad.use_sig = false;
    assert_eq!(
        select_key(selected_header(TokenKind::Id), &[key(), bad]).unwrap_err(),
        Rejection::Malformed
    );
}

// ---- 段 4: 署名の口 ----

fn selected<'a>(sig: &str, keys: &'a [JwkEntry]) -> KeySelected<'a> {
    let p = policy(TokenKind::Id);
    let j = jws_with("ES256", Some("JWT"), Some("k1"), vec![], sig);
    select_key(check_header(&p, j).unwrap(), keys).unwrap()
}

#[test]
fn port_is_not_called_on_alg_mismatch_or_empty_signature() {
    // DPOL-28・DPOL-4: 口の前の検査で止まるときは口を呼ばない。
    let keys = [key()];
    let wrong_alg = KeyBoundPort::new(AllowedAlg::Rs256);
    assert_eq!(
        verify_signature(selected("sig-for-k1", &keys), &wrong_alg).unwrap_err(),
        Rejection::KeyAlgMismatch
    );
    assert_eq!(wrong_alg.calls.get(), 0);
    let port = KeyBoundPort::new(AllowedAlg::Es256);
    assert_eq!(
        verify_signature(selected("", &keys), &port).unwrap_err(),
        Rejection::BadSignature
    );
    assert_eq!(port.calls.get(), 0);
}

#[test]
fn port_is_called_exactly_once() {
    let keys = [key()];
    let ok = KeyBoundPort::new(AllowedAlg::Es256);
    assert!(verify_signature(selected("sig-for-k1", &keys), &ok).is_ok());
    assert_eq!(ok.calls.get(), 1);
    let ng = KeyBoundPort::new(AllowedAlg::Es256);
    assert_eq!(
        verify_signature(selected("sig-for-k2", &keys), &ng).unwrap_err(),
        Rejection::BadSignature
    );
    assert_eq!(ng.calls.get(), 1);
}

// ---- 段 5: クレーム ----

#[test]
fn every_required_claim_missing_is_rejected() {
    // SIGN-11
    for kind in KINDS {
        for name in kind.required_claims() {
            assert_eq!(
                run_valid_sig(kind, with_claim(kind, name, None)).err(),
                Some(Rejection::MissingClaim),
                "{kind:?} {name}"
            );
        }
    }
}

#[test]
fn every_forbidden_claim_present_is_rejected() {
    // SIGN-11
    for kind in KINDS {
        for name in kind.forbidden_claims() {
            assert_eq!(
                run_valid_sig(kind, with_claim(kind, name, Some(s("x")))).err(),
                Some(Rejection::ForbiddenClaim),
                "{kind:?} {name}"
            );
        }
    }
}

#[test]
fn forbidden_is_reported_before_missing() {
    let k = TokenKind::Access;
    let mut c = with_claim(k, "jti", None);
    c.push(("nonce".into(), s("n")));
    assert_eq!(run_valid_sig(k, c).err(), Some(Rejection::ForbiddenClaim));
}

#[test]
fn exp_boundary_has_no_leeway() {
    // SIGN-17: exp <= now は拒否。
    for kind in KINDS {
        for exp in [NOW, NOW - 1, i64::MIN] {
            assert_eq!(
                run_valid_sig(kind, with_claim(kind, "exp", Some(ClaimValue::Int(exp)))).err(),
                Some(Rejection::Expired),
                "{kind:?} {exp}"
            );
        }
        for exp in [NOW + 1, i64::MAX] {
            assert!(
                run_valid_sig(kind, with_claim(kind, "exp", Some(ClaimValue::Int(exp)))).is_ok(),
                "{kind:?} {exp}"
            );
        }
    }
}

#[test]
fn iss_is_exact_string_match() {
    for kind in KINDS {
        for bad in [
            s("https://issuer.example/"),
            s("HTTPS://issuer.example"),
            s(""),
            ClaimValue::Int(1),
            ClaimValue::Other,
        ] {
            assert_eq!(
                run_valid_sig(kind, with_claim(kind, "iss", Some(bad))).err(),
                Some(Rejection::IssMismatch),
                "{kind:?}"
            );
        }
    }
}

#[test]
fn aud_shapes() {
    // SIGN-5: 空の配列・合わない値だけの配列は不一致、文字列でも配列でもない形は malformed。
    let k = TokenKind::Access;
    let arr = |v: &[&str]| ClaimValue::StrArray(v.iter().map(|x| SecretString::new(*x)).collect());
    for bad in [arr(&[]), arr(&["a", "b"]), s("SVC"), s("svc ")] {
        assert_eq!(
            run_valid_sig(k, with_claim(k, "aud", Some(bad))).err(),
            Some(Rejection::AudMismatch)
        );
    }
    for bad in [
        ClaimValue::Int(1),
        ClaimValue::Other,
        ClaimValue::Object(vec![SecretString::new(AUD)]),
    ] {
        assert_eq!(
            run_valid_sig(k, with_claim(k, "aud", Some(bad))).err(),
            Some(Rejection::Malformed)
        );
    }
    assert!(run_valid_sig(k, with_claim(k, "aud", Some(arr(&["a", AUD])))).is_ok());
    for kind in KINDS {
        assert_eq!(
            run_valid_sig(kind, with_claim(kind, "aud", None)).err(),
            Some(Rejection::MissingClaim)
        );
    }
}

#[test]
fn iat_must_be_integer() {
    for kind in KINDS {
        for bad in [s("1"), ClaimValue::Other, ClaimValue::StrArray(vec![])] {
            assert_eq!(
                run_valid_sig(kind, with_claim(kind, "iat", Some(bad))).err(),
                Some(Rejection::Malformed),
                "{kind:?}"
            );
        }
    }
}

#[test]
fn string_claims_must_be_non_empty_strings() {
    // クレームの形: あるものだけ見る。
    let bad_values = || {
        vec![
            s(""),
            ClaimValue::Int(1),
            ClaimValue::StrArray(vec![SecretString::new("x")]),
        ]
    };
    for kind in KINDS {
        for name in ["sub", "sid", "jti", "client_id", "scope"] {
            if !claims(kind).iter().any(|(n, _)| n == name) {
                continue;
            }
            for bad in bad_values() {
                assert_eq!(
                    run_valid_sig(kind, with_claim(kind, name, Some(bad))).err(),
                    Some(Rejection::Malformed),
                    "{kind:?} {name}"
                );
            }
        }
    }
}

#[test]
fn logout_events_shapes() {
    // OCL-55・Back-Channel Logout 1.0 の 2.4
    let k = TokenKind::Logout;
    for bad in [s("x"), ClaimValue::Other, ClaimValue::Int(1)] {
        assert_eq!(
            run_valid_sig(k, with_claim(k, "events", Some(bad))).err(),
            Some(Rejection::Malformed)
        );
    }
    assert_eq!(
        run_valid_sig(k, with_claim(k, "events", Some(ClaimValue::Object(vec![])))).err(),
        Some(Rejection::MissingClaim)
    );
    let both = ClaimValue::Object(vec![
        SecretString::new("other"),
        SecretString::new(BACKCHANNEL_LOGOUT_EVENT),
    ]);
    assert!(run_valid_sig(k, with_claim(k, "events", Some(both))).is_ok());
}

#[test]
fn logout_accepts_sub_alone() {
    let k = TokenKind::Logout;
    let mut c = with_claim(k, "sid", None);
    c.push(("sub".into(), s("x")));
    assert!(run_valid_sig(k, c).is_ok());
}

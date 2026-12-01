//! `SigningAlg` の選択の試験（TASK-347 1/8。SIGN-1・SIGN-2・SIGN-8 の選択の部分、OCL-14）。
//! 期待は実装から導かず、試験側のリテラルで持つ。3,000 件の発行・検証や署名長の試験は後続の段が持つ。

use fandhe_auth_core::signing_alg::SigningAlg;

/// wildcard の腕が無い `match`。列挙子が 2 つであることを、コンパイルで固定する。
fn label(a: SigningAlg) -> &'static str {
    match a {
        SigningAlg::Es256 => "es",
        SigningAlg::Rs256 => "rs",
    }
}

#[test]
fn unspecified_registration_selects_es256() {
    assert_eq!(SigningAlg::for_registration(None), SigningAlg::Es256);
    assert_eq!(SigningAlg::DEFAULT, SigningAlg::Es256);
}

#[test]
fn explicit_es256_selects_es256() {
    assert_eq!(
        SigningAlg::for_registration(Some(SigningAlg::Es256)),
        SigningAlg::Es256
    );
}

#[test]
fn explicit_rs256_selects_rs256() {
    assert_eq!(
        SigningAlg::for_registration(Some(SigningAlg::Rs256)),
        SigningAlg::Rs256
    );
}

#[test]
fn selection_never_crosses_methods() {
    for a in SigningAlg::ALL {
        assert_eq!(SigningAlg::for_registration(Some(a)), a);
    }
}

#[test]
fn header_names_are_exact() {
    assert_eq!(SigningAlg::Es256.header_name(), "ES256");
    assert_eq!(SigningAlg::Rs256.header_name(), "RS256");
}

#[test]
fn header_names_are_distinct() {
    assert_ne!(
        SigningAlg::Es256.header_name(),
        SigningAlg::Rs256.header_name()
    );
}

#[test]
fn all_contains_exactly_two_methods() {
    assert_eq!(SigningAlg::ALL.len(), 2);
    let mut names: Vec<&str> = SigningAlg::ALL.iter().map(|a| a.header_name()).collect();
    names.sort_unstable();
    assert_eq!(names, ["ES256", "RS256"]);
    for forbidden in ["none", "HS256", "HS384", "HS512", "ES384", "EdDSA", "es256"] {
        assert!(!names.contains(&forbidden));
    }
}

#[test]
fn exhaustive_match_fixes_two_variants() {
    assert_eq!(label(SigningAlg::Es256), "es");
    assert_eq!(label(SigningAlg::Rs256), "rs");
}

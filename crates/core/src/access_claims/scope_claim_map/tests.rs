use super::super::standard_claims::STANDARD_SCOPE_CLAIM_NAMES;
use super::*;

fn cfg(entries: &[(&str, &[&str])]) -> ScopeClaimMapConfig {
    ScopeClaimMapConfig::for_test(entries)
}

#[test]
fn default_is_empty_for_every_standard_scope() {
    let m = ScopeClaimMap::load(&ScopeClaimMapConfig::default()).unwrap();
    assert!(m.is_empty());
    for scope in ["openid", "profile", "email", "address", "phone"] {
        assert_eq!(m.claims_for(scope).count(), 0);
    }
    let total: usize = ["profile", "email", "address", "phone"]
        .iter()
        .map(|s| {
            m.claims_for(s)
                .filter(|c| STANDARD_SCOPE_CLAIM_NAMES.contains(c))
                .count()
        })
        .sum();
    assert_eq!(total, 0);
}

#[test]
fn nonempty_config_is_loaded() {
    let m = ScopeClaimMap::load(&cfg(&[("profile", &["name", "locale"]), ("x", &[])])).unwrap();
    assert!(!m.is_empty());
    let mut got: Vec<&str> = m.claims_for("profile").collect();
    got.sort_unstable();
    assert_eq!(got, ["locale", "name"]);
    assert_eq!(m.claims_for("email").count(), 0);
    assert_eq!(m.claims_for("x").count(), 0);
}

#[test]
fn rejects_each_invalid_case_without_leaking_input() {
    let secret = "zz-secret-name";
    let cases: Vec<(ScopeClaimMapConfig, ScopeClaimMapError)> = vec![
        (
            cfg(&[("", &["a"])]),
            ScopeClaimMapError::InvalidScope { index: 0 },
        ),
        (
            cfg(&[("a b", &["a"])]),
            ScopeClaimMapError::InvalidScope { index: 0 },
        ),
        (
            cfg(&[("a\"b", &["a"])]),
            ScopeClaimMapError::InvalidScope { index: 0 },
        ),
        (
            cfg(&[("a\\b", &["a"])]),
            ScopeClaimMapError::InvalidScope { index: 0 },
        ),
        (
            cfg(&[("openid", &["a"])]),
            ScopeClaimMapError::ReservedScope { index: 0 },
        ),
        (
            cfg(&[("p", &["a"]), ("p", &["b"])]),
            ScopeClaimMapError::DuplicateScope { index: 1 },
        ),
        (
            cfg(&[("p", &[""])]),
            ScopeClaimMapError::InvalidClaim { index: 0 },
        ),
        (
            cfg(&[("p", &["a", "a"])]),
            ScopeClaimMapError::DuplicateClaim { index: 0 },
        ),
        (
            cfg(&[("p", &["iss"])]),
            ScopeClaimMapError::ReservedClaim { index: 0 },
        ),
        (
            cfg(&[("p", &["SUB"])]),
            ScopeClaimMapError::ReservedClaim { index: 0 },
        ),
        (
            cfg(&[("p", &["auth_time"])]),
            ScopeClaimMapError::ReservedClaim { index: 0 },
        ),
        (
            cfg(&[("p", &["https://i.example/claims/auth_event_id"])]),
            ScopeClaimMapError::ReservedClaim { index: 0 },
        ),
        (
            cfg(&[("p", &["https://i.example/claims/AUTH_EVENT_ID"])]),
            ScopeClaimMapError::ReservedClaim { index: 0 },
        ),
        (
            cfg(&[("p", &["Groups"])]),
            ScopeClaimMapError::ReservedClaim { index: 0 },
        ),
        (
            cfg(&[("p", &["x/role_admin"])]),
            ScopeClaimMapError::ReservedClaim { index: 0 },
        ),
        (
            cfg(&[("ok", &["a"]), (secret, &["tenant_id"])]),
            ScopeClaimMapError::ReservedClaim { index: 1 },
        ),
    ];
    for (config, expected) in cases {
        let err = ScopeClaimMap::load(&config).unwrap_err();
        assert_eq!(err, expected);
        assert!(!format!("{err:?}").contains(secret));
    }
}

#[test]
fn injected_profile_table_maps_exactly_one_claim() {
    let m =
        ScopeClaimMap::load(&ScopeClaimMapConfig::for_test(&[("profile", &["locale"])])).unwrap();
    assert!(!m.is_empty());
    assert_eq!(m.claims_for("profile").collect::<Vec<_>>(), ["locale"]);
    for scope in ["openid", "email", "address", "phone", "unknown"] {
        assert_eq!(m.claims_for(scope).count(), 0);
    }
}

#[test]
fn injected_table_is_still_validated_by_load() {
    assert_eq!(
        ScopeClaimMap::load(&ScopeClaimMapConfig::for_test(&[("profile", &["sub"])])).err(),
        Some(ScopeClaimMapError::ReservedClaim { index: 0 })
    );
    assert_eq!(
        ScopeClaimMap::load(&ScopeClaimMapConfig::for_test(&[("openid", &["a"])])).err(),
        Some(ScopeClaimMapError::ReservedScope { index: 0 })
    );
}

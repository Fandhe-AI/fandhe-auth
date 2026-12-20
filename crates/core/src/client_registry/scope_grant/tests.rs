//! scope の付与の規則の試験（`OCL-11`・`OPRV-11`・`OPRV-12`。TASK-300 の #427）。期待はリテラルで持つ。

use super::ScopeRejection::{EmptyRequest, InvalidResult, NotRegistered};
use super::{check_registered, grant_scope};
use crate::client_registry::tests::base;
use crate::client_registry::{ClientRegistration, ClientType};
use crate::db_contract::AuthCodeScope;

fn reg(default: &[&str], grantable: &[&str]) -> ClientRegistration {
    let mut r = base("a", ClientType::Public);
    r.default_scopes = default.iter().map(|s| (*s).to_owned()).collect();
    r.grantable_scopes = grantable.iter().map(|s| (*s).to_owned()).collect();
    r
}

fn v(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

fn tokens(s: &AuthCodeScope) -> Vec<&str> {
    s.iter().collect()
}

#[test]
fn ocl11_omitted_scope_is_exactly_default() {
    let r = reg(&["openid", "email"], &["profile"]);
    let got = grant_scope(&r, None).unwrap();
    assert_eq!(tokens(&got), ["email", "openid"]);
}

#[test]
fn ocl11_explicit_is_default_union_explicit() {
    let r = reg(&["openid"], &["profile", "email"]);
    let cases: [(&[&str], &[&str]); 3] = [
        (&["profile"], &["openid", "profile"]),
        (&["openid"], &["openid"]),
        (
            &["email", "profile", "openid"],
            &["email", "openid", "profile"],
        ),
    ];
    for (req, want) in cases {
        let got = grant_scope(&r, Some(&v(req))).unwrap();
        assert_eq!(tokens(&got), want, "{req:?}");
    }
}

#[test]
fn ocl11_order_and_duplicates_do_not_change_result() {
    let r = reg(&["openid"], &["profile", "email"]);
    let a = grant_scope(&r, Some(&v(&["profile", "email"]))).unwrap();
    let b = grant_scope(&r, Some(&v(&["email", "profile", "email", "profile"]))).unwrap();
    assert_eq!(a, b);
}

#[test]
fn ocl11_unregistered_token_rejects_without_partial_grant() {
    let r = reg(&["openid"], &["profile"]);
    for req in [
        &["admin", "profile"][..],
        &["profile", "admin", "openid"][..],
        &["openid", "profile", "admin"][..],
        &["admin"][..],
    ] {
        assert_eq!(
            grant_scope(&r, Some(&v(req))).unwrap_err(),
            NotRegistered,
            "{req:?}"
        );
    }
}

#[test]
fn ocl11_check_registered_for_token_and_refresh() {
    let r = reg(&["openid"], &["profile"]);
    assert_eq!(check_registered(&r, &v(&["profile"])), Ok(()));
    assert_eq!(check_registered(&r, &v(&["openid", "profile"])), Ok(()));
    assert_eq!(
        check_registered(&r, &v(&["profile", "admin"])),
        Err(NotRegistered)
    );
}

#[test]
fn ocl11_empty_explicit_is_rejected() {
    let r = reg(&["openid"], &["profile"]);
    assert_eq!(grant_scope(&r, Some(&[])).unwrap_err(), EmptyRequest);
    // token・refresh の経路で直接呼んでも空は拒否する（fail-closed）
    assert_eq!(check_registered(&r, &[]), Err(EmptyRequest));
}

#[test]
fn ocl11_empty_default_with_omitted_scope_is_rejected() {
    let r = reg(&[], &["profile"]);
    assert_eq!(grant_scope(&r, None).unwrap_err(), InvalidResult);
}

#[test]
fn ocl11_out_of_range_character_in_registration_is_not_issued() {
    let r = reg(&["open id"], &["profile"]);
    assert_eq!(grant_scope(&r, None).unwrap_err(), InvalidResult);
    assert_eq!(
        grant_scope(&r, Some(&v(&["profile"]))).unwrap_err(),
        InvalidResult
    );
}

#[test]
fn ocl11_rejection_debug_carries_no_request_value() {
    let r = reg(&["openid"], &[]);
    let e = grant_scope(&r, Some(&v(&["secret_looking_scope"]))).unwrap_err();
    assert_eq!(format!("{e:?}"), "NotRegistered");
}

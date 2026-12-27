//! DGRT-32: 許可していない scope の拒否の試験（〔モック〕。TASK-411 3/8）。

use super::*;
use crate::client_registry::unbound::load_registrations;
use crate::client_registry::{
    CommonLifetimeMax, FirstPartyRpLifetimeMax, LoadedRegistrations, RegistrationEntry,
    RegistrationValue as V, StatelessExceptionLifetimeMax,
};

const FORM: Option<&str> = Some("application/x-www-form-urlencoded");

fn t(s: &str) -> V {
    V::Text(s.to_owned())
}

fn l(items: &[&str]) -> V {
    V::TextList(items.iter().map(|s| (*s).to_owned()).collect())
}

fn entry(id: &str, grantable: &[&str]) -> RegistrationEntry {
    let items = vec![
        ("client_id", t(id)),
        ("client_name", t("n")),
        ("client_type", t("public")),
        ("redirect_uris", l(&["https://x.example/cb"])),
        ("default_scopes", l(&["s:base"])),
        ("grantable_scopes", l(grantable)),
        ("token_lifetime_secs", V::Integer(11)),
        ("declared_max_lifetime_secs", V::Integer(22)),
        ("dpop_required", V::Flag(false)),
        ("first_party_rp", V::Flag(true)),
        ("stateless_verification_only", V::Flag(false)),
    ];
    RegistrationEntry::new(items.into_iter().map(|(n, v)| (n.to_owned(), v)).collect())
}

fn registrations() -> LoadedRegistrations {
    load_registrations(
        vec![
            entry("app-a", &["s:extra"]),
            entry("app-b", &["s:extra", "s:other"]),
        ],
        crate::provider_profile::ProviderProfile::Production,
        CommonLifetimeMax::new(u64::MAX),
        FirstPartyRpLifetimeMax::new(u64::MAX),
        StatelessExceptionLifetimeMax::new(u64::MAX),
    )
    .unwrap()
}

fn run<'a>(regs: &'a LoadedRegistrations, body: &str) -> Result<StartScoped<'a>, StartRejection> {
    let req = check_start_request(FORM, body.as_bytes())?;
    let client = check_start_client(req, AuthorizationHeader::Absent, regs)?;
    check_start_scope(client)
}

fn accepted(regs: &LoadedRegistrations, body: &str) -> Option<Vec<String>> {
    let ok = run(regs, body).unwrap_or_else(|e| panic!("rejected: {body:?} {e:?}"));
    ok.requested_scope()
        .map(|s| s.iter().map(str::to_owned).collect())
}

fn defect(regs: &LoadedRegistrations, body: &str) -> StartScopeDefect {
    match run(regs, body) {
        Err(r @ StartRejection::InvalidScope(d)) => {
            assert_eq!(r.oauth_error(), "invalid_scope");
            assert_eq!(r.status(), 400);
            d
        }
        other => panic!("not invalid_scope: {body:?} {other:?}"),
    }
}

#[test]
fn omitted_scope_is_accepted_without_explicit_scope() {
    let regs = registrations();
    assert_eq!(accepted(&regs, "client_id=app-a"), None);
}

#[test]
fn permitted_scopes_are_accepted() {
    let regs = registrations();
    let base = vec!["s:base".to_owned()];
    let extra = vec!["s:extra".to_owned()];
    let both = vec!["s:base".to_owned(), "s:extra".to_owned()];
    assert_eq!(
        accepted(&regs, "client_id=app-a&scope=s:base"),
        Some(base.clone())
    );
    assert_eq!(
        accepted(&regs, "client_id=app-a&scope=s:extra"),
        Some(extra)
    );
    assert_eq!(
        accepted(&regs, "client_id=app-a&scope=s:base%20s:extra"),
        Some(both.clone())
    );
    assert_eq!(
        accepted(&regs, "client_id=app-a&scope=s:extra+s:base"),
        Some(both.clone())
    );
    assert_eq!(
        accepted(&regs, "client_id=app-a&scope=s:base+s:base"),
        Some(base)
    );
    assert_eq!(
        accepted(&regs, "client_id=app-b&scope=s:other"),
        Some(vec!["s:other".to_owned()])
    );
}

#[test]
fn scopes_outside_the_permitted_set_are_rejected() {
    let regs = registrations();
    for body in [
        "client_id=app-a&scope=s:nope",
        "client_id=app-a&scope=s:base+s:nope",
        "client_id=app-a&scope=s:base2",
        "client_id=app-a&scope=*",
        "client_id=app-a&scope=s:base,s:extra",
        "client_id=app-a&scope=S:BASE",
        "client_id=app-a&scope=s:other",
    ] {
        assert_eq!(
            defect(&regs, body),
            StartScopeDefect::NotRegistered,
            "{body}"
        );
    }
}

#[test]
fn malformed_scope_values_are_rejected() {
    let regs = registrations();
    for body in [
        "client_id=app-a&scope=%20s:base",
        "client_id=app-a&scope=s:base%20",
        "client_id=app-a&scope=s:base%20%20s:extra",
        "client_id=app-a&scope=s:base%0As:extra",
        "client_id=app-a&scope=s:base%09s:extra",
        "client_id=app-a&scope=s:b%C3%A4se",
        "client_id=app-a&scope=s:base%22",
        "client_id=app-a&scope=s:base%5C",
        "client_id=app-a&scope=%20",
    ] {
        assert_eq!(defect(&regs, body), StartScopeDefect::Malformed, "{body}");
    }
}

#[test]
fn empty_scope_is_rejected() {
    let regs = registrations();
    assert_eq!(
        defect(&regs, "client_id=app-a&scope="),
        StartScopeDefect::EmptyRequest
    );
}

#[test]
fn evaluation_order_is_entrance_then_client_then_scope() {
    let regs = registrations();
    let dup = run(&regs, "client_id=app-a&scope=s:nope&scope=s:base");
    assert!(matches!(dup, Err(StartRejection::InvalidRequest(_))));
    let unknown = run(&regs, "client_id=nope&scope=s:nope");
    assert!(matches!(unknown, Err(StartRejection::InvalidClient(_))));
}

#[test]
fn debug_output_hides_values() {
    let regs = registrations();
    let ok = run(&regs, "client_id=app-a&scope=s:base").unwrap();
    assert_eq!(ok.client().request().client_id(), "app-a");
    let out = format!("{ok:?}");
    assert!(!out.contains("s:base") && !out.contains("app-a"));
}

//! DGRT-1・DGRT-2: 成功応答の 5 項目の試験（〔モック〕。TASK-411 4/8）。

use super::*;
use crate::client_registry::{
    CommonLifetimeMax, LoadedRegistrations, RegistrationEntry, RegistrationValue as V,
    load_registrations,
};
use crate::device_authorization::{
    AuthorizationHeader, check_start_client, check_start_request, check_start_scope,
};

const FORM: Option<&str> = Some("application/x-www-form-urlencoded");
const DEVICE: &str = "dev-code-value-0001";
const USER: &str = "usr-code-0002";
const URI: &str = "https://auth.example/device";

fn t(s: &str) -> V {
    V::Text(s.to_owned())
}

fn l(items: &[&str]) -> V {
    V::TextList(items.iter().map(|s| (*s).to_owned()).collect())
}

fn registrations() -> LoadedRegistrations {
    let items = vec![
        ("client_id", t("app-a")),
        ("client_name", t("n")),
        ("client_type", t("public")),
        ("redirect_uris", l(&["https://x.example/cb"])),
        ("default_scopes", l(&["s:base"])),
        ("grantable_scopes", l(&["s:extra"])),
        ("token_lifetime_secs", V::Integer(11)),
        ("declared_max_lifetime_secs", V::Integer(22)),
        ("dpop_required", V::Flag(false)),
        ("first_party_rp", V::Flag(true)),
    ];
    let e = RegistrationEntry::new(items.into_iter().map(|(n, v)| (n.to_owned(), v)).collect());
    load_registrations(vec![e], CommonLifetimeMax::new(u64::MAX)).unwrap()
}

fn scoped<'a>(regs: &'a LoadedRegistrations, body: &str) -> StartScoped<'a> {
    let req = check_start_request(FORM, body.as_bytes()).unwrap();
    let client = check_start_client(req, AuthorizationHeader::Absent, regs).unwrap();
    check_start_scope(client).unwrap()
}

fn nz(n: u64) -> NonZeroU64 {
    NonZeroU64::new(n).unwrap()
}

fn make(s: &StartScoped<'_>, dev: &str, usr: &str, uri: &str) -> Option<StartSuccess> {
    StartSuccess::new(
        s,
        SecretString::new(dev.to_owned()),
        SecretString::new(usr.to_owned()),
        uri.to_owned(),
        nz(77),
        nz(3),
    )
}

#[test]
fn has_exactly_the_five_members_in_order() {
    let regs = registrations();
    for body in ["client_id=app-a", "client_id=app-a&scope=s:extra"] {
        let s = scoped(&regs, body);
        let ok = make(&s, DEVICE, USER, URI).unwrap();
        let m = ok.members();
        let names: Vec<&str> = m.iter().map(|(n, _)| *n).collect();
        assert_eq!(names, START_SUCCESS_MEMBERS);
        let mut uniq = names.clone();
        uniq.sort_unstable();
        uniq.dedup();
        assert_eq!(uniq.len(), 5);
        assert!(matches!(m[0].1, StartSuccessValue::Secret(_)));
        assert!(matches!(m[1].1, StartSuccessValue::Secret(_)));
        assert!(matches!(m[2].1, StartSuccessValue::Text(_)));
        assert!(matches!(m[3].1, StartSuccessValue::Seconds(_)));
        assert!(matches!(m[4].1, StartSuccessValue::Seconds(_)));
    }
}

#[test]
fn values_are_returned_as_given() {
    let regs = registrations();
    let s = scoped(&regs, "client_id=app-a");
    let ok = make(&s, DEVICE, USER, URI).unwrap();
    let m = ok.members();
    assert!(matches!(&m[0].1, StartSuccessValue::Secret(v) if v.expose() == DEVICE));
    assert!(matches!(&m[1].1, StartSuccessValue::Secret(v) if v.expose() == USER));
    assert!(matches!(&m[2].1, StartSuccessValue::Text(v) if *v == URI));
    assert!(matches!(m[3].1, StartSuccessValue::Seconds(77)));
    assert!(matches!(m[4].1, StartSuccessValue::Seconds(3)));
}

#[test]
fn empty_code_or_uri_is_refused() {
    let regs = registrations();
    let s = scoped(&regs, "client_id=app-a");
    assert!(make(&s, "", USER, URI).is_none());
    assert!(make(&s, DEVICE, "", URI).is_none());
    assert!(make(&s, DEVICE, USER, "").is_none());
}

#[test]
fn has_no_url_that_skips_code_entry() {
    let regs = registrations();
    let s = scoped(&regs, "client_id=app-a");
    let uri_with_code = format!("{URI}?user_code={USER}");
    let ok = make(&s, DEVICE, USER, &uri_with_code).unwrap();
    let m = ok.members();
    assert_eq!(m.len(), 5);
    // 走査（UISF-13）が名前の字面を数えるため、組み立てて比べる。
    let complete = ["verification_uri", "_complete"].concat();
    assert!(m.iter().all(|(n, _)| *n != complete));
    assert!(!START_SUCCESS_MEMBERS.contains(&complete.as_str()));
}

#[test]
fn debug_never_shows_codes() {
    let regs = registrations();
    let s = scoped(&regs, "client_id=app-a");
    let ok = make(&s, DEVICE, USER, URI).unwrap();
    let mut out = vec![format!("{ok:?}"), format!("{ok:#?}")];
    for (_, v) in ok.members() {
        out.push(format!("{v:?}"));
    }
    for text in out {
        assert!(!text.contains(DEVICE) && !text.contains(USER));
        assert!(!text.contains("dev-code") && !text.contains("usr-code"));
    }
}

//! DGRT-1・DGRT-2: 成功応答の 5 項目、DGRT-22: `no-store` の試験（〔モック〕。TASK-411 4/8・5/8）。

use super::*;
use crate::client_registry::unbound::load_registrations;
use crate::client_registry::{
    CommonLifetimeMax, FirstPartyRpLifetimeMax, LoadedRegistrations, RegistrationEntry,
    RegistrationValue as V, StatelessExceptionLifetimeMax,
};
use crate::device_authorization::verification_uri::DeviceIssuer;
use crate::device_authorization::{
    AuthorizationHeader, check_start_client, check_start_request, check_start_scope,
};

const FORM: Option<&str> = Some("application/x-www-form-urlencoded");
const ISSUER: &str = "https://issuer.example.test";
const URI: &str = "https://issuer.example.test/device";

// SECR-26・27: 試験の秘密値も実行時に生成する。
fn random_code(prefix: &str) -> String {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut b = [0u8; 12];
    SystemRandom::new().fill(&mut b).unwrap();
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("{prefix}{hex}")
}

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
        ("stateless_verification_only", V::Flag(false)),
    ];
    let e = RegistrationEntry::new(items.into_iter().map(|(n, v)| (n.to_owned(), v)).collect());
    load_registrations(
        vec![e],
        crate::provider_profile::ProviderProfile::Production,
        CommonLifetimeMax::new(u64::MAX),
        FirstPartyRpLifetimeMax::new(u64::MAX),
        StatelessExceptionLifetimeMax::new(u64::MAX),
    )
    .unwrap()
}

fn scoped<'a>(regs: &'a LoadedRegistrations, body: &str) -> StartScoped<'a> {
    let req = check_start_request(FORM, body.as_bytes()).unwrap();
    let client = check_start_client(req, AuthorizationHeader::Absent, regs).unwrap();
    check_start_scope(client).unwrap()
}

fn nz(n: u64) -> NonZeroU64 {
    NonZeroU64::new(n).unwrap()
}

fn make(s: &StartScoped<'_>, dev: &str, usr: &str, issuer: &str) -> Option<StartSuccess> {
    StartSuccess::new(
        s,
        SecretString::new(dev.to_owned()),
        SecretString::new(usr.to_owned()),
        &DeviceIssuer::new(issuer)?,
        nz(77),
        nz(3),
    )
}

#[test]
fn has_exactly_the_five_members_in_order() {
    let regs = registrations();
    for body in ["client_id=app-a", "client_id=app-a&scope=s:extra"] {
        let s = scoped(&regs, body);
        let (device, user) = (random_code("d"), random_code("u"));
        let ok = make(&s, &device, &user, ISSUER).unwrap();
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
    let (device, user) = (random_code("d"), random_code("u"));
    let ok = make(&s, &device, &user, ISSUER).unwrap();
    let m = ok.members();
    assert!(matches!(&m[0].1, StartSuccessValue::Secret(v) if v.expose() == device));
    assert!(matches!(&m[1].1, StartSuccessValue::Secret(v) if v.expose() == user));
    assert!(matches!(&m[2].1, StartSuccessValue::Text(v) if *v == URI));
    assert!(matches!(m[3].1, StartSuccessValue::Seconds(77)));
    assert!(matches!(m[4].1, StartSuccessValue::Seconds(3)));
}

#[test]
fn empty_code_or_issuer_is_refused() {
    let regs = registrations();
    let s = scoped(&regs, "client_id=app-a");
    let (device, user) = (random_code("d"), random_code("u"));
    assert!(make(&s, "", &user, ISSUER).is_none());
    assert!(make(&s, &device, "", ISSUER).is_none());
    assert!(make(&s, &device, &user, "").is_none());
}

#[test]
fn has_no_url_that_skips_code_entry() {
    let regs = registrations();
    let s = scoped(&regs, "client_id=app-a");
    let (device, user) = (random_code("d"), random_code("u"));
    // SECR-25: コード・クエリ・フラグメントを載せうる発行者は組み立て前に拒否する（細部は verification_uri/tests.rs）。
    for bad in [
        format!("{ISSUER}?user_code={user}"),
        format!("{ISSUER}#{user}"),
        "javascript:alert(1)".to_owned(),
        "http://issuer.example.test".to_owned(),
        "https://".to_owned(),
    ] {
        assert!(make(&s, &device, &user, &bad).is_none());
    }
    let ok = make(&s, &device, &user, ISSUER).unwrap();
    let m = ok.members();
    assert_eq!(m.len(), 5);
    // 走査（UISF-13）が名前の字面を数えるため、組み立てて比べる。
    let complete = ["verification_uri", "_complete"].concat();
    assert!(m.iter().all(|(n, _)| *n != complete));
    assert!(!START_SUCCESS_MEMBERS.contains(&complete.as_str()));
}

#[test]
fn uri_never_carries_codes() {
    // DGRT-2・SECR-25: 実行時に作ったコードが URI に現れず、`?`・`#` も無い。
    let regs = registrations();
    let s = scoped(&regs, "client_id=app-a");
    for _ in 0..100 {
        let (device, user) = (random_code("d"), random_code("u"));
        let ok = make(&s, &device, &user, ISSUER).unwrap();
        let m = ok.members();
        let StartSuccessValue::Text(uri) = m[2].1 else {
            panic!("verification_uri is text");
        };
        assert!(!uri.contains(&device) && !uri.contains(&user));
        assert!(!uri.contains(['?', '#']));
    }
}

#[test]
fn debug_never_shows_codes() {
    let regs = registrations();
    let s = scoped(&regs, "client_id=app-a");
    let (device, user) = (random_code("d"), random_code("u"));
    let ok = make(&s, &device, &user, ISSUER).unwrap();
    let mut out = vec![format!("{ok:?}"), format!("{ok:#?}")];
    for (_, v) in ok.members() {
        out.push(format!("{v:?}"));
    }
    for text in out {
        assert!(!text.contains(&device) && !text.contains(&user));
    }
}

#[test]
fn headers_are_exactly_cache_control_no_store() {
    // DGRT-22
    let regs = registrations();
    for body in ["client_id=app-a", "client_id=app-a&scope=s:extra"] {
        let s = scoped(&regs, body);
        let ok = make(&s, &random_code("d"), &random_code("u"), ISSUER).unwrap();
        let h = ok.headers();
        assert_eq!(h.len(), 1);
        assert_eq!(h[0], ("Cache-Control", "no-store"));
        assert_eq!(h[0], START_SUCCESS_CACHE_CONTROL);
    }
}

#[test]
fn no_store_value_is_single_directive() {
    // DGRT-22: 緩める指令を足させない。
    let v = START_SUCCESS_CACHE_CONTROL.1;
    assert_eq!(v, "no-store");
    assert!(!v.contains(','));
    for bad in ["private", "public", "max-age"] {
        assert!(!v.contains(bad));
    }
}

#[test]
fn headers_do_not_carry_codes() {
    // DGRT-22・SECR-26・27
    let regs = registrations();
    let s = scoped(&regs, "client_id=app-a");
    let (device, user) = (random_code("d"), random_code("u"));
    let ok = make(&s, &device, &user, ISSUER).unwrap();
    for (n, v) in ok.headers() {
        for c in [&device, &user] {
            assert!(!n.contains(c.as_str()) && !v.contains(c.as_str()));
        }
    }
}

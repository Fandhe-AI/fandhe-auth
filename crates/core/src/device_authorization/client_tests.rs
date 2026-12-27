//! DGRT-31: 未知のクライアントとクライアント認証の拒否の試験（〔モック〕。TASK-411 2/8）。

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

fn entry(id: &str, ty: &str) -> RegistrationEntry {
    let mut items = vec![
        ("client_id", t(id)),
        ("client_name", t("n")),
        ("client_type", t(ty)),
        ("redirect_uris", l(&["https://x.example/cb"])),
        ("default_scopes", l(&["openid"])),
        ("grantable_scopes", l(&["openid"])),
        ("token_lifetime_secs", V::Integer(11)),
        ("declared_max_lifetime_secs", V::Integer(22)),
        ("dpop_required", V::Flag(false)),
        ("first_party_rp", V::Flag(true)),
        ("stateless_verification_only", V::Flag(false)),
    ];
    if ty == "confidential" {
        items.push(("token_endpoint_auth_method", t("private_key_jwt")));
        items.push(("verification_keys", l(&["jwk"])));
    }
    RegistrationEntry::new(items.into_iter().map(|(n, v)| (n.to_owned(), v)).collect())
}

fn registrations() -> LoadedRegistrations {
    load_registrations(
        vec![entry("pub-1", "public"), entry("conf-1", "confidential")],
        crate::provider_profile::ProviderProfile::Production,
        CommonLifetimeMax::new(u64::MAX),
        FirstPartyRpLifetimeMax::new(u64::MAX),
        StatelessExceptionLifetimeMax::new(u64::MAX),
    )
    .unwrap()
}

fn run<'a>(
    regs: &'a LoadedRegistrations,
    body: &str,
    auth: AuthorizationHeader,
) -> Result<StartClient<'a>, StartRejection> {
    let req = check_start_request(FORM, body.as_bytes()).expect("entrance");
    check_start_client(req, auth, regs)
}

fn defect(regs: &LoadedRegistrations, body: &str, auth: AuthorizationHeader) -> StartClientDefect {
    match run(regs, body, auth) {
        Err(r @ StartRejection::InvalidClient(d)) => {
            assert_eq!(r.oauth_error(), "invalid_client");
            assert_eq!(r.status(), 401);
            d
        }
        other => panic!("not rejected: {body:?} {other:?}"),
    }
}

#[test]
fn unknown_client_is_rejected_by_exact_match() {
    let regs = registrations();
    for body in [
        "client_id=nope",
        "client_id=PUB-1",
        "client_id=pub-1%20",
        "client_id=%20pub-1",
        "client_id=pub",
        "client_id=pub-11",
    ] {
        assert_eq!(
            defect(&regs, body, AuthorizationHeader::Absent),
            StartClientDefect::UnknownClient,
            "{body}"
        );
    }
}

#[test]
fn credentials_on_public_client_are_rejected() {
    let regs = registrations();
    let with_header = defect(&regs, "client_id=pub-1", AuthorizationHeader::Present);
    assert_eq!(with_header, StartClientDefect::CredentialsPresented);
    for body in [
        "client_id=pub-1&client_secret=v",
        "client_id=pub-1&client_secret=",
        "client_id=pub-1&client_secret",
        "client_id=pub-1&client_assertion=v",
        "client_id=pub-1&client_assertion=",
        "client_id=pub-1&client_assertion_type=x",
        "client_id=pub-1&client_assertion_type",
        "client_id=pub-1&client%5Fsecret=v",
    ] {
        assert_eq!(
            defect(&regs, body, AuthorizationHeader::Absent),
            StartClientDefect::CredentialsPresented,
            "{body}"
        );
    }
}

#[test]
fn confidential_client_is_rejected() {
    let regs = registrations();
    for auth in [AuthorizationHeader::Absent, AuthorizationHeader::Present] {
        for body in ["client_id=conf-1", "client_id=conf-1&client_secret=v"] {
            assert_eq!(
                defect(&regs, body, auth),
                StartClientDefect::NotPublicClient
            );
        }
    }
}

#[test]
fn public_client_without_credentials_is_accepted() {
    let regs = registrations();
    let ok = run(
        &regs,
        "client_id=pub-1&scope=openid",
        AuthorizationHeader::Absent,
    )
    .unwrap();
    assert_eq!(ok.registration().client_id().as_str(), "pub-1");
    assert_eq!(ok.request().client_id(), "pub-1");
    assert_eq!(
        ok.request().param("scope").map(SecretString::expose),
        Some("openid")
    );
}

#[test]
fn entrance_rejection_stays_invalid_request() {
    assert_eq!(
        check_start_request(FORM, b"client_secret=v")
            .unwrap_err()
            .status(),
        400
    );
}

#[test]
fn debug_output_has_no_values() {
    let regs = registrations();
    let ok = run(
        &regs,
        "client_id=pub-1&scope=zzscope",
        AuthorizationHeader::Absent,
    )
    .unwrap();
    let shown = format!("{ok:?}");
    assert_eq!(shown, "StartClient { .. }");
    let rej = format!(
        "{:?}",
        defect(&regs, "client_id=nope", AuthorizationHeader::Absent)
    );
    assert!(!rej.contains("nope"));
}

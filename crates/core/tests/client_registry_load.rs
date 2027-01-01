//! 登録の読み込みの公開の入口の試験（公開 API だけを使う。`SESS-25`・`OCL-7`・`SECR-11`・`SECR-23`）。
//! 本番の設定の拒否の負の試験を含む（`OPRV-73`）。
//! 数値は試験の値で要件の値ではない。〔仮想〕の確認で、行を確定にしない（`ACPT-7`）。

use std::time::Duration;

use fandhe_auth_core::auth_config::{AuthConfig, ConfigErrorKind, ValidConfig};
use fandhe_auth_core::client_registry::{
    CommonLifetimeMax, FirstPartyRpLifetimeMax, LoadedRegistrations, RegistrationEntry,
    RegistrationLifetimeLimits, RegistrationLoadError, RegistrationLoadErrorKind as Kind,
    RegistrationValue as V, StatelessExceptionLifetimeMax, load_registrations,
};
use fandhe_auth_secret::SecretString;

const SESSION: i64 = 3_600;

fn config() -> ValidConfig {
    auth_config().validate().expect("valid config")
}

fn auth_config() -> AuthConfig {
    let m = Duration::from_secs(60);
    AuthConfig::new()
        .with_max_partition(m)
        .with_first_passkey_grant_ttl(m * 10)
        .with_status_probe_interval(m)
        .with_status_snapshot_max_age(m * 2)
        .with_external_login_flow_ttl(m * 5)
        .with_outbox_lease(m)
        .with_rp_iat_future_tolerance(m)
        .with_client_assertion_max_lifetime(m)
        .with_session_absolute_lifetime(Duration::from_secs(SESSION.unsigned_abs()))
}

fn limits(common: u64) -> RegistrationLifetimeLimits {
    RegistrationLifetimeLimits::new(
        CommonLifetimeMax::new(common),
        FirstPartyRpLifetimeMax::new(u64::MAX),
        StatelessExceptionLifetimeMax::new(u64::MAX),
    )
}

fn text(s: &str) -> V {
    V::Text(s.to_owned())
}

fn list(v: &[&str]) -> V {
    V::TextList(v.iter().map(|s| (*s).to_owned()).collect())
}

fn items(id: &str, lifetime: i64, declared: i64) -> Vec<(String, V)> {
    [
        ("client_id", text(id)),
        ("client_name", text("Example App")),
        ("client_type", text("public")),
        ("redirect_uris", list(&["https://app.example/cb"])),
        ("default_scopes", list(&["openid"])),
        ("grantable_scopes", list(&[])),
        ("token_lifetime_secs", V::Integer(lifetime)),
        ("declared_max_lifetime_secs", V::Integer(declared)),
        ("dpop_required", V::Flag(false)),
        ("first_party_rp", V::Flag(false)),
        ("stateless_verification_only", V::Flag(false)),
    ]
    .into_iter()
    .map(|(n, v)| (n.to_owned(), v))
    .collect()
}

fn with(mut base: Vec<(String, V)>, name: &str, value: V) -> Vec<(String, V)> {
    base.retain(|(n, _)| n != name);
    base.push((name.to_owned(), value));
    base
}

fn load(
    common: u64,
    entries: Vec<Vec<(String, V)>>,
) -> Result<LoadedRegistrations, RegistrationLoadError> {
    let entries = entries.into_iter().map(RegistrationEntry::new).collect();
    load_registrations(&config(), limits(common), entries)
}

fn shape(e: &RegistrationLoadError) -> (Option<usize>, Option<&'static str>, Kind) {
    (e.index(), e.item(), e.kind())
}

fn rejected(entries: Vec<Vec<(String, V)>>) -> (Option<usize>, Option<&'static str>, Kind) {
    shape(&load(u64::MAX, entries).expect_err("must reject"))
}

const LIFETIME: Option<&str> = Some("token_lifetime_secs");

#[test]
fn lifetime_and_declared_max_boundaries() {
    assert!(load(100, vec![items("a", 100, 100)]).is_ok());
    let e = load(100, vec![items("a", 61, 60)]).expect_err("over declared");
    assert_eq!(shape(&e), (Some(0), LIFETIME, Kind::ExceedsLifetimeLimit));
    let e = load(100, vec![items("a", 60, 101)]).expect_err("over common");
    assert_eq!(
        shape(&e),
        (
            Some(0),
            Some("declared_max_lifetime_secs"),
            Kind::ExceedsLifetimeLimit
        )
    );
}

#[test]
fn sess25_session_lifetime_boundary_rejects_the_whole_input() {
    let ok = load(u64::MAX, vec![items("a", SESSION, SESSION)]).expect("boundary");
    assert_eq!(ok.len(), 1);
    assert!(!ok.is_empty());
    let got = rejected(vec![
        items("a", 60, 60),
        items("b", SESSION + 1, SESSION + 1),
    ]);
    assert_eq!(got, (Some(1), LIFETIME, Kind::ExceedsLifetimeLimit));
}

#[test]
fn ocl10_unmarked_registration_over_l_is_rejected() {
    let load_with_l = |lifetime: i64| {
        load_registrations(
            &config(),
            RegistrationLifetimeLimits::new(
                CommonLifetimeMax::new(u64::MAX),
                FirstPartyRpLifetimeMax::new(300),
                StatelessExceptionLifetimeMax::new(u64::MAX),
            ),
            vec![RegistrationEntry::new(items("a", lifetime, lifetime))],
        )
    };
    assert!(load_with_l(300).is_ok());
    let e = load_with_l(301).expect_err("over L");
    assert_eq!(shape(&e), (Some(0), LIFETIME, Kind::ExceedsLifetimeLimit));
}

#[test]
fn zero_lifetime_is_rejected_and_one_is_accepted() {
    assert!(load(u64::MAX, vec![items("a", 1, 1)]).is_ok());
    let got = rejected(vec![items("a", 0, 60)]);
    assert_eq!(got, (Some(0), LIFETIME, Kind::InvalidItem));
}

#[test]
fn empty_redirect_uris_and_empty_input_are_accepted() {
    let e = with(items("a", 60, 60), "redirect_uris", list(&[]));
    assert!(load(u64::MAX, vec![e]).is_ok());
    assert!(load(u64::MAX, Vec::new()).expect("empty").is_empty());
}

#[test]
fn the_public_entry_uses_the_production_profile() {
    let e = with(
        items("a", 60, 60),
        "backchannel_logout_uri",
        text("http://localhost/bcl"),
    );
    assert_eq!(
        rejected(vec![e]),
        (Some(0), Some("backchannel_logout_uri"), Kind::RejectedValue)
    );
}

#[test]
fn oprv8_non_https_redirect_uri_is_rejected_at_the_public_entry() {
    for uri in [
        "http://localhost/cb",
        "http://127.0.0.1/cb",
        "http://[::1]/cb",
        "http://app.example.com/cb",
        "com.example.app:/cb",
    ] {
        let e = with(items("a", 60, 60), "redirect_uris", list(&[uri]));
        assert_eq!(
            rejected(vec![e]),
            (Some(0), Some("redirect_uris"), Kind::RejectedValue),
            "{uri}"
        );
    }
}

#[test]
fn ocl19_allow_post_true_is_rejected_at_the_public_entry() {
    let allowed = with(items("a", 60, 60), "allow_post", V::Flag(false));
    assert!(load(u64::MAX, vec![allowed]).is_ok());
    let denied = with(items("a", 60, 60), "allow_post", V::Flag(true));
    assert_eq!(
        rejected(vec![denied]),
        (Some(0), Some("allow_post"), Kind::RejectedValue)
    );
}

#[test]
fn each_reachable_kind_has_its_position_and_item() {
    let mut missing = items("a", 60, 60);
    missing.retain(|(n, _)| n != "dpop_required");
    let mut repeated = items("a", 60, 60);
    repeated.push(("dpop_required".to_owned(), V::Flag(false)));
    let mut unknown = items("a", 60, 60);
    unknown.push(("jwks_uri".to_owned(), text("https://app.example/jwks")));
    assert_eq!(
        rejected(vec![missing]),
        (Some(0), Some("dpop_required"), Kind::MissingItem)
    );
    assert_eq!(
        rejected(vec![repeated]),
        (Some(0), Some("dpop_required"), Kind::RepeatedItem)
    );
    assert_eq!(rejected(vec![unknown]), (Some(0), None, Kind::UnknownItem));
    assert_eq!(
        rejected(vec![items("a", 60, 60), items("a", 60, 60)]),
        (Some(1), Some("client_id"), Kind::RepeatedClientId)
    );
    let combo = with(
        items("a", 60, 60),
        "token_endpoint_auth_method",
        text("private_key_jwt"),
    );
    assert_eq!(
        rejected(vec![combo]),
        (
            Some(0),
            Some("token_endpoint_auth_method"),
            Kind::RejectedCombination
        )
    );
}

#[test]
fn input_values_never_appear_in_errors_or_debug_output() {
    // SECR-23: 秘密値らしい値は実行時に組み立てる。
    let marker: String = ['z', 'q', 'x', '7'].iter().cycle().take(20).collect();
    let mut unknown = items("a", 60, 60);
    unknown.push((marker.clone(), text(&marker)));
    let bad_type = with(items("a", 60, 60), "client_type", text(&marker));
    let secret = with(
        items("a", 60, 60),
        "client_secret_hash",
        V::Secret(SecretString::new(marker.clone())),
    );
    let mut outputs = Vec::new();
    for e in [unknown, bad_type, secret] {
        let e = load(u64::MAX, vec![e]).expect_err("must reject");
        outputs.push(format!("{e} {e:?} {e:#?}"));
    }
    let entry = RegistrationEntry::new(items(&marker, 60, 60));
    outputs.push(format!("{entry:?} {entry:#?}"));
    let value = text(&marker);
    outputs.push(format!("{value:?} {value:#?}"));
    let loaded = load(u64::MAX, vec![items(&marker, 60, 60)]).expect("loads");
    outputs.push(format!("{loaded:?} {loaded:#?}"));
    let l = limits(7_654_321);
    outputs.push(format!("{l:?} {l:#?}"));
    for out in outputs {
        assert!(!out.contains(&marker), "value leaked");
        assert!(!out.contains("7654321"), "limit leaked");
    }
}

// 本番の設定の拒否（`OPRV-73`）。開発を明示しない公開の入口は本番で、発行者が localhost でも緩めない。

const ISSUERS: [&str; 2] = ["https://issuer.example.test", "https://localhost"];

/// 発行者を設定した 2 つの構成で読み、位置 0 の同じ拒否になり、`input` とその宛先が誤りに出ないことを見る。
fn assert_rejected_in_production(
    registration: impl Fn() -> Vec<(String, V)>,
    item: &'static str,
    message: &str,
    input: Option<&str>,
) {
    for issuer in ISSUERS {
        let config = auth_config()
            .with_provider_issuer(issuer)
            .validate()
            .expect("valid issuer");
        // 対照: 同じ設定で、全て https の登録は通る。
        let control = with(
            items("a", 60, 60),
            "backchannel_logout_uri",
            text("https://rp.example/bcl"),
        );
        let control = vec![RegistrationEntry::new(control)];
        assert!(
            load_registrations(&config, limits(u64::MAX), control).is_ok(),
            "{issuer}"
        );
        let entry = RegistrationEntry::new(registration());
        let e = load_registrations(&config, limits(u64::MAX), vec![entry])
            .expect_err(input.unwrap_or(item));
        assert_eq!(
            shape(&e),
            (Some(0), Some(item), Kind::RejectedValue),
            "{issuer} {input:?}"
        );
        assert_eq!(e.to_string(), message, "{issuer} {input:?}");
        if let Some(input) = input {
            let authority = input
                .split_once("//")
                .and_then(|(_, rest)| rest.split('/').next())
                .filter(|a| !a.is_empty())
                .unwrap_or(input);
            let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
            let out = format!("{e} {e:?} {e:#?}");
            assert!(
                !out.contains(input) && !out.contains(authority) && !out.contains(host),
                "{out}"
            );
        }
    }
}

fn assert_redirect_uri_rejected(uri: &str, why: &str) {
    assert_rejected_in_production(
        || with(items("a", 60, 60), "redirect_uris", list(&[uri])),
        "redirect_uris",
        &format!("registration 0: rejected item redirect_uris: {why}"),
        Some(uri),
    );
}

#[test]
fn oprv73_non_https_issuer_never_yields_a_config_to_load_with() {
    let validate = |issuer: &str| auth_config().with_provider_issuer(issuer).validate();
    assert!(validate("https://auth.example.test").is_ok());
    for issuer in [
        "http://auth.example.test",
        "http://localhost",
        "http://localhost:8080",
        "http://a.localhost",
        "http://127.0.0.1",
        // `[::1]` は https でも拒否する形なので、scheme の検査の確かめにはならない。
        "http://[::1]",
    ] {
        let e = validate(issuer).expect_err(issuer);
        assert_eq!(
            (e.item(), e.kind()),
            ("provider_issuer", ConfigErrorKind::NotAllowed),
            "{issuer}"
        );
        assert_eq!(e.to_string(), "invalid provider_issuer: not allowed");
        assert!(!format!("{e:?}").contains(issuer), "{issuer}");
    }
}

#[test]
fn oprv73_non_loopback_http_redirect_uri_is_rejected_in_production() {
    for uri in [
        "http://app.example.com/cb",
        "http://192.168.1.10/cb",
        "http://203.0.113.5/cb",
        "http://[fd00::1]/cb",
        "http://0.0.0.0/cb",
    ] {
        assert_redirect_uri_rejected(uri, "must be an https URL");
    }
    // 2 件目の拒否は位置 1 で全体を拒否する。
    let good = items("a", 60, 60);
    let bad = with(
        items("b", 60, 60),
        "redirect_uris",
        list(&["http://app.example.com/cb"]),
    );
    assert_eq!(
        rejected(vec![good, bad]),
        (Some(1), Some("redirect_uris"), Kind::RejectedValue)
    );
}

#[test]
fn oprv73_loopback_http_redirect_uri_is_rejected_in_production() {
    for uri in [
        "http://127.0.0.1/cb",
        "http://127.0.0.1:8080/cb",
        "http://[::1]/cb",
        "http://[::1]:8080/cb",
        "http://localhost/cb",
        "http://localhost:8080/cb",
        "http://a.localhost/cb",
        "http://LOCALHOST/cb",
    ] {
        assert_redirect_uri_rejected(uri, "must be an https URL");
    }
}

#[test]
fn oprv73_redirect_uri_that_is_not_an_https_url_is_rejected_in_production() {
    assert_redirect_uri_rejected("com.example.app:/cb", "must be an https URL");
    for uri in [
        "app.example/cb",
        "https:///cb",
        "https://app.example:65536/",
    ] {
        assert_redirect_uri_rejected(uri, "is not a valid URL");
    }
}

#[test]
fn oprv73_allow_post_is_rejected_in_production_regardless_of_the_first_party_mark() {
    for first_party in [true, false] {
        let registration = |allow_post: bool| {
            let base = with(items("a", 60, 60), "first_party_rp", V::Flag(first_party));
            with(base, "allow_post", V::Flag(allow_post))
        };
        assert!(load(u64::MAX, vec![registration(false)]).is_ok());
        assert_rejected_in_production(
            || registration(true),
            "allow_post",
            "registration 0: rejected item allow_post: client_secret_post is not allowed",
            None,
        );
    }
}

#[test]
fn ocl13_non_https_or_userinfo_backchannel_logout_uri_is_rejected_in_production() {
    let registration = |uri: &str| with(items("a", 60, 60), "backchannel_logout_uri", text(uri));
    assert!(load(u64::MAX, vec![registration("https://rp.example/bcl")]).is_ok());
    // SECR-23: ユーザー情報つきの URL は実行時に組み立てる。
    let userinfo = format!("{}://{}@rp.example/bcl", "https", "u:p");
    let http = [
        "http://localhost/bcl",
        "http://localhost:8080/bcl",
        "http://a.localhost/bcl",
        "http://127.0.0.1/bcl",
        "http://rp.example/bcl",
    ]
    .map(|uri| (uri, "must be an https URL"));
    let userinfo = (userinfo.as_str(), "must not contain user information");
    for (uri, why) in http.into_iter().chain([userinfo]) {
        assert_rejected_in_production(
            || registration(uri),
            "backchannel_logout_uri",
            &format!("registration 0: rejected item backchannel_logout_uri: {why}"),
            Some(uri),
        );
    }
}

/// 実装の無さを、実装すると包括 impl と衝突して曖昧になりコンパイルが落ちる形で確かめる。
macro_rules! assert_not_impl {
    ($t:ty: $($bound:tt)+) => {
        const _: fn() = || {
            trait AmbiguousIfImpl<A> {
                fn some_item() {}
            }
            impl<T: ?Sized> AmbiguousIfImpl<()> for T {}
            impl<T: ?Sized + $($bound)+> AmbiguousIfImpl<u8> for T {}
            let _ = <$t as AmbiguousIfImpl<_>>::some_item;
        };
    };
}

macro_rules! assert_closed {
    ($($t:ty),+) => { $(
        assert_not_impl!($t: Default);
        assert_not_impl!($t: serde::Serialize);
        assert_not_impl!($t: serde::de::DeserializeOwned);
    )+ };
}

assert_closed!(
    LoadedRegistrations,
    RegistrationLoadError,
    RegistrationEntry,
    V,
    RegistrationLifetimeLimits,
    CommonLifetimeMax,
    FirstPartyRpLifetimeMax,
    StatelessExceptionLifetimeMax
);
assert_not_impl!(LoadedRegistrations: From<Vec<RegistrationEntry>>);

//! 接続の登録簿を、公開 API だけで使う試験（`PLG-42`・`HOST-8`・`SECR-23`）。名前は仮称。

use std::collections::BTreeSet;

use fandhe_auth_core::external_login::{
    ClientSecretMethod, ConnectionConfig, ConnectionConfigError, ConnectionConfigErrorKind,
    ConnectionId, ConnectionRegistry, ExternalRegistration, OAuthConnectionConfig,
    OidcConnectionConfig, PluginId,
};
use fandhe_auth_core::outbound_http::OutboundAllowlist;
use fandhe_auth_core::plugin_registry::{
    ExternalAuthMethod, PluginContractVersion, PluginDescriptor, PluginRegistry, SubjectSource,
};

const ISSUER: &str = "https://idp.example";
const OWN: &[&str] = &["https://auth.example"];

fn cid(id: &str) -> ConnectionId {
    ConnectionId::new(id).unwrap()
}

fn plugins() -> PluginRegistry {
    let mut registry = PluginRegistry::new();
    for (id, method, source) in [
        ("oidc", ExternalAuthMethod::Oidc, SubjectSource::OidcSub),
        ("oidc-2", ExternalAuthMethod::Oidc, SubjectSource::OidcSub),
        (
            "oauth",
            ExternalAuthMethod::OAuth,
            SubjectSource::OauthStableId,
        ),
    ] {
        let id = PluginId::new(id).unwrap();
        let version = PluginContractVersion::CURRENT;
        let descriptor =
            PluginDescriptor::new_with_subject_source(id, method, version, BTreeSet::new(), source);
        registry.register(descriptor).unwrap();
    }
    registry
}

fn allowlist(id: &str) -> OutboundAllowlist {
    let paths = [
        ".well-known/openid-configuration",
        "authorize",
        "jwks",
        "token",
        "userinfo",
    ];
    let urls = paths.map(|path| format!("{ISSUER}/{path}"));
    OutboundAllowlist::new(cid(id), urls).unwrap()
}

fn oidc_settings(id: &str, issuer: &str) -> OidcConnectionConfig {
    OidcConnectionConfig::new()
        .with_issuer(issuer)
        .with_client_id("example-client")
        .with_id_token_signing_alg("ES256")
        .with_jwks_uri(format!("{ISSUER}/jwks"))
        .with_token_endpoint(format!("{ISSUER}/token"))
        .with_code_challenge_methods(vec!["S256".to_owned()])
        .with_client_secret_method(ClientSecretMethod::ClientSecretBasic)
        .with_authorization_endpoint(format!("{ISSUER}/authorize"))
        .with_redirect_uri(format!("https://rp.example/callback/{id}"))
        .with_allowed_scopes(vec!["openid".to_owned()])
}

fn oidc(id: &str, settings: OidcConnectionConfig) -> ConnectionConfig {
    let plugin = PluginId::new("oidc").unwrap();
    ConnectionConfig::oidc(cid(id), plugin, settings, allowlist(id))
}

fn oauth_settings(id: &str, namespace: &str) -> OAuthConnectionConfig {
    OAuthConnectionConfig::new()
        .with_client_id("example-client")
        .with_authorization_endpoint(format!("{ISSUER}/authorize"))
        .with_token_endpoint(format!("{ISSUER}/token"))
        .with_userinfo_endpoint(format!("{ISSUER}/userinfo"))
        .with_code_challenge_methods(vec!["S256".to_owned()])
        .with_subject_source(SubjectSource::OauthStableId)
        .with_client_secret_method(ClientSecretMethod::ClientSecretPost)
        .with_redirect_uri(format!("https://rp.example/callback/{id}"))
        .with_identity_namespace(namespace)
        .with_allowed_scopes(vec!["profile".to_owned()])
}

fn oauth(id: &str, namespace: &str) -> ConnectionConfig {
    oauth_with(id, oauth_settings(id, namespace))
}

fn oauth_with(id: &str, settings: OAuthConnectionConfig) -> ConnectionConfig {
    let plugin = PluginId::new("oauth").unwrap();
    ConnectionConfig::oauth(cid(id), plugin, settings, allowlist(id))
}

fn named(error: ConnectionConfigError) -> (&'static str, ConnectionConfigErrorKind) {
    (error.item(), error.kind())
}

#[test]
fn plg42_correct_settings_are_loaded_and_readable() {
    let configs = [oidc("a", oidc_settings("a", ISSUER)), oauth("b", "example")];
    let registry = ConnectionRegistry::load(configs, &plugins(), OWN).unwrap();
    let ids: Vec<&str> = registry
        .connection_ids()
        .map(ConnectionId::as_str)
        .collect();
    assert_eq!(ids, ["a", "b"]);
    let loaded = registry.connection(&cid("b")).unwrap();
    assert_eq!(loaded.connection_id(), &cid("b"));
    assert_eq!(loaded.plugin_id().as_str(), "oauth");
    assert_eq!(loaded.method(), ExternalAuthMethod::OAuth);
    assert!(registry.connection(&cid("c")).is_none());
}

// Plugin は検査済みの接続から設定を読む。ほかの方式からは OIDC の設定が出ない。
#[test]
fn plg42_a_loaded_oidc_connection_shows_its_checked_settings() {
    let configs = [oidc("a", oidc_settings("a", ISSUER)), oauth("b", "example")];
    let registry = ConnectionRegistry::load(configs, &plugins(), OWN).unwrap();
    let oidc_connection = registry.connection(&cid("a")).unwrap();
    assert!(oidc_connection.oidc_config() == Some(&oidc_settings("a", ISSUER)));
    let oauth_connection = registry.connection(&cid("b")).unwrap();
    assert!(oauth_connection.oidc_config().is_none());
}

#[test]
fn plg42_missing_duplicate_and_changed_settings_are_rejected() {
    let good = || oidc("a", oidc_settings("a", ISSUER));
    let missing = oidc("b", OidcConnectionConfig::new());
    let rejected = ConnectionRegistry::load([good(), missing], &plugins(), OWN).unwrap_err();
    assert_eq!(rejected.index(), 1);
    assert_eq!(rejected.error().kind(), ConnectionConfigErrorKind::Unset);

    let duplicate = ConnectionRegistry::load([good(), good()], &plugins(), OWN).unwrap_err();
    assert_eq!(
        (duplicate.index(), named(duplicate.error())),
        (1, ("connection_id", ConnectionConfigErrorKind::Duplicate))
    );

    let registry = ConnectionRegistry::load([good()], &plugins(), OWN).unwrap();
    let changed = oidc("a", oidc_settings("a", "https://other.example"));
    let expected = ("issuer", ConnectionConfigErrorKind::Changed);
    let error = registry.validate(changed, &plugins(), OWN).unwrap_err();
    assert_eq!(named(error), expected);
    let changed = oidc("a", oidc_settings("a", "https://other.example"));
    let rejected = registry.load_next([changed], &plugins(), OWN).unwrap_err();
    assert_eq!((rejected.index(), named(rejected.error())), (0, expected));
    assert!(registry.load_next([good()], &plugins(), OWN).is_ok());
}

// 欠けと形の誤りは、その欄の名前で返る。許可リストの側の理由は `allowlist`。
#[test]
fn plg42_errors_name_the_setting_that_caused_them() {
    use ConnectionConfigErrorKind::{NotAllowed, Unset};
    let load = |settings| {
        let rejected =
            ConnectionRegistry::load([oidc("a", settings)], &plugins(), OWN).unwrap_err();
        named(rejected.error())
    };
    let settings = || oidc_settings("a", ISSUER);
    assert_eq!(load(OidcConnectionConfig::new()), ("issuer", Unset));
    for (value, item, kind) in [
        ("", "token_endpoint", Unset),
        ("http://idp.example/token", "token_endpoint", NotAllowed),
        (
            "https://idp.example/token?a=1",
            "token_endpoint",
            NotAllowed,
        ),
        ("https://idp.example/elsewhere", "allowlist", NotAllowed),
    ] {
        let got = load(settings().with_token_endpoint(value));
        assert_eq!(got, (item, kind), "{value}");
    }
    let got = load(settings().with_jwks_uri("https://127.0.0.1/jwks"));
    assert_eq!(got, ("jwks_uri", NotAllowed));
    let other = load(oidc_settings("a", "https://other.example"));
    assert_eq!(other, ("allowlist", NotAllowed));
    let shown = format!(
        "{:?}",
        ConnectionRegistry::load(
            [oidc("a", settings().with_token_endpoint(""))],
            &plugins(),
            OWN
        )
        .unwrap_err()
    );
    assert!(shown.contains("token_endpoint"), "{shown}");
}

// OAuth 2.0 の 3 つの宛先も、欠けと形の誤りはその欄の名前で返る。
#[test]
fn plg42_oauth_errors_name_the_endpoint_that_caused_them() {
    use ConnectionConfigErrorKind::{NotAllowed, Unset};
    let load = |settings| {
        let rejected =
            ConnectionRegistry::load([oauth_with("b", settings)], &plugins(), OWN).unwrap_err();
        named(rejected.error())
    };
    let settings = || oauth_settings("b", "example");
    let form = "https://127.0.0.1/path";
    let got = load(settings().with_authorization_endpoint(form));
    assert_eq!(got, ("authorization_endpoint", NotAllowed));
    let got = load(settings().with_token_endpoint(form));
    assert_eq!(got, ("token_endpoint", NotAllowed));
    let got = load(settings().with_userinfo_endpoint(form));
    assert_eq!(got, ("userinfo_endpoint", NotAllowed));
    let got = load(settings().with_userinfo_endpoint(""));
    assert_eq!(got, ("userinfo_endpoint", Unset));
}

// PLG-42・IDLK-1: 戻り先の重複、名前空間の変更、方式の変更を拒否する。
#[test]
fn plg42_shared_redirect_and_changed_identity_are_rejected() {
    use ConnectionConfigErrorKind::{Changed, Duplicate};
    let shared = oidc_settings("b", ISSUER).with_redirect_uri("https://rp.example/callback/a");
    let configs = [oidc("a", oidc_settings("a", ISSUER)), oidc("b", shared)];
    let rejected = ConnectionRegistry::load(configs, &plugins(), OWN).unwrap_err();
    assert_eq!(named(rejected.error()), ("redirect_uri", Duplicate));

    let registry = ConnectionRegistry::load([oauth("b", "example")], &plugins(), OWN).unwrap();
    let renamed = registry.validate(oauth("b", "renamed"), &plugins(), OWN);
    assert_eq!(named(renamed.unwrap_err()), ("identity_namespace", Changed));
    let switched = registry.validate(oidc("b", oidc_settings("b", ISSUER)), &plugins(), OWN);
    assert_eq!(named(switched.unwrap_err()), ("method", Changed));
}

// PLG-42: 紛らわしい書き方の戻り先は拒否し、誤りに値を出さない。
#[test]
fn plg42_an_ambiguous_redirect_uri_is_refused_without_showing_it() {
    let settings =
        oidc_settings("a", ISSUER).with_redirect_uri("https://rp.example/x/../marker-value");
    let rejected = ConnectionRegistry::load([oidc("a", settings)], &plugins(), OWN).unwrap_err();
    assert_eq!(
        named(rejected.error()),
        ("redirect_uri", ConnectionConfigErrorKind::NotAllowed)
    );
    let shown = format!("{rejected} {rejected:?}");
    assert!(!shown.contains("marker-value"), "{shown}");
}

// SECR-23: OAuth 2.0 の設定の表示にも値が出ない。
#[test]
fn secr23_oauth_settings_debug_shows_no_value() {
    let settings = OAuthConnectionConfig::new()
        .with_client_id("marker-value")
        .with_identity_namespace("marker-value");
    let shown = format!("{settings:?}");
    assert!(!shown.contains("marker-value"), "{shown}");
}

// SECR-23: 誤りと型の表示に、設定の値と接続 ID が出ない。
#[test]
fn secr23_public_errors_and_types_show_no_value() {
    let marker = "marker-value";
    let settings = || oidc_settings(marker, ISSUER).with_client_id(format!("{marker}\n"));
    let config = || oidc(marker, settings());
    let mut shown = format!("{:?} {:?}", config(), settings());
    let rejected = ConnectionRegistry::load([config()], &plugins(), OWN).unwrap_err();
    shown.push_str(&format!("{rejected} {rejected:?} {}", rejected.error()));
    assert!(!shown.contains(marker), "{shown}");
    assert_eq!(
        rejected.error().to_string(),
        "invalid client_id: not allowed"
    );
    assert_eq!(
        rejected.to_string(),
        "connection at index 0: invalid client_id: not allowed"
    );
    let registry = ConnectionRegistry::load(
        [oidc(marker, oidc_settings(marker, ISSUER))],
        &plugins(),
        OWN,
    )
    .unwrap();
    let shown = format!("{registry:?} {:?}", registry.connection(&cid(marker)));
    assert!(!shown.contains(marker), "{shown}");
}

// Plugin の ID の変更は、`validate` と `load_next` の両方が拒否する（`D-2026-12-29-2` の (3)(b)）。
#[test]
fn plg42_changed_plugin_id_is_rejected_by_validate_and_load_next() {
    let with_plugin = |plugin: &str| {
        let plugin = PluginId::new(plugin).unwrap();
        ConnectionConfig::oidc(cid("a"), plugin, oidc_settings("a", ISSUER), allowlist("a"))
    };
    let registry = ConnectionRegistry::load([with_plugin("oidc")], &plugins(), OWN).unwrap();
    // 変更でなければ通る値であることを先に確かめる。
    assert!(ConnectionRegistry::load([with_plugin("oidc-2")], &plugins(), OWN).is_ok());
    let expected = ("plugin_id", ConnectionConfigErrorKind::Changed);
    let error = registry
        .validate(with_plugin("oidc-2"), &plugins(), OWN)
        .unwrap_err();
    assert_eq!(named(error), expected);
    let rejected = registry
        .load_next([with_plugin("oidc-2")], &plugins(), OWN)
        .unwrap_err();
    assert_eq!((rejected.index(), named(rejected.error())), (0, expected));
}

// 保存の型を経て読み直しても、全ての欄が残り、検査を通る（`D-2026-12-29-1` の (3)(s)）。
#[test]
fn plg42_stored_registration_keeps_the_settings_and_is_checked_again() {
    let configs = [oidc("a", oidc_settings("a", ISSUER)), oauth("b", "example")];
    let registry = ConnectionRegistry::load(configs, &plugins(), OWN).unwrap();
    let stored: Vec<ExternalRegistration> = registry
        .connection_ids()
        .map(|id| ExternalRegistration::from_valid(registry.connection(id).unwrap()))
        .collect();
    assert!(*stored[0].config() == oidc("a", oidc_settings("a", ISSUER)));
    assert!(*stored[1].config() == oauth("b", "example"));

    // 読む口だけで組み直せる（保存の実装がする往復）。
    let rebuilt: Vec<ConnectionConfig> = stored
        .iter()
        .map(|r| {
            let c = r.config();
            let list = c.allowlist().unwrap();
            let list =
                OutboundAllowlist::new(list.connection_id().clone(), list.destination_urls())
                    .unwrap();
            let (id, plugin) = (c.connection_id().clone(), c.plugin_id().clone());
            match (c.oidc_config(), c.oauth_config()) {
                (Some(s), None) => ConnectionConfig::oidc(id, plugin, s.clone(), list),
                (None, Some(s)) => ConnectionConfig::oauth(id, plugin, s.clone(), list),
                _ => unreachable!(),
            }
        })
        .collect();
    for (again, before) in rebuilt.iter().zip(&stored) {
        assert!(again == before.config());
    }
    assert!(registry.load_next(rebuilt, &plugins(), OWN).is_ok());

    // 検査に落ちる内容も組み立てられ、読み込みが拒否する。
    let unchecked = ExternalRegistration::from_stored(oidc("a", OidcConnectionConfig::new()));
    assert!(ConnectionRegistry::load([unchecked.into_config()], &plugins(), OWN).is_err());
}

// 宛先の読む口は、渡し直すと同じ許可リストになる形を返す。順序と重複は見ない。
#[test]
fn host8_destination_urls_rebuild_the_same_allowlist() {
    let list = OutboundAllowlist::new(
        cid("a"),
        [
            "HTTPS://IdP.Example:8443/Token",
            "https://idp.example:443/a%20b",
            "https://idp.example",
            "https://idp.example/",
            "https://idp.example/",
        ],
    )
    .unwrap();
    let urls = list.destination_urls();
    assert_eq!(
        urls,
        [
            "https://idp.example",
            "https://idp.example/",
            "https://idp.example/a%20b",
            "https://idp.example:8443/Token",
        ]
    );
    assert!(OutboundAllowlist::new(cid("a"), urls).unwrap() == list);
}

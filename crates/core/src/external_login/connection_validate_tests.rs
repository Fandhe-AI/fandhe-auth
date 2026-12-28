//! 接続の登録の検査の入口の試験（`PLG-42`）。値は試験専用の合成で、要件の値ではない。

use super::connection_check::{ConnectionConfigError, ConnectionConfigErrorKind as Kind};
use super::connection_validate::{
    ConnectionConfig, MethodConfig, ValidConnection, check_connection_for_test,
    check_rows_with_config_for_test, refuse_saml, validate_connection,
};
use super::method_check::{CheckId, CheckItem, CheckStage, ContractSuite, method_check_table};
use super::oauth_connection_check::OAuthConnectionConfig;
use super::oidc_connection_check::OidcConnectionConfig;
use super::saml_connection_check::SamlConnectionConfig;
use super::{ClientSecretMethod, ConnectionId, PluginId};
use crate::outbound_http::{OutboundAllowlist, OutboundMethod, OutboundRequest};
use crate::plugin_registry::{
    ExternalAuthMethod, PluginContractVersion, PluginDescriptor, PluginRegistry, SubjectSource,
};
use std::collections::BTreeSet;

const ISSUER: &str = "https://idp.example/tenant";
const DISCOVERY: &str = "https://idp.example/tenant/.well-known/openid-configuration";
const JWKS: &str = "https://keys.example/jwks";
const TOKEN: &str = "https://idp.example/token";
const AUTHORIZATION: &str = "https://idp.example/authorize";
const USERINFO: &str = "https://api.example/userinfo";
const OWN: &[&str] = &["https://auth.example"];
const REDIRECT: &str = "https://rp.example/callback";
const NAMESPACE: &str = "https://api.example";

fn cid(value: &str) -> ConnectionId {
    ConnectionId::new(value).unwrap()
}

fn pid(value: &str) -> PluginId {
    PluginId::new(value).unwrap()
}

fn descriptor(id: &str, method: ExternalAuthMethod) -> PluginDescriptor {
    PluginDescriptor::new(
        pid(id),
        method,
        PluginContractVersion::CURRENT,
        BTreeSet::new(),
    )
}

/// OIDC と OAuth 2.0 の Plugin を 1 つずつ持つ登録簿。
pub(super) fn plugins() -> PluginRegistry {
    let mut r = PluginRegistry::new();
    r.register(descriptor("p-oidc", ExternalAuthMethod::Oidc))
        .unwrap();
    r.register(descriptor("p-oauth", ExternalAuthMethod::OAuth))
        .unwrap();
    r
}

fn oidc_parts() -> OidcConnectionConfig {
    OidcConnectionConfig {
        issuer: Some(ISSUER.to_owned()),
        client_id: Some("client-a".to_owned()),
        id_token_signing_alg: Some("RS256".to_owned()),
        jwks_uri: Some(JWKS.to_owned()),
        token_endpoint: Some(TOKEN.to_owned()),
        code_challenge_methods: vec!["S256".to_owned()],
        client_secret_method: Some(ClientSecretMethod::ClientSecretBasic),
        authorization_endpoint: Some(AUTHORIZATION.to_owned()),
        redirect_uri: Some(REDIRECT.to_owned()),
    }
}

fn oauth_parts() -> OAuthConnectionConfig {
    OAuthConnectionConfig {
        client_id: Some("client-a".to_owned()),
        authorization_endpoint: Some(AUTHORIZATION.to_owned()),
        token_endpoint: Some(TOKEN.to_owned()),
        userinfo_endpoint: Some(USERINFO.to_owned()),
        code_challenge_methods: vec!["S256".to_owned()],
        subject_source: Some(SubjectSource::OauthStableId),
        client_secret_method: Some(ClientSecretMethod::ClientSecretPost),
        redirect_uri: Some(REDIRECT.to_owned()),
        identity_namespace: Some(NAMESPACE.to_owned()),
    }
}

fn saml_parts() -> SamlConnectionConfig {
    SamlConnectionConfig {
        idp_entity_id: Some("https://idp.example/entity".to_owned()),
        idp_verification_key: Some("synthetic-verification-key".to_owned()),
        signing_alg: Some("synthetic-alg".to_owned()),
        sp_audience: Some("https://sp.example/entity".to_owned()),
        acs_url: Some("https://sp.example/acs".to_owned()),
    }
}

fn allow(conn: &str, urls: &[&str]) -> OutboundAllowlist {
    OutboundAllowlist::new(cid(conn), urls).unwrap()
}

fn connection(conn: &str, plugin: &str, method: MethodConfig) -> ConnectionConfig {
    ConnectionConfig {
        connection_id: cid(conn),
        plugin_id: pid(plugin),
        method,
    }
}

fn oidc_with(conn: &str, config: OidcConnectionConfig) -> ConnectionConfig {
    let allowlist = allow(conn, &[DISCOVERY, JWKS, TOKEN]);
    connection(conn, "p-oidc", MethodConfig::Oidc { config, allowlist })
}

/// 検査を通る OIDC の接続。
pub(super) fn oidc(conn: &str) -> ConnectionConfig {
    oidc_with(conn, oidc_parts())
}

fn oauth(conn: &str) -> ConnectionConfig {
    oauth_with(conn, oauth_parts())
}

fn oauth_with(conn: &str, config: OAuthConnectionConfig) -> ConnectionConfig {
    let allowlist = allow(conn, &[AUTHORIZATION, TOKEN, USERINFO]);
    let method = MethodConfig::OAuth { config, allowlist };
    connection(conn, "p-oauth", method)
}

fn saml(config: SamlConnectionConfig) -> ConnectionConfig {
    connection("conn-s", "p-saml", MethodConfig::Saml(config))
}

fn run(config: ConnectionConfig) -> Result<ValidConnection, ConnectionConfigError> {
    validate_connection(config, &plugins(), OWN)
}

fn error(item: CheckId, kind: Kind) -> ConnectionConfigError {
    ConnectionConfigError { item, kind }
}

fn run_saml(config: SamlConnectionConfig, own: &[&str]) -> Result<(), ConnectionConfigError> {
    let d = descriptor("p-saml", ExternalAuthMethod::Saml);
    check_connection_for_test(&saml(config), Some(&d), own)
}

#[test]
fn plg42_complete_oidc_and_oauth_connections_become_valid() {
    let valid = run(oidc("conn-a")).unwrap();
    assert_eq!(valid.connection_id(), &cid("conn-a"));
    assert_eq!(valid.plugin_id(), &pid("p-oidc"));
    let MethodConfig::Oidc { config, allowlist } = valid.method_config() else {
        panic!("method changed");
    };
    assert_eq!(config.issuer.as_deref(), Some(ISSUER));
    let request = OutboundRequest::new(OutboundMethod::Get, JWKS);
    assert!(allowlist.check(&request).is_ok());

    let valid = run(oauth("conn-b")).unwrap();
    assert_eq!(valid.method_config().method(), ExternalAuthMethod::OAuth);
}

#[test]
fn plg42_blank_connection_id_is_rejected_for_every_method() {
    let expected = error(CheckId::ConnectionId, Kind::Unset);
    for id in [" ", " \t\n", "\u{3000}"] {
        for config in [oidc(id), oauth(id)] {
            assert_eq!(run(config).unwrap_err(), expected, "{id:?}");
        }
        let mut config = saml(saml_parts());
        config.connection_id = cid(id);
        let d = descriptor("p-saml", ExternalAuthMethod::Saml);
        let got = check_connection_for_test(&config, Some(&d), OWN);
        assert_eq!(got, Err(expected), "saml {id:?}");
    }
    // 前後に空白がある ID は、切り詰めずそのまま持つ。
    let valid = run(oidc(" conn-a ")).unwrap();
    assert_eq!(valid.connection_id(), &cid(" conn-a "));
}

#[test]
fn plg23_unregistered_plugin_is_rejected() {
    let mut c = oidc("conn-a");
    c.plugin_id = pid("unknown");
    let got = run(c).unwrap_err();
    assert_eq!(got, error(CheckId::PluginId, Kind::NotAllowed));
}

#[test]
fn plg43_descriptor_method_mismatch_is_rejected_both_ways() {
    for (mut config, plugin) in [(oidc("conn-a"), "p-oauth"), (oauth("conn-b"), "p-oidc")] {
        config.plugin_id = pid(plugin);
        let got = run(config).unwrap_err();
        let expected = error(CheckId::DescriptorMethodConsistency, Kind::NotAllowed);
        assert_eq!(got, expected, "{plugin}");
    }
}

#[test]
fn plg29_external_issuer_equal_to_own_issuer_is_rejected() {
    let expected = error(CheckId::SelfIssuerCollision, Kind::NotAllowed);
    for own in [
        ISSUER,
        "https://idp.example/tenant/",
        "https://IDP.Example/tenant",
        "HTTPS://idp.example/tenant",
        "https://idp.example:443/tenant",
        "https://idp.example:0443/tenant",
        "https://idp.example:/tenant",
        " https://idp.example/tenant\n",
    ] {
        let got = validate_connection(oidc("conn-a"), &plugins(), &["https://a.example", own]);
        assert_eq!(got.unwrap_err(), expected, "{own:?}");
        let mut parts = saml_parts();
        parts.idp_entity_id = Some(ISSUER.to_owned());
        assert_eq!(run_saml(parts, &[own]), Err(expected), "saml {own:?}");
    }
}

#[test]
fn plg29_opaque_saml_entity_id_is_compared_as_is() {
    let mut parts = saml_parts();
    parts.idp_entity_id = Some("urn:example:idp".to_owned());
    let expected = error(CheckId::SelfIssuerCollision, Kind::NotAllowed);
    assert_eq!(run_saml(parts, &["urn:example:idp"]), Err(expected));
}

#[test]
fn plg29_lookalike_issuers_are_not_rejected() {
    for own in [
        "https://idp.example",
        "https://idp.example/tenant2",
        "https://idp.example/Tenant",
        "https://idp.example.test/tenant",
        "https://idp.example:8443/tenant",
        "http://idp.example/tenant",
    ] {
        let got = validate_connection(oidc("conn-a"), &plugins(), &[own]);
        assert!(got.is_ok(), "{own}");
    }
}

#[test]
fn plg29_missing_own_issuers_reject_every_method() {
    let expected = error(CheckId::SelfIssuerCollision, Kind::Unset);
    let lists: [&[&str]; 3] = [&[], &[""], &["https://auth.example", "  "]];
    for own in lists {
        for config in [oidc("conn-a"), oauth("conn-b")] {
            let got = validate_connection(config, &plugins(), own);
            assert_eq!(got.unwrap_err(), expected, "{own:?}");
        }
        assert_eq!(run_saml(saml_parts(), own), Err(expected), "{own:?}");
    }
}

#[test]
fn plg42_specific_errors_keep_their_item_through_the_entry() {
    type Break = fn(&mut OidcConnectionConfig);
    let cases: [(CheckId, Kind, Break); 6] = [
        (CheckId::Issuer, Kind::Unset, |c| c.issuer = None),
        (CheckId::ClientId, Kind::Unset, |c| {
            c.client_id = Some(" \t".to_owned())
        }),
        (CheckId::PkceS256Support, Kind::Unset, |c| {
            c.code_challenge_methods.clear()
        }),
        (CheckId::PkceS256Support, Kind::NotAllowed, |c| {
            c.code_challenge_methods = vec!["plain".to_owned()]
        }),
        (CheckId::AllowedSigningAlgorithms, Kind::Unset, |c| {
            c.id_token_signing_alg = None
        }),
        (CheckId::ClientSecretMethod, Kind::Unset, |c| {
            c.client_secret_method = None
        }),
    ];
    for (item, kind, break_it) in cases {
        let mut parts = oidc_parts();
        break_it(&mut parts);
        let got = run(oidc_with("conn-a", parts)).unwrap_err();
        assert_eq!(got, error(item, kind), "{item:?}");
    }
}

#[test]
fn host8_allowlist_outside_or_of_another_connection_is_rejected() {
    let expected = error(CheckId::DestinationAllowlist, Kind::NotAllowed);
    let lists = [
        allow("conn-a", &[DISCOVERY, JWKS]),
        allow("conn-other", &[DISCOVERY, JWKS, TOKEN]),
    ];
    for allowlist in lists {
        let method = MethodConfig::Oidc {
            config: oidc_parts(),
            allowlist,
        };
        let got = run(connection("conn-a", "p-oidc", method)).unwrap_err();
        assert_eq!(got, expected);
    }
}

#[test]
fn plg42_complete_saml_connection_is_rejected_at_the_signing_alg() {
    let expected = error(CheckId::AllowedSigningAlgorithms, Kind::NotAllowed);
    assert_eq!(run_saml(saml_parts(), OWN), Err(expected));
}

// 署名方式の候補に値が入っても、SAML の接続は合格しない。
#[test]
fn plg42_saml_connection_with_a_known_alg_name_is_still_rejected() {
    for alg in ["RS256", "ES256"] {
        let mut parts = saml_parts();
        parts.signing_alg = Some(alg.to_owned());
        assert!(run_saml(parts, OWN).is_err(), "{alg}");
    }
}

#[test]
fn plg42_saml_missing_items_are_rejected_in_table_order() {
    type Break = fn(&mut SamlConnectionConfig);
    // 署名方式の候補が空なので、表で後ろの 2 項目の欠けは署名方式の行が先に拒む。
    let alg = (CheckId::AllowedSigningAlgorithms, Kind::NotAllowed);
    let cases: [(Break, (CheckId, Kind)); 5] = [
        (
            |c| c.idp_entity_id = None,
            (CheckId::IdpEntityId, Kind::Unset),
        ),
        (
            |c| c.idp_verification_key = None,
            (CheckId::IdpVerificationKey, Kind::Unset),
        ),
        (
            |c| c.signing_alg = None,
            (CheckId::AllowedSigningAlgorithms, Kind::Unset),
        ),
        (|c| c.sp_audience = None, alg),
        (|c| c.acs_url = None, alg),
    ];
    for (break_it, (item, kind)) in cases {
        let mut parts = saml_parts();
        break_it(&mut parts);
        assert_eq!(run_saml(parts, OWN), Err(error(item, kind)), "{item:?}");
    }
}

#[test]
fn plg42_saml_is_refused_even_when_its_own_items_pass() {
    let expected = error(CheckId::ConfigCheck, Kind::MethodNotRegistrable);
    assert_eq!(refuse_saml(Ok(())), Err(expected));
    let specific = error(CheckId::AcsUrl, Kind::Unset);
    assert_eq!(refuse_saml(Err(specific)), Err(specific));
}

#[test]
fn plg42_saml_connection_cannot_pass_through_the_public_shape_of_the_entry() {
    // SAML の Plugin は登録できないので、入口では Plugin の行で拒まれる。
    let got = run(saml(saml_parts())).unwrap_err();
    assert_eq!(got, error(CheckId::PluginId, Kind::NotAllowed));
}

#[test]
fn plg42_common_cases_cover_the_common_registration_rows_of_every_method() {
    let covered = [
        CheckId::ConnectionId,
        CheckId::PluginId,
        CheckId::DescriptorMethodConsistency,
        CheckId::SelfIssuerCollision,
        CheckId::ConfigCheck,
    ];
    for method in [
        ExternalAuthMethod::Oidc,
        ExternalAuthMethod::OAuth,
        ExternalAuthMethod::Saml,
    ] {
        let rows: Vec<CheckId> = method_check_table(method)
            .common
            .iter()
            .filter(|r| r.stage == CheckStage::Registration)
            .map(|r| r.id)
            .collect();
        assert_eq!(rows, covered, "{method:?}");
    }
}

#[test]
fn plg43_common_row_without_a_check_is_rejected() {
    let rows = [CheckItem {
        id: CheckId::Issuer,
        stage: CheckStage::Registration,
        suite: ContractSuite::Common,
        refs: &[],
    }];
    let got = check_rows_with_config_for_test(&rows, &oidc("conn-a"), None, OWN);
    assert_eq!(got, Err(error(CheckId::Issuer, Kind::NotImplemented)));
}

#[test]
fn secr23_debug_and_errors_hold_no_value() {
    const MARK: &str = "zzmarkzz";
    let mut parts = oidc_parts();
    parts.client_id = Some(MARK.to_owned());
    let valid = run(oidc_with(MARK, parts)).unwrap();
    assert!(!format!("{valid:?}").contains(MARK));
    assert!(!format!("{:?}", valid.method_config()).contains(MARK));
    assert!(!format!("{:?}", oidc(MARK)).contains(MARK));
    let mut c = oidc(MARK);
    c.plugin_id = pid(MARK);
    assert!(!format!("{:?}", run(c).unwrap_err()).contains(MARK));
}

/// 名前空間だけを差し替えた OAuth 2.0 の接続。
fn oauth_named(conn: &str, namespace: &str) -> ConnectionConfig {
    let mut parts = oauth_parts();
    parts.identity_namespace = Some(namespace.to_owned());
    oauth_with(conn, parts)
}

#[test]
fn plg29_oauth_namespace_equal_to_own_issuer_is_rejected() {
    let expected = error(CheckId::SelfIssuerCollision, Kind::NotAllowed);
    for name in [OWN[0], "https://AUTH.example/", " https://auth.example:443"] {
        let got = run(oauth_named("conn-b", name)).unwrap_err();
        assert_eq!(got, expected, "{name:?}");
    }
    assert!(run(oauth_named("conn-b", "https://auth.example.test")).is_ok());
}

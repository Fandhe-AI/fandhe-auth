//! 接続の設定を登録簿の検査に通し、検査済みの接続から Plugin の値を作る。

use std::collections::BTreeSet;

use fandhe_auth_core::external_login::{
    ClientSecretMethod, ConnectionConfig, ConnectionId, ConnectionRegistry, OidcConnectionConfig,
    PluginId, ValidConnection,
};
use fandhe_auth_core::outbound_http::OutboundAllowlist;
use fandhe_auth_core::plugin_registry::{
    ExternalAuthMethod, PluginContractVersion, PluginDescriptor, PluginRegistry, SubjectSource,
};
use fandhe_auth_plugin_oidc::id_token::{ConnectionAlg, ConnectionIssuer};
use fandhe_auth_plugin_oidc::jwks::ConnectionKeySource;
use fandhe_auth_plugin_oidc::token_exchange::ConnectionTokenClient;

/// 試験ごとに変える項目。値は試験用の仮の値（本番の値ではない）。
pub(crate) struct Settings {
    pub issuer: String,
    pub client_id: String,
    pub alg: &'static str,
    pub jwks_uri: String,
    pub token_endpoint: String,
    pub authorization_endpoint: String,
    pub redirect_uri: String,
    pub method: ClientSecretMethod,
}

impl Settings {
    pub(crate) fn idp() -> Self {
        Self {
            issuer: "https://idp.example".to_owned(),
            client_id: "example-client".to_owned(),
            alg: "ES256",
            jwks_uri: "https://idp.example/jwks".to_owned(),
            token_endpoint: "https://idp.example/token".to_owned(),
            authorization_endpoint: "https://idp.example/authorize".to_owned(),
            redirect_uri: "https://rp.example/callback".to_owned(),
            method: ClientSecretMethod::ClientSecretBasic,
        }
    }
}

/// `id` の接続 1 件を登録し、検査済みの接続を `make` に渡す。検査を通らなければ失敗する。
fn with_connection<T>(
    id: &str,
    settings: &Settings,
    make: impl FnOnce(&ValidConnection) -> Option<T>,
) -> T {
    let connection_id = ConnectionId::new(id).unwrap();
    let plugin = PluginId::new("oidc").unwrap();
    let mut plugins = PluginRegistry::new();
    plugins
        .register(PluginDescriptor::new_with_subject_source(
            plugin.clone(),
            ExternalAuthMethod::Oidc,
            PluginContractVersion::CURRENT,
            BTreeSet::new(),
            SubjectSource::OidcSub,
        ))
        .unwrap();
    let discovery = format!(
        "{}/.well-known/openid-configuration",
        settings.issuer.trim_end_matches('/')
    );
    let allowlist = OutboundAllowlist::new(
        connection_id.clone(),
        [
            discovery.as_str(),
            &settings.authorization_endpoint,
            &settings.jwks_uri,
            &settings.token_endpoint,
        ],
    )
    .unwrap();
    let oidc = OidcConnectionConfig::new()
        .with_issuer(&settings.issuer)
        .with_client_id(&settings.client_id)
        .with_id_token_signing_alg(settings.alg)
        .with_jwks_uri(&settings.jwks_uri)
        .with_token_endpoint(&settings.token_endpoint)
        .with_code_challenge_methods(vec!["S256".to_owned()])
        .with_client_secret_method(settings.method)
        .with_authorization_endpoint(&settings.authorization_endpoint)
        .with_redirect_uri(&settings.redirect_uri)
        .with_allowed_scopes(vec!["openid".to_owned()]);
    let config = ConnectionConfig::oidc(connection_id.clone(), plugin, oidc, allowlist);
    let registry = ConnectionRegistry::load([config], &plugins, &["https://auth.example"]).unwrap();
    make(registry.connection(&connection_id).unwrap()).unwrap()
}

pub(crate) fn alg_of(id: &str, settings: &Settings) -> ConnectionAlg {
    with_connection(id, settings, ConnectionAlg::from_valid)
}

pub(crate) fn issuer_of(id: &str, settings: &Settings) -> ConnectionIssuer {
    with_connection(id, settings, ConnectionIssuer::from_valid)
}

pub(crate) fn key_source_of(id: &str, settings: &Settings) -> ConnectionKeySource {
    with_connection(id, settings, ConnectionKeySource::from_valid)
}

pub(crate) fn token_client_of(id: &str, settings: &Settings) -> ConnectionTokenClient {
    with_connection(id, settings, ConnectionTokenClient::from_valid)
}

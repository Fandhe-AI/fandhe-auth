//! Google の設定だけで discovery の照合と JWKS の取得が通ることの試験（`PLG-27`・`PLG-9`。`TASK-739` 7/10）。
//!
//! 応答は〔モック〕で、実際の通信はしない。期待値は定数から作らず、公開 discovery の一部の写しで固定する。

use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use std::sync::Mutex;

use fandhe_auth_core::external_login::{ConnectionId, PluginError};
use fandhe_auth_core::outbound_http::{
    ConnectionOutbound, OutboundAllowlist, OutboundError, OutboundHttp, OutboundMethod,
    OutboundRequest, OutboundResponse,
};
use fandhe_auth_plugin_oidc::discovery::{
    DiscoveryLimits, DiscoveryVerified, verify_connection_discovery,
};
use fandhe_auth_plugin_oidc::google;
use fandhe_auth_plugin_oidc::jwks::{
    ConnectionKeySource, JwksFetchLimits, OutboundJwksFetch, fetch_connection_jwks,
};
use fandhe_auth_secret::SecretString;

use crate::support::{Settings, alg_of, issuer_of, key_source_of};

// 公開 discovery（2026-12-24 取得）の一部の写し。
const DOCUMENT: &str = r#"{
    "issuer": "https://accounts.google.com",
    "authorization_endpoint": "https://accounts.google.com/o/oauth2/v2/auth",
    "token_endpoint": "https://oauth2.googleapis.com/token",
    "jwks_uri": "https://www.googleapis.com/oauth2/v3/certs",
    "subject_types_supported": [
        "public"
    ],
    "id_token_signing_alg_values_supported": [
        "RS256"
    ],
    "scopes_supported": [
        "openid",
        "email",
        "profile"
    ]
}"#;
const DISCOVERY_URL: &str = "https://accounts.google.com/.well-known/openid-configuration";
const JWKS_URL: &str = "https://www.googleapis.com/oauth2/v3/certs";
// 上限は試験用の仮の値（本番の値ではない）。
const LIMIT: usize = 4096;

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

struct Fake {
    sent: Mutex<Vec<String>>,
    body: String,
}

impl Fake {
    fn reply(body: impl Into<String>) -> Self {
        Self {
            sent: Mutex::new(Vec::new()),
            body: body.into(),
        }
    }

    fn urls(&self) -> Vec<String> {
        self.sent.lock().unwrap().clone()
    }
}

impl OutboundHttp for Fake {
    async fn send(&self, req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        self.sent.lock().unwrap().push(req.url().to_owned());
        Ok(OutboundResponse::new(
            200,
            Vec::new(),
            SecretString::new(self.body.clone()),
        ))
    }
}

fn id() -> ConnectionId {
    ConnectionId::new("google").unwrap()
}

fn allowlist() -> OutboundAllowlist {
    OutboundAllowlist::new(id(), google::OUTBOUND_DESTINATIONS).unwrap()
}

fn settings() -> Settings {
    Settings {
        issuer: google::ISSUER.to_owned(),
        jwks_uri: google::JWKS_URI.to_owned(),
        token_endpoint: google::TOKEN_ENDPOINT.to_owned(),
        authorization_endpoint: google::AUTHORIZATION_ENDPOINT.to_owned(),
        alg: google::SIGNING_ALG,
        ..Settings::idp()
    }
}

fn key_source() -> ConnectionKeySource {
    key_source_of("google", &settings())
}

fn verify(fake: &Fake) -> Result<DiscoveryVerified, PluginError> {
    let list = allowlist();
    let issuer = issuer_of("google", &settings());
    block_on(verify_connection_discovery(
        &issuer,
        &key_source(),
        &DiscoveryLimits::new(LIMIT),
        &ConnectionOutbound::new(&list, fake),
    ))
}

// 写しの 1 か所を書き換える。置き換え元が無ければ試験を失敗させる。
fn altered(from: &str, to: &str) -> Fake {
    assert!(DOCUMENT.contains(from), "{from}");
    Fake::reply(DOCUMENT.replacen(from, to, 1))
}

#[test]
fn plg_27_settings_match_google_shaped_discovery() {
    let fake = Fake::reply(DOCUMENT);
    assert_eq!(verify(&fake).unwrap().connection_id(), &id());
    assert_eq!(fake.urls(), vec![DISCOVERY_URL]);
}

#[test]
fn plg_27_jwks_is_fetched_from_the_configured_uri() {
    let fake = Fake::reply(r#"{"keys":[{"kty":"RSA","kid":"k1"}]}"#);
    let list = allowlist();
    let scoped = ConnectionOutbound::new(&list, &fake);
    let fetcher = OutboundJwksFetch::new(&scoped, JwksFetchLimits::new(LIMIT));
    block_on(fetch_connection_jwks(&key_source(), &fetcher)).unwrap();
    assert_eq!(fake.urls(), vec![JWKS_URL]);
}

#[test]
fn plg_27_allowlist_is_exactly_discovery_and_jwks() {
    assert_eq!(google::OUTBOUND_DESTINATIONS, &[DISCOVERY_URL, JWKS_URL]);
}

#[test]
fn plg_27_other_google_hosts_are_denied() {
    let fake = Fake::reply(DOCUMENT);
    let list = allowlist();
    let scoped = ConnectionOutbound::new(&list, &fake);
    for url in [
        "https://oauth2.googleapis.com/token",
        "https://accounts.google.com.example/.well-known/openid-configuration",
        "https://www.googleapis.com.example/oauth2/v3/certs",
        "https://accounts.google.com/o/oauth2/v2/auth",
    ] {
        let request = OutboundRequest::new(OutboundMethod::Get, url);
        let got = block_on(scoped.send(request));
        assert_eq!(got.unwrap_err(), OutboundError::Denied, "{url}");
    }
    assert!(fake.urls().is_empty());
}

#[test]
fn plg_9_other_issuer_notations_are_rejected() {
    for other in ["accounts.google.com", "https://accounts.google.com/"] {
        let fake = altered(
            r#""issuer": "https://accounts.google.com""#,
            &format!(r#""issuer": "{other}""#),
        );
        assert_eq!(verify(&fake).unwrap_err(), PluginError::Issuer, "{other}");
    }
}

#[test]
fn plg_27_changed_jwks_uri_is_rejected() {
    let fake = altered("/oauth2/v3/certs", "/oauth2/v4/certs");
    assert_eq!(verify(&fake).unwrap_err(), PluginError::InvalidResponse);
    assert_eq!(fake.urls(), vec![DISCOVERY_URL]);
}

#[test]
fn plg_27_alg_and_scope_are_fixed() {
    let advertised = format!(
        "\"id_token_signing_alg_values_supported\": [\n        \"{}\"\n    ]",
        google::SIGNING_ALG
    );
    assert!(DOCUMENT.contains(&advertised));
    assert_eq!(alg_of("google", &settings()).as_str(), google::SIGNING_ALG);
    assert_eq!(google::REQUIRED_SCOPE, "openid");
}

#[test]
fn plg_27_endpoints_match_the_published_document() {
    for (name, value) in [
        ("authorization_endpoint", google::AUTHORIZATION_ENDPOINT),
        ("token_endpoint", google::TOKEN_ENDPOINT),
    ] {
        let line = format!(r#""{name}": "{value}""#);
        assert!(DOCUMENT.contains(&line), "{name}");
    }
}

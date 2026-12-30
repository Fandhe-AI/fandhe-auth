//! 接続の設定から接続ごとの値を作る対応の試験（`PLG-8`・`PLG-9`・`PLG-42`）。
//!
//! 未検査の設定や値を crate 内の口へ直接渡し、登録の検査に頼らない締めを見る。
//! 検査済みの接続から作る側の試験は `third-party-host` の `tests/oidc_plugin/` にある。

use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};

use fandhe_auth_core::external_assertion::AssertionIssuer;
use fandhe_auth_core::external_login::{
    ClientSecretMethod, ConnectionId, OidcConnectionConfig, PluginError,
};
use fandhe_auth_core::outbound_http::{
    ConnectionOutbound, OutboundAllowlist, OutboundError, OutboundHttp, OutboundRequest,
    OutboundResponse,
};

use crate::discovery::{DiscoveryLimits, verify_connection_discovery};
use crate::id_token::{ConnectionAlg, ConnectionClientId, ConnectionIssuer};
use crate::jwks::{ConnectionKeySource, JwksUri};
use crate::token_exchange::{ConnectionTokenClient, RedirectUri, TokenEndpoint};

const ISSUER: &str = "https://idp.example";
const JWKS: &str = "https://idp.example/jwks";
const TOKEN: &str = "https://idp.example/token";
const REDIRECT: &str = "https://rp.example/callback";

fn id() -> ConnectionId {
    ConnectionId::new("conn-a").unwrap()
}

fn config() -> OidcConnectionConfig {
    OidcConnectionConfig::new()
        .with_issuer(ISSUER)
        .with_client_id("client-a")
        .with_id_token_signing_alg("ES256")
        .with_jwks_uri(JWKS)
        .with_token_endpoint(TOKEN)
        .with_client_secret_method(ClientSecretMethod::ClientSecretPost)
        .with_authorization_endpoint("https://idp.example/authorize")
        .with_redirect_uri(REDIRECT)
}

#[test]
fn plg42_values_come_from_the_matching_items() {
    let config = config();
    let alg = ConnectionAlg::from_oidc(&id(), &config).unwrap();
    assert_eq!(alg.connection_id(), &id());
    assert_eq!(alg.as_str(), "ES256");

    let issuer = ConnectionIssuer::from_oidc(&id(), &config).unwrap();
    assert_eq!(issuer.connection_id(), &id());
    assert_eq!(issuer.issuer().as_str(), ISSUER);
    assert_eq!(format!("{issuer:?}"), "ConnectionIssuer { .. }");

    let client = ConnectionClientId::from_oidc(&id(), &config).unwrap();
    assert_eq!(client.connection_id(), &id());
    assert_eq!(client.client_id(), "client-a");
    assert_eq!(format!("{client:?}"), "ConnectionClientId { .. }");

    let source = ConnectionKeySource::from_oidc(&id(), &config).unwrap();
    assert_eq!(source.connection_id(), &id());
    assert_eq!(source.jwks_uri().as_str(), JWKS);

    let token = ConnectionTokenClient::from_oidc(&id(), &config).unwrap();
    assert_eq!(token.connection_id(), &id());
    assert_eq!(token.client_id(), "client-a");
    assert_eq!(token.redirect_uri(), REDIRECT);
    assert_eq!(token.token_endpoint(), TOKEN);
    let shown = format!("{token:?}");
    assert!(shown.contains("ClientSecretPost"), "{shown}");
}

// 欠けた項目を既定値で埋めない（`HOST-17`）。
#[test]
fn plg42_an_unset_item_makes_no_value() {
    let empty = OidcConnectionConfig::new();
    assert!(ConnectionAlg::from_oidc(&id(), &empty).is_none());
    assert!(ConnectionIssuer::from_oidc(&id(), &empty).is_none());
    assert!(ConnectionClientId::from_oidc(&id(), &empty).is_none());
    assert!(ConnectionKeySource::from_oidc(&id(), &empty).is_none());
    assert!(ConnectionTokenClient::from_oidc(&id(), &empty).is_none());
    assert!(ConnectionClientId::new(id(), "").is_none());
}

// クエリ付きの宛先は登録の検査が先に拒否する。ここは二重の締め（`SECR-25`）。
#[test]
fn secr_25_urls_with_a_query_make_no_value() {
    let with_query = "https://idp.example/x?k=v";
    let jwks = config().with_jwks_uri(with_query);
    assert!(ConnectionKeySource::from_oidc(&id(), &jwks).is_none());
    for bad in [
        config().with_token_endpoint(with_query),
        config().with_redirect_uri(with_query),
    ] {
        assert!(ConnectionTokenClient::from_oidc(&id(), &bad).is_none());
    }
}

#[test]
fn jwks_uri_rejects_empty_and_non_https() {
    for bad in [
        "",
        "https://",
        "http://idp.example/jwks",
        "idp.example/jwks",
    ] {
        assert!(JwksUri::new(bad).is_none(), "{bad}");
    }
    assert!(JwksUri::new("https://idp.example/jwks").is_some());
}

#[test]
fn jwks_uri_rejects_query_and_fragment() {
    // SECR-25: 登録値のクエリ・フラグメントに秘密値を載せる形を許さない。
    for bad in [
        "https://idp.example/jwks?k=v",
        "https://idp.example/jwks#frag",
        "https://idp.example?k=v",
        "https://idp.example#frag",
    ] {
        assert!(JwksUri::new(bad).is_none(), "{bad}");
    }
}

#[test]
fn plg_6_urls_that_are_not_plain_https_are_rejected() {
    for url in [
        "http://idp.example/token",
        "https://u@idp.example/token",
        "https://idp.example/token?a=1",
        "https://idp.example/token#a",
        "",
    ] {
        assert!(TokenEndpoint::new(url).is_none(), "{url}");
        assert!(RedirectUri::new(url).is_none(), "{url}");
    }
}

#[test]
fn secr_23_endpoint_values_are_hidden_in_debug() {
    let shown = format!(
        "{:?} {:?}",
        TokenEndpoint::new(TOKEN),
        RedirectUri::new(REDIRECT)
    );
    assert!(!shown.contains("idp.example"), "{shown}");
    assert!(!shown.contains("rp.example"), "{shown}");
}

/// 呼ばれたら失敗する口（送らないことを、状態を持たずに見る）。
struct MustNotSend;

impl OutboundHttp for MustNotSend {
    async fn send(&self, _req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        panic!("must not send")
    }
}

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

// 登録の検査に頼らず、取得の側でも安全でない issuer には送らない（`PLG-30`）。
#[test]
fn plg_30_refuses_to_send_for_an_unsafe_issuer() {
    let discovery = "https://idp.example/.well-known/openid-configuration";
    let list = OutboundAllowlist::new(id(), [discovery]).unwrap();
    let source = ConnectionKeySource::new(id(), JwksUri::new(JWKS).unwrap());
    for bad in [
        "http://idp.example",
        "idp.example",
        "https://",
        "https://idp.example?k=v",
        "https://idp.example#f",
        "https://u@idp.example",
        "https://idp.exa mple",
    ] {
        let issuer = ConnectionIssuer::new(id(), AssertionIssuer::new(bad).unwrap());
        let got = block_on(verify_connection_discovery(
            &issuer,
            &source,
            &DiscoveryLimits::new(4096),
            &ConnectionOutbound::new(&list, &MustNotSend),
        ));
        assert_eq!(got.unwrap_err(), PluginError::Issuer, "{bad}");
    }
}

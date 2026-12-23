//! 鍵の取得の口の契約の試験（`PLG-8`。TASK-731 1/10）。公開 API だけを使う。

use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use std::sync::Mutex;

use fandhe_auth_core::external_login::{ConnectionId, PluginError};
use fandhe_auth_plugin_oidc::id_token::{ConnectionAlg, IdToken, SignatureInput};
use fandhe_auth_plugin_oidc::jwks::{
    ConnectionKeySource, JwksDocument, JwksFetch, JwksUri, JwksUriLimits, fetch_connection_jwks,
};
use fandhe_auth_secret::SecretString;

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
    calls: Mutex<Vec<String>>,
    result: Result<(), PluginError>,
}

impl Fake {
    fn new(result: Result<(), PluginError>) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            result,
        }
    }
}

impl JwksFetch for Fake {
    async fn fetch(&self, source: &ConnectionKeySource) -> Result<JwksDocument, PluginError> {
        let uri = source.jwks_uri().as_str().to_owned();
        self.calls.lock().unwrap().push(uri);
        self.result
            .map(|()| JwksDocument::new("{\"keys\":[]}".to_owned()))
    }
}

// 仮の値（試験用。本番の値ではない）。
fn limits() -> JwksUriLimits {
    JwksUriLimits::new(2048)
}

fn source(id: &str, uri: &str) -> ConnectionKeySource {
    ConnectionKeySource::new(
        ConnectionId::new(id).unwrap(),
        JwksUri::new(uri, &limits()).unwrap(),
    )
}

#[test]
fn plg_8_fetches_only_registered_jwks_uri() {
    let f = Fake::new(Ok(()));
    let s = source("a", "https://idp.example/jwks");
    block_on(fetch_connection_jwks(&s, &f)).unwrap();
    assert_eq!(*f.calls.lock().unwrap(), vec!["https://idp.example/jwks"]);
}

#[test]
fn plg_8_binds_keys_to_source_connection() {
    let f = Fake::new(Ok(()));
    let a = block_on(fetch_connection_jwks(
        &source("a", "https://a.example/jwks"),
        &f,
    ))
    .unwrap();
    let b = block_on(fetch_connection_jwks(
        &source("b", "https://a.example/jwks"),
        &f,
    ))
    .unwrap();
    assert_eq!(a.connection_id().as_str(), "a");
    assert_eq!(b.connection_id().as_str(), "b");
}

#[test]
fn plg_31_fetch_failure_is_error_not_success() {
    for e in [PluginError::IdpUnavailable, PluginError::InvalidResponse] {
        let f = Fake::new(Err(e));
        let r = block_on(fetch_connection_jwks(
            &source("a", "https://a.example/jwks"),
            &f,
        ));
        assert_eq!(r.unwrap_err(), e);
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
        assert!(JwksUri::new(bad, &limits()).is_none(), "{bad}");
    }
    assert!(JwksUri::new("https://idp.example/jwks", &limits()).is_some());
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
        assert!(JwksUri::new(bad, &limits()).is_none(), "{bad}");
    }
}

#[test]
fn jwks_uri_rejects_over_configured_limit() {
    let l = JwksUriLimits::new(24);
    assert!(JwksUri::new("https://idp.example/a", &l).is_some());
    assert!(JwksUri::new("https://idp.example/abcdefgh", &l).is_none());
}

#[test]
fn id_token_rejects_empty() {
    assert!(IdToken::new(SecretString::new("")).is_none());
    assert!(IdToken::new(SecretString::new("a.b.c")).is_some());
}

#[test]
fn secr_11_debug_does_not_leak_values() {
    const S: &str = "SENTINEL-9f3a";
    let token = IdToken::new(SecretString::new(S)).unwrap();
    let doc = JwksDocument::new(S.to_owned());
    let uri = JwksUri::new(format!("https://idp.example/{S}"), &limits()).unwrap();
    let src = ConnectionKeySource::new(ConnectionId::new("a").unwrap(), uri.clone());
    let got = block_on(fetch_connection_jwks(&src, &Fake::new(Ok(())))).unwrap();
    for s in [
        format!("{token:?}"),
        format!("{doc:?}"),
        format!("{uri:?}"),
        format!("{src:?}"),
        format!("{got:?}"),
    ] {
        assert!(!s.contains(S), "{s}");
    }
}

#[test]
fn plg_8_signature_input_keeps_pinned_connection() {
    let id = ConnectionId::new("pinned").unwrap();
    let t = IdToken::new(SecretString::new("a.b.c")).unwrap();
    let alg = ConnectionAlg::new("ES256").unwrap();
    let input = SignatureInput::new(&id, &alg, &t);
    assert_eq!(input.connection_id(), &id);
    assert_eq!(input.alg().as_str(), "ES256");
}

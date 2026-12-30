//! 鍵の取得の口の契約の試験（`PLG-8`。TASK-731 1/10）。接続の値は登録簿の検査を通して作る。

use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use std::sync::Mutex;

use fandhe_auth_core::external_login::{ConnectionId, PluginError};
use fandhe_auth_plugin_oidc::id_token::{IdToken, SignatureInput};
use fandhe_auth_plugin_oidc::jwks::{
    ConnectionKeySource, JwksDocument, JwksFetch, JwksFetchLimits, fetch_connection_jwks,
};
use fandhe_auth_secret::SecretString;

use crate::support::{Settings, alg_of, key_source_of};

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

// 仮の値（試験用。本番の値ではない）。
fn body_limit() -> JwksFetchLimits {
    JwksFetchLimits::new(2048)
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
            .map(|()| JwksDocument::new("{\"keys\":[]}".to_owned(), &body_limit()).unwrap())
    }
}

fn source(id: &str, uri: &str) -> ConnectionKeySource {
    let settings = Settings {
        jwks_uri: uri.to_owned(),
        ..Settings::idp()
    };
    key_source_of(id, &settings)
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

/// 値を持たない、3 つの部分の形だけのもの。
fn three_parts() -> String {
    ["a", "b", "c"].join(".")
}

#[test]
fn id_token_rejects_empty() {
    assert!(IdToken::new(SecretString::new(String::new())).is_none());
    assert!(IdToken::new(SecretString::new(three_parts())).is_some());
}

#[test]
fn secr_11_debug_does_not_leak_values() {
    const S: &str = "SENTINEL-9f3a";
    let token = IdToken::new(SecretString::new(S)).unwrap();
    let doc = JwksDocument::new(S.to_owned(), &body_limit()).unwrap();
    let src = source("a", &format!("https://idp.example/{S}"));
    let uri = src.jwks_uri().clone();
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
    let t = IdToken::new(SecretString::new(three_parts())).unwrap();
    let alg = alg_of("pinned", &Settings::idp());
    let input = SignatureInput::new(&id, &alg, &t);
    assert_eq!(input.connection_id(), &id);
    assert_eq!(input.alg().as_str(), "ES256");
}

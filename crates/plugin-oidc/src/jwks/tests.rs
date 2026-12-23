//! 取得した鍵の集まりを署名の検証まで通す試験（`PLG-8`。TASK-739 4/10）。ES256 は試験専用の `ring`。
//! 模擬の外向き通信の口の合格は、実物の通信の証拠ではない（`ACPT-7`）。

use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};

use fandhe_auth_core::external_login::{ConnectionId, PluginError};
use fandhe_auth_core::outbound_http::{
    ConnectionOutbound, OutboundAllowlist, OutboundError, OutboundHttp, OutboundRequest,
    OutboundResponse,
};
use fandhe_auth_secret::SecretString;

use super::{
    ConnectionJwks, ConnectionKeySource, JwksFetchLimits, JwksUri, JwksUriLimits,
    OutboundJwksFetch, fetch_connection_jwks,
};
use crate::id_token::{ConnectionAlg, IdToken, SignatureInput};
use crate::signature::{Pair, RingEs256, jwks_of, verify_id_token_signature};

const URI: &str = "https://idp.example/jwks";
const HEADER: &str = r#"{"alg":"ES256","kid":"k1"}"#;
const PAYLOAD: &str = r#"{"sub":"u1"}"#;

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

/// 登録した URI への要求にだけ応える模擬の口。送信の回数は `tests/jwks_fetch.rs` が数える。
struct Serve {
    body: String,
}

impl Serve {
    fn key(pair: &Pair) -> Self {
        Self {
            body: jwks_of(&[pair.jwk("k1", "")]),
        }
    }
}

impl OutboundHttp for Serve {
    async fn send(&self, req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        assert_eq!(req.url(), URI);
        Ok(OutboundResponse::new(
            200,
            Vec::new(),
            SecretString::new(self.body.clone()),
        ))
    }
}

fn fetched(connection_id: &str, http: &Serve) -> ConnectionJwks {
    let source = ConnectionKeySource::new(
        ConnectionId::new(connection_id).unwrap(),
        JwksUri::new(URI, &JwksUriLimits::new(2048)).unwrap(),
    );
    let allowlist = OutboundAllowlist::new(source.connection_id().clone(), [URI]).unwrap();
    let scoped = ConnectionOutbound::new(&allowlist, http);
    // 上限は試験用の仮の値。
    let fetcher = OutboundJwksFetch::new(&scoped, JwksFetchLimits::new(4096));
    block_on(fetch_connection_jwks(&source, &fetcher)).unwrap()
}

fn check(connection_id: &str, token: String, jwks: &ConnectionJwks) -> Result<(), PluginError> {
    let id = ConnectionId::new(connection_id).unwrap();
    let alg = ConnectionAlg::new("ES256").unwrap();
    let token = IdToken::new(SecretString::new(token)).unwrap();
    verify_id_token_signature(&SignatureInput::new(&id, &alg, &token), jwks, &RingEs256).map(drop)
}

#[test]
fn plg_8_fetched_key_set_verifies_only_the_matching_signature() {
    let pair = Pair::new();
    let http = Serve::key(&pair);
    let jwks = fetched("a", &http);
    check("a", pair.sign(HEADER, PAYLOAD), &jwks).unwrap();
    let foreign = Pair::new().sign(HEADER, PAYLOAD);
    assert_eq!(
        check("a", foreign, &jwks).unwrap_err(),
        PluginError::Signature
    );
}

#[test]
fn plg_8_token_header_keys_are_not_used() {
    let registered = Pair::new();
    let attacker = Pair::new();
    let http = Serve::key(&registered);
    let jwks = fetched("a", &http);
    let header = format!(
        r#"{{"alg":"ES256","kid":"k1","jku":"https://other.example/jwks","x5u":"https://other.example/cert","x5c":["AAAA"],"jwk":{}}}"#,
        attacker.jwk("k1", "")
    );
    // 陽性対照: 同じヘッダでも登録側の鍵の署名は通る（下の拒否はヘッダの形によるものではない）。
    check("a", registered.sign(&header, PAYLOAD), &jwks).unwrap();
    let token = attacker.sign(&header, PAYLOAD);
    assert_eq!(
        check("a", token, &jwks).unwrap_err(),
        PluginError::Signature
    );
}

#[test]
fn plg_8_fetched_keys_stay_bound_to_their_connection() {
    let pair = Pair::new();
    let http = Serve::key(&pair);
    let jwks = fetched("a", &http);
    let token = pair.sign(HEADER, PAYLOAD);
    assert_eq!(
        check("b", token, &jwks).unwrap_err(),
        PluginError::Signature
    );
}

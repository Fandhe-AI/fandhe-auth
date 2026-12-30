//! 入口の試験。偽の取得の口は状態を持たない。取得の回数と進む時計の試験は `jwks/cache` の側。
//! 合格は〔モック〕の範囲で、`PLG-8`〜`PLG-10` を満たした証拠ではない（`ACPT-7`）。

use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use std::hash::{BuildHasher, RandomState};

use fandhe_auth_core::external_assertion::AssertionIssuer;
use fandhe_auth_core::external_login::{ConnectionId, PluginError};
use fandhe_auth_core::outbound_http::{
    ConnectionOutbound, OutboundAllowlist, OutboundError, OutboundHttp, OutboundRequest,
    OutboundResponse,
};
use fandhe_auth_core::secret_provider::ConnectionSecrets;
use fandhe_auth_secret::SecretString;

use super::{IdTokenExpectation, verify_exchanged_id_token, verify_id_token};
use crate::id_token::{
    ClockSkewTolerance, ConnectionAlg, ConnectionClientId, ConnectionIssuer, IdToken,
};
use crate::jose::base64url::encode;
use crate::jwks::cache::ConnectionJwksCache;
use crate::jwks::{ConnectionKeySource, JwksDocument, JwksFetch, JwksFetchLimits, JwksUri};
use crate::signature::{Pair, RingEs256, jwks_of};
use crate::token_exchange::{
    ClientSecretMethod, ConnectionTokenClient, ExchangedIdToken, RedirectUri, TokenEndpoint,
    TokenExchangeLimits, exchange_code,
};

const ISS: &str = "https://idp.example.com";
const NOW_S: i64 = 1_700_000_000;
const NOW_MS: i64 = NOW_S * 1000;
const EXP_S: i64 = NOW_S + 3600;
const HEADER: &str = r#"{"alg":"ES256","kid":"k1"}"#;

/// 決まった本文を返す。
struct Serves(String);

impl JwksFetch for Serves {
    async fn fetch(&self, _: &ConnectionKeySource) -> Result<JwksDocument, PluginError> {
        Ok(JwksDocument::new(self.0.clone(), &JwksFetchLimits::new(1 << 20)).unwrap())
    }
}

/// 取得が起きてはならない。
struct Never;

impl JwksFetch for Never {
    async fn fetch(&self, _: &ConnectionKeySource) -> Result<JwksDocument, PluginError> {
        panic!("the fetch must not happen");
    }
}

struct Down;

impl JwksFetch for Down {
    async fn fetch(&self, _: &ConnectionKeySource) -> Result<JwksDocument, PluginError> {
        Err(PluginError::IdpUnavailable)
    }
}

fn run<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("the future must not be pending"),
    }
}

fn conn(s: &str) -> ConnectionId {
    ConnectionId::new(s).unwrap()
}

/// 接続の設定。既定は全て `conn-a` の正しい値。
struct Setup {
    alg: ConnectionAlg,
    issuer: ConnectionIssuer,
    client_id: ConnectionClientId,
    keys: &'static str,
}

impl Setup {
    fn new() -> Self {
        Self {
            alg: alg_of("conn-a", "ES256"),
            issuer: issuer_of("conn-a"),
            client_id: client_of("conn-a"),
            keys: "conn-a",
        }
    }

    /// 鍵の保持は呼び出しごとに作り直し、ほかの件の取得の影響を受けない。
    fn verify<F: JwksFetch>(
        &self,
        token: &str,
        fetcher: &F,
        now_ms: i64,
    ) -> Result<(), PluginError> {
        let token = IdToken::new(SecretString::new(token)).unwrap();
        let tolerance = ClockSkewTolerance::default();
        let expected = IdTokenExpectation {
            alg: &self.alg,
            issuer: &self.issuer,
            client_id: &self.client_id,
            tolerance: &tolerance,
        };
        let uri = JwksUri::new("https://idp.example.com/jwks");
        let keys =
            ConnectionJwksCache::new(ConnectionKeySource::new(conn(self.keys), uri.unwrap()));
        let now = move || now_ms;
        run(verify_id_token(
            &token, &expected, &keys, &RingEs256, fetcher, &now,
        ))
        .map(drop)
    }
}

fn alg_of(id: &str, name: &str) -> ConnectionAlg {
    ConnectionAlg::new(conn(id), name).unwrap()
}

fn issuer_of(id: &str) -> ConnectionIssuer {
    ConnectionIssuer::new(conn(id), AssertionIssuer::new(ISS).unwrap())
}

fn client_of(id: &str) -> ConnectionClientId {
    ConnectionClientId::new(conn(id), "client-a").unwrap()
}

fn serves(pair: &Pair) -> Serves {
    Serves(jwks_of(&[pair.jwk("k1", "")]))
}

fn payload(iss: &str, aud: &str, exp: i64, iat: i64, extra: &str) -> String {
    format!(r#"{{"iss":"{iss}","aud":{aud},"exp":{exp},"iat":{iat},"sub":"u1"{extra}}}"#)
}

fn good() -> String {
    payload(ISS, r#""client-a""#, EXP_S, NOW_S - 10, "")
}

#[test]
fn plg_8_a_valid_token_passes_the_whole_chain() {
    let pair = Pair::new();
    let token = pair.sign(HEADER, &good());
    assert_eq!(Setup::new().verify(&token, &serves(&pair), NOW_MS), Ok(()));
}

// どれか 1 つだけが別の接続なら、鍵の取得（外への送信はこの口だけ）の前に拒否する。
#[test]
fn plg_21_any_single_value_of_another_connection_does_not_fetch() {
    let token = Pair::new().sign(HEADER, &good());
    type Case = (&'static str, fn(&mut Setup), PluginError);
    let cases: [Case; 4] = [
        (
            "alg",
            |s| s.alg = alg_of("conn-b", "ES256"),
            PluginError::Signature,
        ),
        (
            "issuer",
            |s| s.issuer = issuer_of("conn-b"),
            PluginError::Issuer,
        ),
        (
            "client_id",
            |s| s.client_id = client_of("conn-b"),
            PluginError::Claim,
        ),
        // 期待値が 3 つともそろっていても、鍵の取得元が別なら先頭の照合（`alg`）で落ちる。
        ("key source", |s| s.keys = "conn-b", PluginError::Signature),
    ];
    for (name, change, want) in cases {
        let mut setup = Setup::new();
        change(&mut setup);
        assert_eq!(setup.verify(&token, &Never, NOW_MS), Err(want), "{name}");
    }
}

#[test]
fn plg_8_bad_alg_or_shape_is_rejected_without_a_fetch() {
    let pair = Pair::new();
    let mut other_alg = Setup::new();
    other_alg.alg = alg_of("conn-a", "ES384");
    let good_token = pair.sign(HEADER, &good());
    assert_eq!(
        other_alg.verify(&good_token, &Never, NOW_MS),
        Err(PluginError::Signature)
    );
    let none = r#"{"alg":"none","kid":"k1"}"#;
    let tokens = [
        format!("{}.{}.", encode(none.as_bytes()), encode(good().as_bytes())),
        pair.sign(none, &good()),
        pair.sign(r#"{"alg":"RS256","kid":"k1"}"#, &good()),
        pair.sign(r#"{"alg":"ES256"}"#, &good()),
        "a.b".to_owned(),
        "not a token".to_owned(),
    ];
    for (n, token) in tokens.iter().enumerate() {
        assert_eq!(
            Setup::new().verify(token, &Never, NOW_MS),
            Err(PluginError::Signature),
            "case {n}"
        );
    }
}

#[test]
fn plg_8_unknown_kid_wrong_key_and_tampering_are_rejected() {
    let pair = Pair::new();
    let good_token = pair.sign(HEADER, &good());
    let (signing_input, signature) = good_token.rsplit_once('.').unwrap();
    let first = if signature.starts_with('A') { "B" } else { "A" };
    let tokens = [
        pair.sign(r#"{"alg":"ES256","kid":"k2"}"#, &good()),
        Pair::new().sign(HEADER, &good()),
        format!("{signing_input}.{first}{}", &signature[1..]),
    ];
    for (n, token) in tokens.iter().enumerate() {
        assert_eq!(
            Setup::new().verify(token, &serves(&pair), NOW_MS),
            Err(PluginError::Signature),
            "case {n}"
        );
    }
}

#[test]
fn plg_9_and_10_each_claim_check_is_in_the_chain() {
    let pair = Pair::new();
    let aud = r#""client-a""#;
    let iat = NOW_S - 10;
    let cases = [
        (
            payload("https://other.example.com", aud, EXP_S, iat, ""),
            PluginError::Issuer,
        ),
        (
            payload(ISS, r#""client-b""#, EXP_S, iat, ""),
            PluginError::Claim,
        ),
        (
            payload(ISS, aud, EXP_S, iat, r#","azp":"client-b""#),
            PluginError::Claim,
        ),
        (payload(ISS, aud, NOW_S, iat, ""), PluginError::Claim),
        (payload(ISS, aud, EXP_S, NOW_S + 61, ""), PluginError::Claim),
        (
            payload(ISS, aud, EXP_S, iat, &format!(r#","nbf":{}"#, NOW_S + 61)),
            PluginError::Claim,
        ),
        (
            payload(ISS, aud, EXP_S, iat, r#","auth_time":"1""#),
            PluginError::Claim,
        ),
    ];
    for (n, (body, want)) in cases.iter().enumerate() {
        let token = pair.sign(HEADER, body);
        assert_eq!(
            Setup::new().verify(&token, &serves(&pair), NOW_MS),
            Err(*want),
            "case {n}"
        );
    }
}

#[test]
fn plg_10_exp_and_iat_boundaries_use_the_injected_clock() {
    let pair = Pair::new();
    let token = pair.sign(HEADER, &good());
    let at = |now_ms| Setup::new().verify(&token, &serves(&pair), now_ms);
    assert_eq!(at(EXP_S * 1000 - 1), Ok(()));
    assert_eq!(at(EXP_S * 1000), Err(PluginError::Claim));
    // `iat` は NOW_S - 10。許容の 60 秒ちょうどは通る。
    let limit = NOW_MS - 70_000;
    assert_eq!(at(limit), Ok(()));
    assert_eq!(at(limit - 1), Err(PluginError::Claim));
}

#[test]
fn plg_31_a_failed_key_fetch_rejects_the_token() {
    let token = Pair::new().sign(HEADER, &good());
    assert_eq!(
        Setup::new().verify(&token, &Down, NOW_MS),
        Err(PluginError::IdpUnavailable)
    );
}

#[test]
fn plg_21_the_future_is_send() {
    fn send<T: Send>(_: &T) {}
    let setup = Setup::new();
    let token = IdToken::new(SecretString::new("a.b.c")).unwrap();
    let tolerance = ClockSkewTolerance::default();
    let expected = IdTokenExpectation {
        alg: &setup.alg,
        issuer: &setup.issuer,
        client_id: &setup.client_id,
        tolerance: &tolerance,
    };
    let uri = JwksUri::new("https://idp.example.com/jwks").unwrap();
    let keys = ConnectionJwksCache::new(ConnectionKeySource::new(conn("conn-a"), uri));
    let now = || NOW_MS;
    send(&verify_id_token(
        &token, &expected, &keys, &RingEs256, &Never, &now,
    ));
}

/// 接続 `id` のコード交換が `id_token` を返したことにする。偽の口は状態を持たない。
fn exchanged(id: &str, id_token: &str) -> ExchangedIdToken {
    struct Reply(SecretString);
    impl OutboundHttp for Reply {
        async fn send(&self, _: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
            Ok(OutboundResponse::new(
                200,
                Vec::new(),
                SecretString::new(self.0.expose()),
            ))
        }
    }
    let endpoint = "https://idp.example.com/token";
    let client = ConnectionTokenClient::new(
        client_of(id),
        TokenEndpoint::new(endpoint).unwrap(),
        RedirectUri::new("https://app.example.com/callback").unwrap(),
        ClientSecretMethod::ClientSecretPost,
    );
    // 秘密値は実行時に組み立てる（`SECR-23`）。
    let made = |label: &str| format!("{label}-{:016x}", RandomState::new().hash_one(label));
    let secrets = ConnectionSecrets::new(conn(id), SecretString::new(made("secret")));
    let code = SecretString::new(made("code"));
    let verifier = SecretString::new(made("ver") + &"~".repeat(43));
    let http = Reply(SecretString::new(format!(
        r#"{{"token_type":"Bearer","access_token":"{}","id_token":"{id_token}"}}"#,
        made("access")
    )));
    let list = OutboundAllowlist::new(conn(id), [endpoint]).unwrap();
    run(exchange_code(
        &client,
        &secrets,
        &code,
        &verifier,
        &TokenExchangeLimits::new(8192),
        &ConnectionOutbound::new(&list, &http),
    ))
    .unwrap()
}

fn verify_exchanged<F: JwksFetch>(
    exchanged: ExchangedIdToken,
    fetcher: &F,
) -> Result<(), PluginError> {
    let setup = Setup::new();
    let tolerance = ClockSkewTolerance::default();
    let expected = IdTokenExpectation {
        alg: &setup.alg,
        issuer: &setup.issuer,
        client_id: &setup.client_id,
        tolerance: &tolerance,
    };
    let uri = JwksUri::new("https://idp.example.com/jwks").unwrap();
    let keys = ConnectionJwksCache::new(ConnectionKeySource::new(conn("conn-a"), uri));
    let now = || NOW_MS;
    run(verify_exchanged_id_token(
        exchanged, &expected, &keys, &RingEs256, fetcher, &now,
    ))
    .map(drop)
}

#[test]
fn plg_8_an_exchanged_token_goes_through_the_whole_chain() {
    let pair = Pair::new();
    let token = pair.sign(HEADER, &good());
    let ok = verify_exchanged(exchanged("conn-a", &token), &serves(&pair));
    assert_eq!(ok, Ok(()));
    let other = Pair::new().sign(HEADER, &good());
    let bad = verify_exchanged(exchanged("conn-a", &other), &serves(&pair));
    assert_eq!(bad, Err(PluginError::Signature));
}

#[test]
fn plg_21_an_exchange_of_another_connection_does_not_fetch() {
    let token = Pair::new().sign(HEADER, &good());
    let got = verify_exchanged(exchanged("conn-b", &token), &Never);
    assert_eq!(got, Err(PluginError::Claim));
}

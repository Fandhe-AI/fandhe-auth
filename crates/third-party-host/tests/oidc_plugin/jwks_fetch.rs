//! 外向き通信の口を使う JWKS の取得の試験（`PLG-8`・`PLG-30`・`PLG-31`・`PLG-38`。TASK-739 4/10）。接続の値は登録簿の検査を通して作る。

use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use std::sync::Mutex;

use fandhe_auth_core::external_login::{ConnectionId, PluginError};
use fandhe_auth_core::outbound_http::{
    ConnectionOutbound, OutboundAllowlist, OutboundError, OutboundHttp, OutboundMethod,
    OutboundRequest, OutboundResponse,
};
use fandhe_auth_plugin_oidc::jwks::{
    ConnectionJwks, ConnectionKeySource, JwksFetchLimits, OutboundJwksFetch, fetch_connection_jwks,
};
use fandhe_auth_secret::SecretString;

use crate::support::{Settings, key_source_of};

const JWKS: &str = "https://idp.example/jwks";
const OTHER: &str = "https://other.example/jwks";
// 公開鍵の形だけの固定の文字列。取得は鍵の値を検証しない。
const BODY: &str = r#"{"keys":[{"kty":"EC","kid":"k1"}]}"#;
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

struct Sent {
    method: OutboundMethod,
    url: String,
    bare: bool,
}

struct Fake {
    sent: Mutex<Vec<Sent>>,
    reply: Result<(u16, String), OutboundError>,
}

impl Fake {
    fn reply(status: u16, body: impl Into<String>) -> Self {
        Self {
            sent: Mutex::new(Vec::new()),
            reply: Ok((status, body.into())),
        }
    }

    fn fail(error: OutboundError) -> Self {
        Self {
            sent: Mutex::new(Vec::new()),
            reply: Err(error),
        }
    }

    fn urls(&self) -> Vec<String> {
        self.sent
            .lock()
            .unwrap()
            .iter()
            .map(|s| s.url.clone())
            .collect()
    }
}

impl OutboundHttp for Fake {
    async fn send(&self, req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        self.sent.lock().unwrap().push(Sent {
            method: req.method(),
            url: req.url().to_owned(),
            bare: req.body().is_none() && req.headers().is_empty(),
        });
        let (status, body) = self.reply.clone()?;
        let headers = vec![("location".to_owned(), SecretString::new(OTHER))];
        Ok(OutboundResponse::new(
            status,
            headers,
            SecretString::new(body),
        ))
    }
}

fn source(uri: &str) -> ConnectionKeySource {
    let settings = Settings {
        jwks_uri: uri.to_owned(),
        ..Settings::idp()
    };
    key_source_of("a", &settings)
}

fn allowlist(id: &str, url: &str) -> OutboundAllowlist {
    OutboundAllowlist::new(ConnectionId::new(id).unwrap(), [url]).unwrap()
}

fn run_with(limit: usize, fake: &Fake) -> Result<ConnectionJwks, PluginError> {
    let allowlist = allowlist("a", JWKS);
    let scoped = ConnectionOutbound::new(&allowlist, fake);
    let fetcher = OutboundJwksFetch::new(&scoped, JwksFetchLimits::new(limit));
    block_on(fetch_connection_jwks(&source(JWKS), &fetcher))
}

fn run(fake: &Fake) -> Result<ConnectionJwks, PluginError> {
    run_with(LIMIT, fake)
}

#[test]
fn plg_8_sends_one_bare_get_to_registered_jwks_uri() {
    let fake = Fake::reply(200, BODY);
    assert_eq!(run(&fake).unwrap().connection_id().as_str(), "a");
    let sent = fake.sent.lock().unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].method, OutboundMethod::Get);
    assert_eq!(sent[0].url, JWKS);
    assert!(sent[0].bare);
}

#[test]
fn host_7_does_not_follow_redirect() {
    let fake = Fake::reply(302, BODY);
    assert_eq!(run(&fake).unwrap_err(), PluginError::InvalidResponse);
    assert_eq!(fake.urls(), vec![JWKS]);
}

#[test]
fn host_8_does_not_fetch_urls_named_in_the_response() {
    let body = format!(
        r#"{{"jwks_uri":"{OTHER}","x5u":"{OTHER}","keys":[{{"kty":"EC","kid":"k1","x5u":"{OTHER}","jku":"{OTHER}"}}]}}"#
    );
    let fake = Fake::reply(200, body);
    run(&fake).unwrap();
    assert_eq!(fake.urls(), vec![JWKS]);
}

#[test]
fn plg_31_accepts_only_status_200() {
    for (status, want) in [
        (500, PluginError::IdpUnavailable),
        (503, PluginError::IdpUnavailable),
        (204, PluginError::InvalidResponse),
        (302, PluginError::InvalidResponse),
        (404, PluginError::InvalidResponse),
    ] {
        let fake = Fake::reply(status, BODY);
        assert_eq!(run(&fake).unwrap_err(), want, "{status}");
        assert_eq!(fake.urls(), vec![JWKS]);
    }
}

#[test]
fn plg_31_maps_every_outbound_error() {
    for (error, want) in [
        (OutboundError::Denied, PluginError::IdpUnavailable),
        (OutboundError::Tls, PluginError::IdpUnavailable),
        (OutboundError::Timeout, PluginError::IdpUnavailable),
        (OutboundError::Unavailable, PluginError::IdpUnavailable),
        (OutboundError::InvalidResponse, PluginError::InvalidResponse),
        (OutboundError::Redirected, PluginError::InvalidResponse),
    ] {
        let fake = Fake::fail(error);
        assert_eq!(run(&fake).unwrap_err(), want, "{error:?}");
        assert_eq!(fake.urls().len(), 1);
    }
}

#[test]
fn host_7_enforces_body_limit() {
    run_with(BODY.len(), &Fake::reply(200, BODY)).unwrap();
    let r = run_with(BODY.len() - 1, &Fake::reply(200, BODY));
    assert_eq!(r.unwrap_err(), PluginError::InvalidResponse);
}

#[test]
fn plg_38_rejects_bodies_that_are_not_a_usable_key_set() {
    run(&Fake::reply(200, BODY)).unwrap();
    for (case, body) in [
        ("empty", ""),
        ("not json", "not json"),
        ("empty object", "{}"),
        ("top level array", r#"[{"keys":[{"kid":"k1"}]}]"#),
        ("empty keys", r#"{"keys":[]}"#),
        ("keys not an array", r#"{"keys":{"kid":"k1"}}"#),
        ("element not an object", r#"{"keys":["k1"]}"#),
        ("duplicate kid", r#"{"keys":[{"kid":"k1"},{"kid":"k1"}]}"#),
        (
            "duplicate keys member",
            r#"{"keys":[{"kid":"k1"}],"keys":[{"kid":"k2"}]}"#,
        ),
        ("trailing garbage", r#"{"keys":[{"kid":"k1"}]}x"#),
    ] {
        let fake = Fake::reply(200, body);
        assert_eq!(
            run(&fake).unwrap_err(),
            PluginError::InvalidResponse,
            "{case}"
        );
        assert_eq!(fake.urls(), vec![JWKS], "{case}");
    }
}

#[test]
fn secr_23_debug_and_display_do_not_leak_values() {
    const S: &str = "SENTINEL-7b2e";
    let uri = format!("https://idp.example/{S}");
    let body = format!(r#"{{"keys":[{{"kid":"{S}"}}]}}"#);
    let ok_fake = Fake::reply(200, body);
    let allowlist = allowlist("a", &uri);
    let ok_scoped = ConnectionOutbound::new(&allowlist, &ok_fake);
    let fetcher = OutboundJwksFetch::new(&ok_scoped, JwksFetchLimits::new(LIMIT));
    let ok = block_on(fetch_connection_jwks(&source(&uri), &fetcher)).unwrap();
    let bad_fake = Fake::reply(200, S);
    let bad_scoped = ConnectionOutbound::new(&allowlist, &bad_fake);
    let bad = OutboundJwksFetch::new(&bad_scoped, JwksFetchLimits::new(LIMIT));
    let err = block_on(fetch_connection_jwks(&source(&uri), &bad)).unwrap_err();
    for s in [
        format!("{fetcher:?}"),
        format!("{ok_scoped:?}"),
        format!("{ok:?}"),
        format!("{err:?}"),
        format!("{err}"),
    ] {
        assert!(!s.contains(S), "{s}");
    }
}

#[test]
fn jwks_fetch_future_is_send() {
    fn send<T: Send>(_: &T) {}
    let fake = Fake::reply(200, BODY);
    let allowlist = allowlist("a", JWKS);
    let scoped = ConnectionOutbound::new(&allowlist, &fake);
    let fetcher = OutboundJwksFetch::new(&scoped, JwksFetchLimits::new(LIMIT));
    let src = source(JWKS);
    let future = fetch_connection_jwks(&src, &fetcher);
    send(&future);
    block_on(future).unwrap();
}

// 送信前の拒否は種別だけでは通信の失敗と区別できないので、内側の口の送信回数で確かめる。
fn fetch_through(list: &OutboundAllowlist, fake: &Fake) -> Result<ConnectionJwks, PluginError> {
    let scoped = ConnectionOutbound::new(list, fake);
    let fetcher = OutboundJwksFetch::new(&scoped, JwksFetchLimits::new(LIMIT));
    block_on(fetch_connection_jwks(&source(JWKS), &fetcher))
}

#[test]
fn host_9_refuses_to_send_outside_the_allowlist_or_for_another_connection() {
    for (case, list, want_ok) in [
        ("same connection", allowlist("a", JWKS), true),
        ("not in the allowlist", allowlist("a", OTHER), false),
        // 取得先は両方の許可リストにある。拒否の理由は接続の取り違えだけ。
        ("another connection", allowlist("b", JWKS), false),
    ] {
        let fake = Fake::reply(200, BODY);
        let got = fetch_through(&list, &fake);
        if want_ok {
            got.unwrap();
            assert_eq!(fake.urls(), vec![JWKS], "{case}");
        } else {
            assert_eq!(got.unwrap_err(), PluginError::IdpUnavailable, "{case}");
            assert!(fake.urls().is_empty(), "{case}");
        }
    }
}

#[test]
fn plg_8_key_list_over_100_is_not_fetched() {
    let body = |total: usize| {
        let keys: Vec<String> = (0..total)
            .map(|i| format!(r#"{{"kty":"RSA","kid":"k{i}"}}"#))
            .collect();
        format!(r#"{{"keys":[{}]}}"#, keys.join(","))
    };
    assert!(run_with(1 << 20, &Fake::reply(200, body(100))).is_ok());
    let over = run_with(1 << 20, &Fake::reply(200, body(101)));
    assert_eq!(over.unwrap_err(), PluginError::InvalidResponse);
}

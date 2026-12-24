//! discovery の取得と照合の試験（`PLG-30`・`PLG-31`・`PLG-38`。TASK-739 2/10・3/10）。公開 API だけを使う。

use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use std::sync::Mutex;

use fandhe_auth_core::external_assertion::AssertionIssuer;
use fandhe_auth_core::external_login::{ConnectionId, PluginError};
use fandhe_auth_core::outbound_http::{
    ConnectionOutbound, OutboundAllowlist, OutboundError, OutboundHttp, OutboundMethod,
    OutboundRequest, OutboundResponse,
};
use fandhe_auth_plugin_oidc::discovery::{
    DiscoveryLimits, DiscoveryVerified, verify_connection_discovery,
};
use fandhe_auth_plugin_oidc::id_token::ConnectionIssuer;
use fandhe_auth_plugin_oidc::jwks::{ConnectionKeySource, JwksUri, JwksUriLimits};
use fandhe_auth_secret::SecretString;

const ISSUER: &str = "https://idp.example";
const JWKS: &str = "https://idp.example/jwks";
const DISCOVERY: &str = "https://idp.example/.well-known/openid-configuration";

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
        let headers = vec![(
            "location".to_owned(),
            SecretString::new("https://other.example/"),
        )];
        Ok(OutboundResponse::new(
            status,
            headers,
            SecretString::new(body),
        ))
    }
}

fn document(issuer: &str, jwks_uri: &str) -> String {
    format!("{{\"issuer\":\"{issuer}\",\"jwks_uri\":\"{jwks_uri}\"}}")
}

fn issuer(id: &str, value: &str) -> ConnectionIssuer {
    ConnectionIssuer::new(
        ConnectionId::new(id).unwrap(),
        AssertionIssuer::new(value).unwrap(),
    )
}

// 上限は試験用の仮の値（本番の値ではない）。
fn key_source(id: &str, jwks_uri: &str) -> ConnectionKeySource {
    ConnectionKeySource::new(
        ConnectionId::new(id).unwrap(),
        JwksUri::new(jwks_uri, &JwksUriLimits::new(2048)).unwrap(),
    )
}

// 上限は試験用の仮の値（本番の値ではない）。
const LIMIT: usize = 4096;

fn limits() -> DiscoveryLimits {
    DiscoveryLimits::new(LIMIT)
}

// issuer の値ごとに、実際の取得先を登録する。取得先を作れない値の試験は、固定の取得先を登録する。
fn allowlist(id: &str, issuer_value: &str) -> OutboundAllowlist {
    let base = issuer_value.strip_suffix('/').unwrap_or(issuer_value);
    let url = format!("{base}/.well-known/openid-configuration");
    let id = ConnectionId::new(id).unwrap();
    OutboundAllowlist::new(id.clone(), [url.as_str()])
        .unwrap_or_else(|_| OutboundAllowlist::new(id, [DISCOVERY]).unwrap())
}

fn run(issuer_value: &str, fake: &Fake) -> Result<DiscoveryVerified, PluginError> {
    let list = allowlist("a", issuer_value);
    block_on(verify_connection_discovery(
        &issuer("a", issuer_value),
        &key_source("a", JWKS),
        &limits(),
        &ConnectionOutbound::new(&list, fake),
    ))
}

#[test]
fn plg_30_verifies_matching_document() {
    let fake = Fake::reply(200, document(ISSUER, JWKS));
    assert_eq!(run(ISSUER, &fake).unwrap().connection_id().as_str(), "a");
}

#[test]
fn plg_31_sends_one_bare_get_to_well_known_path() {
    for (value, url) in [
        (ISSUER, DISCOVERY),
        (
            "https://idp.example/tenant",
            "https://idp.example/tenant/.well-known/openid-configuration",
        ),
        ("https://idp.example/", DISCOVERY),
    ] {
        let fake = Fake::reply(200, document(value, JWKS));
        run(value, &fake).unwrap();
        let sent = fake.sent.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].method, OutboundMethod::Get);
        assert_eq!(sent[0].url, url);
        assert!(sent[0].bare);
    }
}

#[test]
fn plg_30_rejects_issuer_mismatch() {
    for observed in [
        "https://other.example",
        "https://idp.example/",
        "https://IDP.example",
        "https://idp.example:443",
    ] {
        let fake = Fake::reply(200, document(observed, JWKS));
        assert_eq!(
            run(ISSUER, &fake).unwrap_err(),
            PluginError::Issuer,
            "{observed}"
        );
    }
}

#[test]
fn host_8_rejects_jwks_uri_mismatch_without_following_it() {
    let fake = Fake::reply(200, document(ISSUER, "https://other.example/jwks"));
    assert_eq!(
        run(ISSUER, &fake).unwrap_err(),
        PluginError::InvalidResponse
    );
    assert_eq!(fake.urls(), vec![DISCOVERY]);
}

#[test]
fn plg_30_rejects_invalid_document() {
    for (body, want) in [
        ("not json".to_owned(), PluginError::InvalidResponse),
        (format!("{{\"jwks_uri\":\"{JWKS}\"}}"), PluginError::Issuer),
        (
            format!("{{\"issuer\":\"{ISSUER}\"}}"),
            PluginError::InvalidResponse,
        ),
    ] {
        let fake = Fake::reply(200, body.clone());
        assert_eq!(run(ISSUER, &fake).unwrap_err(), want, "{body}");
    }
}

#[test]
fn plg_30_rejects_wrong_value_types() {
    for raw in ["123", "null", "true", "{}", "[\"https://idp.example\"]"] {
        let body = format!("{{\"issuer\":{raw},\"jwks_uri\":\"{JWKS}\"}}");
        let fake = Fake::reply(200, body);
        assert_eq!(
            run(ISSUER, &fake).unwrap_err(),
            PluginError::Issuer,
            "issuer: {raw}"
        );
    }
    for raw in [
        "123",
        "null",
        "true",
        "{}",
        "[\"https://idp.example/jwks\"]",
    ] {
        let body = format!("{{\"issuer\":\"{ISSUER}\",\"jwks_uri\":{raw}}}");
        let fake = Fake::reply(200, body);
        assert_eq!(
            run(ISSUER, &fake).unwrap_err(),
            PluginError::InvalidResponse,
            "jwks_uri: {raw}"
        );
    }
}

#[test]
fn plg_30_rejects_duplicate_issuer_key_and_non_object() {
    let other = "https://other.example";
    for body in [
        format!("{{\"issuer\":\"{ISSUER}\",\"jwks_uri\":\"{JWKS}\",\"issuer\":\"{other}\"}}"),
        // エスケープを解くと同じ名前になる形。
        format!("{{\"issuer\":\"{ISSUER}\",\"jwks_uri\":\"{JWKS}\",\"\\u0069ssuer\":\"{other}\"}}"),
        format!("[{}]", document(ISSUER, JWKS)),
    ] {
        let fake = Fake::reply(200, body.clone());
        assert_eq!(
            run(ISSUER, &fake).unwrap_err(),
            PluginError::InvalidResponse,
            "{body}"
        );
    }
}

#[test]
fn plg_30_compares_values_after_unescaping() {
    let body = document(r"https:\/\/idp.example", r"https:\/\/idp.example\/jwks");
    let fake = Fake::reply(200, body);
    run(ISSUER, &fake).unwrap();
}

#[test]
fn plg_30_refuses_to_send_for_other_connection_or_unsafe_issuer() {
    let fake = Fake::reply(200, document(ISSUER, JWKS));
    let list = allowlist("a", ISSUER);
    let r = block_on(verify_connection_discovery(
        &issuer("a", ISSUER),
        &key_source("b", JWKS),
        &limits(),
        &ConnectionOutbound::new(&list, &fake),
    ));
    assert_eq!(r.unwrap_err(), PluginError::Issuer);
    for bad in [
        "http://idp.example",
        "idp.example",
        "https://",
        "https://idp.example?k=v",
        "https://idp.example#f",
        "https://u@idp.example",
        "https://idp.exa mple",
    ] {
        assert_eq!(run(bad, &fake).unwrap_err(), PluginError::Issuer, "{bad}");
    }
    assert!(fake.urls().is_empty());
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
        assert_eq!(run(ISSUER, &fake).unwrap_err(), want, "{error:?}");
        assert_eq!(fake.urls().len(), 1);
    }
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
        let fake = Fake::reply(status, document(ISSUER, JWKS));
        assert_eq!(run(ISSUER, &fake).unwrap_err(), want, "{status}");
        assert_eq!(fake.urls(), vec![DISCOVERY]);
    }
}

// 正しい文書から 1 点だけ変えた本文が、期待の種別で拒否され、送信は取得先への 1 回だけであることを確かめる。
fn assert_rejected(case: &str, body: String, want: PluginError) {
    // 上限の超過による拒否と取り違えない。
    assert!(body.len() <= LIMIT, "{case}: over the limit");
    let fake = Fake::reply(200, body);
    assert_eq!(run(ISSUER, &fake).unwrap_err(), want, "{case}");
    assert_eq!(fake.urls(), vec![DISCOVERY], "{case}");
}

fn assert_baseline_accepted() {
    run(ISSUER, &Fake::reply(200, document(ISSUER, JWKS))).unwrap();
    // with_extra の形自体は受理される（拒否が本文の組み立て誤りによる空振りでないことの対照）。
    run(ISSUER, &Fake::reply(200, with_extra("\"x\":\"ok\""))).unwrap();
}

// 正しい 2 項目の後ろに、使わないメンバーなどを足した本文。
fn with_extra(extra: &str) -> String {
    format!("{{\"issuer\":\"{ISSUER}\",\"jwks_uri\":\"{JWKS}\",{extra}}}")
}

#[test]
fn plg_30_rejects_every_truncated_document() {
    assert_baseline_accepted();
    let body = document(ISSUER, JWKS);
    for end in 0..body.len() {
        assert_rejected(
            &format!("prefix of {end} bytes"),
            body[..end].to_owned(),
            PluginError::InvalidResponse,
        );
    }
}

#[test]
fn plg_30_rejects_malformed_json_text() {
    assert_baseline_accepted();
    let body = document(ISSUER, JWKS);
    let inner = &body[..body.len() - 1];
    for (case, bad) in [
        ("whitespace only", " \t\r\n".to_owned()),
        ("trailing garbage", format!("{body}x")),
        ("two objects", format!("{body}{body}")),
        ("trailing raw NUL", format!("{body}\u{0}")),
        ("leading BOM", format!("\u{feff}{body}")),
        ("leading NBSP", format!("\u{a0}{body}")),
        ("comment", format!("{inner}/* c */}}")),
        ("trailing comma", format!("{inner},}}")),
        ("single quotes", body.replace('"', "'")),
    ] {
        assert_rejected(case, bad, PluginError::InvalidResponse);
    }
}

#[test]
fn plg_30_rejects_duplicate_top_level_keys() {
    assert_baseline_accepted();
    let other = "https://other.example/jwks";
    for (case, bad) in [
        (
            "issuer twice with the same value",
            with_extra(&format!("\"issuer\":\"{ISSUER}\"")),
        ),
        (
            "jwks_uri, expected value first",
            with_extra(&format!("\"jwks_uri\":\"{other}\"")),
        ),
        (
            "jwks_uri, expected value last",
            format!("{{\"issuer\":\"{ISSUER}\",\"jwks_uri\":\"{other}\",\"jwks_uri\":\"{JWKS}\"}}"),
        ),
        (
            "jwks_uri, escaped name",
            with_extra(&format!("\"\\u006awks_uri\":\"{other}\"")),
        ),
        ("unused key", with_extra("\"x\":1,\"x\":2")),
    ] {
        assert_rejected(case, bad, PluginError::InvalidResponse);
    }
}

#[test]
fn plg_30_rejects_invalid_string_encoding() {
    assert_baseline_accepted();
    // 使わないメンバーに置き、期待値の不一致ではなく文字列の検査で拒否されることを見る。
    for (case, value) in [
        ("lone high surrogate escape", "\\ud800"),
        ("lone low surrogate escape", "\\udc00"),
        ("high surrogate without low", "\\ud800\\u0041"),
        ("raw control character", "\u{1}"),
        ("raw newline", "\n"),
        ("undefined escape", "\\q"),
        ("short unicode escape", "\\u12"),
    ] {
        let bad = with_extra(&format!("\"x\":\"{value}\""));
        assert_rejected(case, bad, PluginError::InvalidResponse);
    }
}

#[test]
fn plg_30_rejects_lookalike_values_and_names() {
    assert_baseline_accepted();
    // (ケース名, 元の値を近い値に変える関数)
    type Change = fn(&str) -> String;
    let variants: [(&str, Change); 6] = [
        ("escaped NUL suffix", |v| format!("{v}\\u0000")),
        ("U+FFFD suffix", |v| format!("{v}\u{fffd}")),
        ("zero width space", |v| format!("{v}\u{200b}")),
        ("cyrillic lookalike", |v| v.replacen('i', "\u{456}", 1)),
        ("leading space", |v| format!(" {v}")),
        ("trailing space", |v| format!("{v} ")),
    ];
    for (case, change) in variants {
        assert_rejected(
            &format!("issuer: {case}"),
            document(&change(ISSUER), JWKS),
            PluginError::Issuer,
        );
        assert_rejected(
            &format!("jwks_uri: {case}"),
            document(ISSUER, &change(JWKS)),
            PluginError::InvalidResponse,
        );
    }
    let body = document(ISSUER, JWKS);
    for (case, bad, want) in [
        (
            "name: Issuer",
            body.replace("\"issuer\"", "\"Issuer\""),
            PluginError::Issuer,
        ),
        (
            "name: issuer with escaped NUL",
            body.replace("\"issuer\"", "\"issuer\\u0000\""),
            PluginError::Issuer,
        ),
        (
            "name: JWKS_URI",
            body.replace("\"jwks_uri\"", "\"JWKS_URI\""),
            PluginError::InvalidResponse,
        ),
        (
            "members one level down",
            format!("{{\"metadata\":{body}}}"),
            PluginError::Issuer,
        ),
        ("empty object", "{}".to_owned(), PluginError::Issuer),
    ] {
        assert_rejected(case, bad, want);
    }
}

#[test]
fn plg_30_rejects_unclosed_deep_nesting_without_panic() {
    assert_baseline_accepted();
    let body = with_extra(&format!("\"x\":{}", "[".repeat(100_000)));
    // 配列は閉じないので、拒否の理由は文法の誤りで、深さの上限ではない。深い入力でパニックしないことを見る。
    // 本文の上限はこの試験だけの仮の値。大きさの超過で拒否されないようにする。
    let limits = DiscoveryLimits::new(body.len());
    let fake = Fake::reply(200, body);
    let list = allowlist("a", ISSUER);
    let r = block_on(verify_connection_discovery(
        &issuer("a", ISSUER),
        &key_source("a", JWKS),
        &limits,
        &ConnectionOutbound::new(&list, &fake),
    ));
    assert_eq!(r.unwrap_err(), PluginError::InvalidResponse);
    assert_eq!(fake.urls(), vec![DISCOVERY]);
}

#[test]
fn plg_30_enforces_body_limit() {
    let body = document(ISSUER, JWKS);
    for (limit, ok) in [(body.len(), true), (body.len() - 1, false)] {
        let fake = Fake::reply(200, body.clone());
        let list = allowlist("a", ISSUER);
        let r = block_on(verify_connection_discovery(
            &issuer("a", ISSUER),
            &key_source("a", JWKS),
            &DiscoveryLimits::new(limit),
            &ConnectionOutbound::new(&list, &fake),
        ));
        match r {
            Ok(_) => assert!(ok),
            Err(e) => {
                assert!(!ok);
                assert_eq!(e, PluginError::InvalidResponse);
            }
        }
    }
}

#[test]
fn secr_23_debug_and_display_do_not_leak_values() {
    const S: &str = "SENTINEL-4c1d";
    let value = format!("https://idp.example/{S}");
    let jwks_uri = format!("https://idp.example/{S}/jwks");
    let body = format!("{{\"issuer\":\"{value}\",\"jwks_uri\":\"{jwks_uri}\",\"note\":\"{S}\"}}");
    let list = allowlist("a", &value);
    let fake = Fake::reply(200, body.clone());
    let ok = block_on(verify_connection_discovery(
        &issuer("a", &value),
        &key_source("a", &jwks_uri),
        &limits(),
        &ConnectionOutbound::new(&list, &fake),
    ))
    .unwrap();
    let err = run(&value, &Fake::reply(200, body)).unwrap_err();
    for s in [format!("{ok:?}"), format!("{err:?}"), format!("{err}")] {
        assert!(!s.contains(S), "{s}");
    }
}

#[test]
fn discovery_future_is_send() {
    fn send<T: Send>(_: &T) {}
    let fake = Fake::reply(200, document(ISSUER, JWKS));
    let (i, k, l) = (issuer("a", ISSUER), key_source("a", JWKS), limits());
    let list = allowlist("a", ISSUER);
    let scoped = ConnectionOutbound::new(&list, &fake);
    let future = verify_connection_discovery(&i, &k, &l, &scoped);
    send(&future);
    block_on(future).unwrap();
}

// 送信前の拒否は種別だけでは通信の失敗と区別できないので、内側の口の送信回数で確かめる。
#[test]
fn host_9_refuses_to_send_outside_the_allowlist_or_for_another_connection() {
    for (case, list, want_ok) in [
        ("same connection", allowlist("a", ISSUER), true),
        (
            "not in the allowlist",
            allowlist("a", "https://other.example"),
            false,
        ),
        // 取得先は両方の許可リストにある。拒否の理由は接続の取り違えだけ。
        ("another connection", allowlist("b", ISSUER), false),
    ] {
        let fake = Fake::reply(200, document(ISSUER, JWKS));
        let got = block_on(verify_connection_discovery(
            &issuer("a", ISSUER),
            &key_source("a", JWKS),
            &limits(),
            &ConnectionOutbound::new(&list, &fake),
        ));
        if want_ok {
            got.unwrap();
            assert_eq!(fake.urls(), vec![DISCOVERY], "{case}");
        } else {
            assert_eq!(got.unwrap_err(), PluginError::IdpUnavailable, "{case}");
            assert!(fake.urls().is_empty(), "{case}");
        }
    }
}

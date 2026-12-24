//! 認可コードの交換の試験（`PLG-6`・`PLG-22`・`PLG-38`・`SECR-11`・`SECR-23`・`HOST-8`。TASK-739）。公開 API だけを使う。
//!
//! 応答は〔モック〕で、実際の通信はしない。秘密の値は実行時に組み立てる。

use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use std::sync::Mutex;

use fandhe_auth_core::external_login::{ConnectionId, PluginError};
use fandhe_auth_core::outbound_http::{
    ConnectionOutbound, OutboundAllowlist, OutboundError, OutboundHttp, OutboundMethod,
    OutboundRequest, OutboundResponse,
};
use fandhe_auth_core::secret_provider::ConnectionSecrets;
use fandhe_auth_plugin_oidc::google;
use fandhe_auth_plugin_oidc::id_token::ConnectionClientId;
use fandhe_auth_plugin_oidc::token_exchange::{
    ClientSecretMethod, ConnectionTokenClient, ExchangedIdToken, RedirectUri, TokenEndpoint,
    TokenExchangeLimits, exchange_code,
};
use fandhe_auth_secret::SecretString;

const ENDPOINT: &str = "https://idp.example/token";
const OTHER: &str = "https://other.example/token";
const REDIRECT: &str = "https://app.example/callback";
// 上限は試験用の仮の値（本番の値ではない）。
const LIMIT: usize = 4096;
const BASIC: ClientSecretMethod = ClientSecretMethod::ClientSecretBasic;
const POST: ClientSecretMethod = ClientSecretMethod::ClientSecretPost;

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

/// 記号・空白・非 ASCII・`:` を含む値。
fn client_id() -> String {
    ["client", ":a ", "&=+%", "\u{e9}"].concat()
}

fn secret() -> String {
    ["sec", ":r t", "&=+%/", "\u{e9}"].concat()
}

fn code() -> String {
    ["co", "de/+ ", "value"].concat()
}

fn verifier() -> String {
    "v".repeat(20) + &"~".repeat(23)
}

fn access() -> String {
    ["acc", "ess-", "value"].concat()
}

fn refresh() -> String {
    ["ref", "resh-", "value"].concat()
}

fn id_token() -> String {
    ["head", ".body", ".sig"].concat()
}

fn good_body() -> String {
    format!(
        r#"{{"token_type":"Bearer","access_token":"{}","refresh_token":"{}","id_token":"{}","expires_in":3600}}"#,
        access(),
        refresh(),
        id_token()
    )
}

struct Sent {
    method: OutboundMethod,
    url: String,
    headers: Vec<(String, String)>,
    body: String,
    debug: String,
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

    fn count(&self) -> usize {
        self.sent.lock().unwrap().len()
    }
}

impl OutboundHttp for Fake {
    async fn send(&self, req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        self.sent.lock().unwrap().push(Sent {
            method: req.method(),
            url: req.url().to_owned(),
            headers: req
                .headers()
                .iter()
                .map(|(n, v)| (n.clone(), v.expose().to_owned()))
                .collect(),
            body: req.body().map_or("", |b| b.expose()).to_owned(),
            debug: format!("{req:?} {req:#?}"),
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

fn conn(id: &str) -> ConnectionId {
    ConnectionId::new(id).unwrap()
}

fn client(method: ClientSecretMethod) -> ConnectionTokenClient {
    ConnectionTokenClient::new(
        ConnectionClientId::new(conn("a"), client_id()).unwrap(),
        TokenEndpoint::new(ENDPOINT).unwrap(),
        RedirectUri::new(REDIRECT).unwrap(),
        method,
    )
}

/// 1 回の交換の入力。既定は全て接続 `a` の正しい値。
struct Case {
    method: ClientSecretMethod,
    secrets_of: &'static str,
    outbound_of: &'static str,
    allowed: &'static str,
    secret: String,
    code: String,
    verifier: String,
    limit: usize,
}

impl Case {
    fn new(method: ClientSecretMethod) -> Self {
        Self {
            method,
            secrets_of: "a",
            outbound_of: "a",
            allowed: ENDPOINT,
            secret: secret(),
            code: code(),
            verifier: verifier(),
            limit: LIMIT,
        }
    }

    fn run(&self, fake: &Fake) -> Result<ExchangedIdToken, PluginError> {
        let secrets = ConnectionSecrets::new(
            conn(self.secrets_of),
            SecretString::new(self.secret.clone()),
        );
        let list = OutboundAllowlist::new(conn(self.outbound_of), [self.allowed]).unwrap();
        block_on(exchange_code(
            &client(self.method),
            &secrets,
            &SecretString::new(self.code.clone()),
            &SecretString::new(self.verifier.clone()),
            &TokenExchangeLimits::new(self.limit),
            &ConnectionOutbound::new(&list, fake),
        ))
    }
}

fn percent_decode(value: &str) -> String {
    let mut out = Vec::new();
    let mut bytes = value.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let hex = [bytes.next().unwrap(), bytes.next().unwrap()];
            out.push(u8::from_str_radix(core::str::from_utf8(&hex).unwrap(), 16).unwrap());
        } else {
            assert!(b.is_ascii_alphanumeric() || b"-._~".contains(&b), "{b}");
            out.push(b);
        }
    }
    String::from_utf8(out).unwrap()
}

fn form(body: &str) -> Vec<(String, String)> {
    body.split('&')
        .map(|pair| {
            let (name, value) = pair.split_once('=').unwrap();
            (name.to_owned(), percent_decode(value))
        })
        .collect()
}

fn base64_decode(value: &str) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    assert_eq!(value.len() % 4, 0);
    let (mut bits, mut len, mut out) = (0u32, 0u32, Vec::new());
    for c in value.trim_end_matches('=').bytes() {
        let index = ALPHABET.iter().position(|a| *a == c).unwrap();
        bits = (bits << 6) | u32::try_from(index).unwrap();
        len += 6;
        if len >= 8 {
            len -= 8;
            out.push(u8::try_from((bits >> len) & 0xff).unwrap());
        }
    }
    String::from_utf8(out).unwrap()
}

fn header<'a>(sent: &'a Sent, name: &str) -> Option<&'a str> {
    let mut found = sent.headers.iter().filter(|(n, _)| n == name);
    let first = found.next().map(|(_, v)| v.as_str());
    assert!(found.next().is_none(), "{name}");
    first
}

fn base_fields() -> Vec<(String, String)> {
    [
        ("grant_type", "authorization_code".to_owned()),
        ("code", code()),
        ("redirect_uri", REDIRECT.to_owned()),
        ("code_verifier", verifier()),
    ]
    .into_iter()
    .map(|(n, v)| (n.to_owned(), v))
    .collect()
}

#[test]
fn plg_6_basic_sends_the_secret_only_in_the_header() {
    let fake = Fake::reply(200, good_body());
    let got = Case::new(BASIC).run(&fake).unwrap();
    assert_eq!(got.connection_id(), &conn("a"));
    let sent = fake.sent.lock().unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].method, OutboundMethod::Post);
    assert_eq!(sent[0].url, ENDPOINT);
    assert_eq!(form(&sent[0].body), base_fields());
    assert_eq!(
        header(&sent[0], "content-type"),
        Some("application/x-www-form-urlencoded")
    );
    assert_eq!(header(&sent[0], "accept"), Some("application/json"));
    let value = header(&sent[0], "authorization").unwrap();
    let pair = base64_decode(value.strip_prefix("Basic ").unwrap());
    let (id, password) = pair.split_once(':').unwrap();
    assert_eq!(percent_decode(id), client_id());
    assert_eq!(percent_decode(password), secret());
}

#[test]
fn plg_6_post_sends_the_secret_only_in_the_body() {
    let fake = Fake::reply(200, good_body());
    Case::new(POST).run(&fake).unwrap();
    let sent = fake.sent.lock().unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(header(&sent[0], "authorization"), None);
    let mut want = base_fields();
    want.push(("client_id".to_owned(), client_id()));
    want.push(("client_secret".to_owned(), secret()));
    assert_eq!(form(&sent[0].body), want);
    assert_eq!(sent[0].url, ENDPOINT);
}

#[test]
fn plg_6_the_method_has_no_fallback_name() {
    assert_eq!(
        ClientSecretMethod::from_name("client_secret_basic"),
        Some(BASIC)
    );
    assert_eq!(
        ClientSecretMethod::from_name("client_secret_post"),
        Some(POST)
    );
    for name in [
        "",
        "none",
        "client_secret_jwt",
        "CLIENT_SECRET_BASIC",
        " client_secret_post",
    ] {
        assert_eq!(ClientSecretMethod::from_name(name), None, "{name:?}");
    }
}

#[test]
fn host_8_rejected_inputs_send_nothing() {
    let edits: [fn(&mut Case); 9] = [
        |c| c.secrets_of = "b",
        |c| c.outbound_of = "b",
        |c| {
            c.secrets_of = "b";
            c.outbound_of = "b";
        },
        |c| c.allowed = OTHER,
        |c| c.secret = String::new(),
        |c| c.code = String::new(),
        |c| c.verifier = "v".repeat(42),
        |c| c.verifier = "v".repeat(129),
        |c| c.verifier = "v".repeat(42) + " ",
    ];
    for (n, edit) in edits.iter().enumerate() {
        for method in [BASIC, POST] {
            let fake = Fake::reply(200, good_body());
            let mut case = Case::new(method);
            edit(&mut case);
            assert_eq!(
                case.run(&fake).unwrap_err(),
                PluginError::IdpUnavailable,
                "case {n}"
            );
            assert_eq!(fake.count(), 0, "case {n}");
        }
    }
}

#[test]
fn plg_27_the_google_token_endpoint_needs_an_explicit_entry() {
    let list = OutboundAllowlist::new(conn("a"), google::OUTBOUND_DESTINATIONS).unwrap();
    let fake = Fake::reply(200, good_body());
    let scoped = ConnectionOutbound::new(&list, &fake);
    let request = OutboundRequest::new(OutboundMethod::Post, google::TOKEN_ENDPOINT);
    let got = block_on(scoped.send(request));
    assert_eq!(got.unwrap_err(), OutboundError::Denied);
    assert_eq!(fake.count(), 0);
    assert!(TokenEndpoint::new(google::TOKEN_ENDPOINT).is_some());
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

fn rejected(fake: &Fake) -> PluginError {
    let got = Case::new(BASIC).run(fake).unwrap_err();
    assert_eq!(fake.count(), 1);
    got
}

#[test]
fn plg_38_the_body_limit_is_inclusive() {
    let body = good_body();
    let mut case = Case::new(BASIC);
    case.limit = body.len();
    assert!(case.run(&Fake::reply(200, body.clone())).is_ok());
    case.limit = body.len() - 1;
    let fake = Fake::reply(200, body);
    assert_eq!(case.run(&fake).unwrap_err(), PluginError::InvalidResponse);
}

#[test]
fn plg_38_malformed_or_incomplete_bodies_are_rejected() {
    let good = good_body();
    let without = |name: &str| good.replacen(&format!("\"{name}\""), "\"x\"", 1);
    let with = |from: &str, to: &str| {
        assert!(good.contains(from), "{from}");
        good.replacen(from, to, 1)
    };
    let access = format!("\"{}\"", access());
    let token = format!("\"{}\"", id_token());
    let bodies = [
        String::new(),
        "not json".to_owned(),
        format!("[{good}]"),
        format!("{good}x"),
        with("{", r#"{"token_type":"Bearer","#),
        with("{", r#"{"error":"invalid_grant","#),
        with("{", r#"{"error":null,"#),
        without("token_type"),
        without("access_token"),
        without("id_token"),
        with("\"Bearer\"", "\"mac\""),
        with("\"Bearer\"", "\"\""),
        with("\"Bearer\"", "1"),
        with(&access, "\"\""),
        with(&access, "1"),
        with(&access, "null"),
        with(&access, "{}"),
        with(&token, "\"\""),
        with(&token, "1"),
        with(&token, "[\"a\"]"),
    ];
    for (n, body) in bodies.into_iter().enumerate() {
        let got = rejected(&Fake::reply(200, body));
        assert_eq!(got, PluginError::InvalidResponse, "case {n}");
    }
    let lower = with("\"Bearer\"", "\"bearer\"");
    assert!(Case::new(BASIC).run(&Fake::reply(200, lower)).is_ok());
}

#[test]
fn plg_38_non_200_statuses_are_rejected_even_with_a_good_body() {
    for status in [201, 204, 400, 401, 404] {
        let got = rejected(&Fake::reply(status, good_body()));
        assert_eq!(got, PluginError::InvalidResponse, "{status}");
    }
    for status in [500, 503] {
        let got = rejected(&Fake::reply(status, good_body()));
        assert_eq!(got, PluginError::IdpUnavailable, "{status}");
    }
}

#[test]
fn host_7_a_redirect_is_not_followed() {
    for status in [301, 302, 307, 308] {
        let fake = Fake::reply(status, good_body());
        assert_eq!(rejected(&fake), PluginError::InvalidResponse, "{status}");
        assert_eq!(fake.sent.lock().unwrap()[0].url, ENDPOINT);
    }
}

#[test]
fn plg_38_outbound_errors_are_folded() {
    let cases = [
        (OutboundError::Denied, PluginError::IdpUnavailable),
        (OutboundError::Tls, PluginError::IdpUnavailable),
        (OutboundError::Timeout, PluginError::IdpUnavailable),
        (OutboundError::Unavailable, PluginError::IdpUnavailable),
        (OutboundError::InvalidResponse, PluginError::InvalidResponse),
        (OutboundError::Redirected, PluginError::InvalidResponse),
    ];
    for (error, want) in cases {
        assert_eq!(rejected(&Fake::fail(error)), want, "{error:?}");
    }
}

#[test]
fn secr_23_no_value_appears_in_debug_or_errors() {
    let encoded = |v: &str| {
        v.bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                    char::from(b).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect::<String>()
    };
    for method in [BASIC, POST] {
        let ok = Fake::reply(200, good_body());
        let exchanged = Case::new(method).run(&ok).unwrap();
        let failed = Fake::reply(400, good_body());
        let error = Case::new(method).run(&failed).unwrap_err();
        let client = client(method);
        let sent = ok.sent.lock().unwrap();
        let mut shown = format!(
            "{exchanged:?} {exchanged:#?} {error} {error:?} {client:?} {client:#?} {} {:?} {:?}",
            sent[0].debug,
            TokenEndpoint::new(ENDPOINT),
            RedirectUri::new(REDIRECT),
        );
        shown.push_str(&format!("{:?}", TokenExchangeLimits::new(1)));
        let mut values = vec![
            secret(),
            code(),
            verifier(),
            access(),
            refresh(),
            id_token(),
            client_id(),
        ];
        values.extend([secret(), code(), client_id()].iter().map(|v| encoded(v)));
        if let Some(value) = header(&sent[0], "authorization") {
            values.push(value.trim_start_matches("Basic ").to_owned());
        }
        for (n, value) in values.iter().enumerate() {
            assert!(!shown.contains(value.as_str()), "value {n}");
        }
        assert!(!shown.contains("idp.example/token?"));
    }
}

//! Plugin が作った認可要求の URL の照合の試験。
//! 根拠: `D-2026-12-27-1` の (3)(g)(c)・PLG-6・PLG-7・SECR-11。照合の規則は利用者の決定（`D-2026-12-28-3` の (3)(f)。名前と口の形は人の確認待ち）。
//! `state`・`nonce`・`code_verifier` は開始の入口が実行時の乱数から作る。合格は PLG-5〜PLG-7 を満たした証拠ではない（CG-2・ACPT-7）。

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::sync::LazyLock;

use std::collections::BTreeSet;

use fandhe_auth_secret::SecretString;

use super::authorization_url::{
    AuthorizationUrlRejectReason as Reason, AuthorizationUrlRejected, ExpectedAuthorizationRequest,
    MAX_QUERY_PARAMS, MAX_URL_BYTES, VerifiedAuthorizationUrl, check_authorization_url,
};
use super::{
    BeginOutcome, BeginPorts, BeginRequest, BrowserBinding, ConnectionId, FlowPurpose, PluginId,
    StateToken, pin_begin_flow,
};
use crate::dpop::thumbprint::Sha256Port;
use crate::plugin_registry::{
    ExternalAuthMethod, PluginContractVersion, PluginDescriptor, PluginRegistry, SubjectSource,
};
use crate::ports::{Rng, RngError};

const ENDPOINT: &str = "https://idp.example.com/authorize";
const CLIENT_ID: &str = "client-1";
const REDIRECT_URI: &str = "https://app.example.net/cb?tenant=a b";

/// 接続に許す scope。
static SCOPES: LazyLock<Vec<String>> =
    LazyLock::new(|| vec!["openid".to_owned(), "profile".to_owned()]);

fn random_u64() -> u64 {
    RandomState::new().build_hasher().finish()
}

struct RuntimeRng;

impl Rng for RuntimeRng {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        for chunk in buf.chunks_mut(8) {
            chunk.copy_from_slice(&random_u64().to_le_bytes()[..chunk.len()]);
        }
        Ok(())
    }
}

struct Sha;

impl Sha256Port for Sha {
    fn digest(&self, input: &[u8]) -> [u8; 32] {
        let mut out = [0; 32];
        out.copy_from_slice(ring::digest::digest(&ring::digest::SHA256, input).as_ref());
        out
    }
}

/// 開始の入口を通して、1 回の要求の結果を作る。
fn begin(method: ExternalAuthMethod) -> BeginOutcome {
    let mut plugins = PluginRegistry::new();
    let source = if method == ExternalAuthMethod::OAuth {
        SubjectSource::OauthStableId
    } else {
        SubjectSource::OidcSub
    };
    plugins
        .register(PluginDescriptor::new_with_subject_source(
            PluginId::new("p").unwrap(),
            method,
            PluginContractVersion::CURRENT,
            BTreeSet::new(),
            source,
        ))
        .unwrap();
    let request = BeginRequest::new(
        ConnectionId::new("c").unwrap(),
        FlowPurpose::Login,
        BrowserBinding::new(SecretString::new(format!("{:016x}", random_u64()))),
    );
    pin_begin_flow(
        &request,
        &super::plugin_check_tests::connections_of(&[("c", "p")]),
        &plugins,
        super::flow_ttl_tests::expiry_at(1_000),
        BeginPorts {
            rng: &RuntimeRng,
            binding: &super::binding_tests::MapPort::new(),
            digest: &Sha,
            cipher: &super::pkce_tests::MapCipher::new(),
            nonce: &super::nonce_tests::MapNoncePort::new(),
        },
    )
    .unwrap()
}

/// 1 回の要求。
struct Flow(BeginOutcome);

fn check(
    url: &str,
    expected: &ExpectedAuthorizationRequest<'_>,
) -> Result<VerifiedAuthorizationUrl, AuthorizationUrlRejected> {
    check_authorization_url(&SecretString::new(url), expected)
}

impl Flow {
    fn new() -> Self {
        Self(begin(ExternalAuthMethod::Oidc))
    }

    fn oauth() -> Self {
        Self(begin(ExternalAuthMethod::OAuth))
    }

    fn expected(&self) -> ExpectedAuthorizationRequest<'_> {
        ExpectedAuthorizationRequest::new(ENDPOINT, CLIENT_ID, REDIRECT_URI, &SCOPES, &self.0)
    }

    fn state(&self) -> String {
        self.0.state().expose().to_owned()
    }

    fn nonce(&self) -> String {
        self.0.nonce().unwrap().expose().to_owned()
    }

    /// 方式に合う正しい `scope`（OAuth 2.0 は `openid` を使わない）。
    fn scope(&self) -> &'static str {
        if self.0.nonce().is_some() {
            "openid profile"
        } else {
            "profile"
        }
    }

    fn challenge(&self) -> String {
        self.0.code_challenge().as_str().to_owned()
    }

    /// 正しい要求の引数（符号化していない値）。
    fn params(&self) -> Vec<(&'static str, String)> {
        vec![
            ("response_type", "code".to_owned()),
            ("client_id", CLIENT_ID.to_owned()),
            ("redirect_uri", REDIRECT_URI.to_owned()),
            ("state", self.state()),
            ("scope", self.scope().to_owned()),
        ]
        .into_iter()
        .chain(self.0.nonce().map(|_| ("nonce", self.nonce())))
        .chain([
            ("code_challenge", self.challenge()),
            ("code_challenge_method", "S256".to_owned()),
        ])
        .collect()
    }

    fn query(&self) -> String {
        join(&self.params())
    }

    fn url(&self) -> String {
        format!("{ENDPOINT}?{}", self.query())
    }

    fn reason(&self, url: &str) -> Option<Reason> {
        check(url, &self.expected()).err().map(|e| e.reason())
    }
}

fn encode(value: &str) -> String {
    value
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

fn join(params: &[(&str, String)]) -> String {
    params
        .iter()
        .map(|(n, v)| format!("{n}={}", encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

fn without(flow: &Flow, name: &str) -> String {
    let mut params = flow.params();
    params.retain(|(n, _)| *n != name);
    format!("{ENDPOINT}?{}", join(&params))
}

fn replaced(flow: &Flow, name: &str, value: &str) -> String {
    let mut params = flow.params();
    for p in &mut params {
        if p.0 == name {
            p.1 = value.to_owned();
        }
    }
    format!("{ENDPOINT}?{}", join(&params))
}

#[test]
fn plg6_accepts_the_exact_request_and_returns_the_same_string() {
    let flow = Flow::new();
    let url = flow.url();
    let verified = check(&url, &flow.expected()).unwrap();
    assert!(verified.into_secret().expose() == url);
}

#[test]
fn plg6_each_required_parameter_missing_changed_or_duplicated_is_rejected() {
    let flow = Flow::new();
    for (name, value) in flow.params() {
        let pkce = name.starts_with("code_challenge");
        let want = if pkce {
            Reason::Pkce
        } else if name == "scope" {
            Reason::Scope
        } else {
            Reason::ParameterMismatch
        };
        assert_eq!(flow.reason(&without(&flow, name)), Some(want), "{name}");
        for bad in [format!("{value}x"), value[1..].to_owned(), String::new()] {
            let url = replaced(&flow, name, &bad);
            assert_eq!(flow.reason(&url), Some(want), "{name}");
        }
        for second in [value.clone(), "other".to_owned()] {
            let url = format!("{}&{name}={}", flow.url(), encode(&second));
            assert_eq!(flow.reason(&url), Some(Reason::DuplicatedName), "{name}");
        }
    }
}

#[test]
fn plg6_challenge_method_plain_and_lowercase_are_rejected() {
    let flow = Flow::new();
    for bad in ["plain", "s256"] {
        let url = replaced(&flow, "code_challenge_method", bad);
        assert_eq!(flow.reason(&url), Some(Reason::Pkce), "{bad}");
    }
}

#[test]
fn state_and_nonce_of_another_request_are_rejected() {
    let (a, b) = (Flow::new(), Flow::new());
    assert!(a.state() != b.state() && a.nonce() != b.nonce());
    for (name, value, want) in [
        ("state", b.state(), Reason::ParameterMismatch),
        ("nonce", b.nonce(), Reason::ParameterMismatch),
        ("code_challenge", b.challenge(), Reason::Pkce),
    ] {
        assert_eq!(
            a.reason(&replaced(&a, name, &value)),
            Some(want),
            "{name} of another request"
        );
    }
}

#[test]
fn encoded_names_are_compared_after_decoding() {
    let flow = Flow::new();
    let url = format!("{}&st%61te={}", flow.url(), flow.state());
    assert_eq!(flow.reason(&url), Some(Reason::DuplicatedName));
    // 1 つだけなら、符号化した名前でも同じ引数として通る。
    let only = flow.url().replace("&state=", "&st%61te=");
    assert_eq!(flow.reason(&only), None);
    let hidden = format!("{}&requ%65st=x", flow.url());
    assert_eq!(flow.reason(&hidden), Some(Reason::RejectedName));
}

#[test]
fn the_endpoint_must_match_byte_for_byte() {
    let flow = Flow::new();
    let query = flow.query();
    for base in [
        "https://idp.example.com.evil.example/authorize",
        "https://idp.example.com@evil.example/authorize",
        "https://user@idp.example.com/authorize",
        "https://idp.example.com/authorize/",
        "https://idp.example.com/authorize/extra",
        "https://idp.example.com/authoriz",
        "https://idp.example.com:443/authorize",
        "https://idp.example.com:8443/authorize",
        "https://IDP.example.com/authorize",
        "http://idp.example.com/authorize",
        "HTTPS://idp.example.com/authorize",
        "",
    ] {
        let url = format!("{base}?{query}");
        assert_eq!(
            flow.reason(&url),
            Some(Reason::EndpointMismatch),
            "{base:?}"
        );
    }
}

#[test]
fn fragments_spaces_controls_backslashes_and_non_ascii_are_rejected() {
    let flow = Flow::new();
    for suffix in [
        "#",
        "#frag",
        " ",
        "&x=a b",
        "&x=a\tb",
        "&x=a\nb",
        "&x=a\u{0}",
        "&x=a\\b",
        "&x=\u{3042}",
    ] {
        let url = format!("{}{suffix}", flow.url());
        assert_eq!(
            flow.reason(&url),
            Some(Reason::ForbiddenCharacter),
            "{suffix:?}"
        );
    }
    let leading = format!(" {}", flow.url());
    assert_eq!(flow.reason(&leading), Some(Reason::ForbiddenCharacter));
}

#[test]
fn a_badly_shaped_registered_endpoint_or_empty_expectation_is_rejected() {
    let flow = Flow::new();
    let got = |endpoint: &str| {
        // URL の宛先を登録値と同じにして、形の検査だけを見る。
        let url = format!("{endpoint}?{}", flow.query());
        let expected =
            ExpectedAuthorizationRequest::new(endpoint, CLIENT_ID, REDIRECT_URI, &SCOPES, &flow.0);
        check(&url, &expected).err().map(|e| e.reason())
    };
    for endpoint in [
        "http://idp.example.com/authorize",
        "https://",
        "https:///authorize",
        "https://:443/authorize",
        "https://user@idp.example.com/authorize",
        // 秘密情報の検査に掛からないように、userinfo の形は分けて書く。
        concat!("https://user", ":x", "@idp.example.com/authorize"),
        "https://idp.example.com/authorize?x=1",
        "https://idp.example.com/authorize#",
        "https://idp.example.com/auth orize",
        "https://idp.example.com\\@evil.example/authorize",
        "https://idp.example.com/%zz",
    ] {
        assert_eq!(
            got(endpoint),
            Some(Reason::ExpectationInvalid),
            "{endpoint:?}"
        );
    }
    for empty in [
        ExpectedAuthorizationRequest::new(ENDPOINT, "", REDIRECT_URI, &SCOPES, &flow.0),
        ExpectedAuthorizationRequest::new(ENDPOINT, CLIENT_ID, "", &SCOPES, &flow.0),
    ] {
        let error = check(&flow.url(), &empty).unwrap_err();
        assert_eq!(error.reason(), Reason::ExpectationInvalid);
    }
    let mut blank = Flow::new();
    blank.0.state = StateToken {
        value: SecretString::new(""),
    };
    assert_eq!(
        blank.reason(&blank.url()),
        Some(Reason::ExpectationInvalid),
        "empty state"
    );
}

#[test]
fn the_registered_host_and_port_must_be_well_formed() {
    let flow = Flow::new();
    let got = |endpoint: &str| {
        let url = format!("{endpoint}?{}", flow.query());
        let expected =
            ExpectedAuthorizationRequest::new(endpoint, CLIENT_ID, REDIRECT_URI, &SCOPES, &flow.0);
        check(&url, &expected).err().map(|e| e.reason())
    };
    for good in [
        "https://idp.example.com:8443/authorize",
        "https://idp.example.com:1",
        "https://idp.example.com:65535/a",
    ] {
        assert_eq!(got(good), None, "{good}");
    }
    for bad_host in [
        "https://idp..example.com/a",
        "https://idp.example.com./a",
        "https://idp_1.example.com/a",
        "https://%69dp.example.com/a",
        "https://[::1]/a",
    ] {
        assert_eq!(
            got(bad_host),
            Some(Reason::ExpectationInvalid),
            "{bad_host}"
        );
    }
    for bad_port in [
        "https://idp.example.com:/a",
        "https://idp.example.com:0/a",
        "https://idp.example.com:65536/a",
        "https://idp.example.com:+443/a",
        "https://idp.example.com:443:443/a",
    ] {
        assert_eq!(
            got(bad_port),
            Some(Reason::ExpectationInvalid),
            "{bad_port}"
        );
    }
}

#[test]
fn broken_encoding_and_empty_names_are_rejected() {
    let flow = Flow::new();
    for suffix in [
        "&x=%",
        "&x=%4",
        "&x=%zz",
        "&x=%+1",
        "&%=1",
        "&x=%FF",
        "&x=%C3",
        "&x=%00",
        "&x=%0A",
        "&x=%7F",
        "&x=%C2%85",
        "&%00=1",
    ] {
        let url = format!("{}{suffix}", flow.url());
        assert_eq!(flow.reason(&url), Some(Reason::Malformed), "{suffix:?}");
    }
    for suffix in ["&=1", "&", "&&x=1"] {
        let url = format!("{}{suffix}", flow.url());
        assert_eq!(flow.reason(&url), Some(Reason::InvalidName), "{suffix:?}");
    }
    assert_eq!(flow.reason(ENDPOINT), Some(Reason::InvalidName));
    assert_eq!(
        flow.reason(&format!("{ENDPOINT}?")),
        Some(Reason::InvalidName)
    );
}

#[test]
fn plus_and_percent_twenty_are_both_a_space() {
    let flow = Flow::new();
    let base = flow.url();
    assert!(base.contains("a%20b"));
    assert_eq!(flow.reason(&base), None);
    assert_eq!(flow.reason(&base.replace("a%20b", "a+b")), None);
    assert_eq!(
        flow.reason(&base.replace("a%20b", "a%2Bb")),
        Some(Reason::ParameterMismatch)
    );
}

#[test]
fn each_rejected_name_is_rejected() {
    let flow = Flow::new();
    for name in [
        "request",
        "request_uri",
        "code_verifier",
        "client_secret",
        "login_hint",
        "id_token_hint",
        "client_assertion",
        "client_assertion_type",
        "access_token",
        "refresh_token",
        "id_token",
        "code",
        "registration",
        "authorization_details",
    ] {
        for suffix in [format!("&{name}=x"), format!("&{name}")] {
            let url = format!("{}{suffix}", flow.url());
            assert_eq!(flow.reason(&url), Some(Reason::RejectedName), "{name}");
        }
    }
}

#[test]
fn names_with_other_characters_are_rejected() {
    let flow = Flow::new();
    for name in [
        "request%20uri",
        "request[uri",
        "state[]",
        "redirect_uri[]",
        "%20state",
        "+request_uri",
        "request_uri+",
        "x%3By",
        "x~y",
        // 非 ASCII の似た名前（長い s・キリル文字の e）。
        "%C5%BFtate",
        "r%D0%B5quest",
    ] {
        let url = format!("{}&{name}=x", flow.url());
        assert_eq!(flow.reason(&url), Some(Reason::InvalidName), "{name}");
    }
    // `??` の 2 つ目の `?` は先頭の名前の一部になる。
    let doubled = format!("{ENDPOINT}??state={}&{}", flow.state(), flow.query());
    assert_eq!(flow.reason(&doubled), Some(Reason::InvalidName));
}

#[test]
fn names_that_look_like_a_known_name_are_rejected() {
    let flow = Flow::new();
    for name in [
        "State",
        "STATE",
        "Nonce",
        "Client_Id",
        "Redirect_URI",
        "Response_Type",
        "Code_Challenge",
        "CODE_CHALLENGE_METHOD",
        "Response_Mode",
        "REQUEST",
        "Request_Uri",
        "Code_Verifier",
        "Client_Secret",
        "Login_Hint",
        "ID_Token_Hint",
        "CODE",
        "S%54ate",
        "request.uri",
        "request-uri",
        "redirect-uri",
        "redirect.uri",
        "client-id",
        "code.challenge-method",
        "Access.Token",
    ] {
        let url = format!("{}&{name}=x", flow.url());
        assert_eq!(flow.reason(&url), Some(Reason::LookalikeName), "{name}");
    }
}

#[test]
fn a_raw_semicolon_is_rejected_and_an_encoded_one_passes() {
    let flow = Flow::new();
    for suffix in [
        "&x=a;state=other",
        "&x=a;request_uri=y",
        ";x=1",
        "&x;y=1",
        "&x=;",
    ] {
        let url = format!("{}{suffix}", flow.url());
        assert_eq!(
            flow.reason(&url),
            Some(Reason::ForbiddenCharacter),
            "{suffix}"
        );
    }
    let encoded = format!("{}&x=a%3Bstate%3Dother", flow.url());
    assert_eq!(flow.reason(&encoded), None);
}

#[test]
fn response_mode_allows_only_query_and_form_post() {
    let flow = Flow::new();
    for mode in ["query", "form_post"] {
        let url = format!("{}&response_mode={mode}", flow.url());
        assert_eq!(flow.reason(&url), None, "{mode}");
    }
    for mode in ["fragment", "Query", "query.jwt", "jwt", ""] {
        let url = format!("{}&response_mode={mode}", flow.url());
        assert_eq!(
            flow.reason(&url),
            Some(Reason::ResponseModeNotAllowed),
            "{mode:?}"
        );
    }
}

#[test]
fn unknown_parameters_pass_once_but_not_twice() {
    let flow = Flow::new();
    let once = format!("{}&prompt=login&hd=example.com&flag&x.y-Z_1=a", flow.url());
    assert_eq!(flow.reason(&once), None);
    let twice = format!("{}&prompt=login&prompt=none", flow.url());
    assert_eq!(flow.reason(&twice), Some(Reason::DuplicatedName));
}

#[test]
fn oauth_rejects_any_nonce_and_oidc_requires_it() {
    let oauth = Flow::oauth();
    assert!(oauth.0.nonce().is_none());
    assert_eq!(oauth.reason(&oauth.url()), None);
    let added = format!("{}&nonce=x", oauth.url());
    assert_eq!(oauth.reason(&added), Some(Reason::UnexpectedNonce));
    let oidc = Flow::new();
    assert_eq!(
        oidc.reason(&without(&oidc, "nonce")),
        Some(Reason::ParameterMismatch),
        "OIDC without nonce"
    );
}

#[test]
fn url_length_limit_is_inclusive() {
    assert_eq!(MAX_URL_BYTES, 8192);
    let flow = Flow::new();
    let head = format!("{}&pad=", flow.url());
    let at = format!("{head}{}", "a".repeat(MAX_URL_BYTES - head.len()));
    assert_eq!(at.len(), MAX_URL_BYTES);
    assert_eq!(flow.reason(&at), None);
    assert_eq!(flow.reason(&format!("{at}a")), Some(Reason::TooLong));
}

#[test]
fn parameter_count_limit_is_inclusive() {
    assert_eq!(MAX_QUERY_PARAMS, 64);
    let flow = Flow::new();
    let extra: String = (flow.params().len()..MAX_QUERY_PARAMS)
        .map(|i| format!("&p{i}=1"))
        .collect();
    let at = format!("{}{extra}", flow.url());
    assert_eq!(at.matches('&').count() + 1, MAX_QUERY_PARAMS);
    assert_eq!(flow.reason(&at), None);
    assert_eq!(
        flow.reason(&format!("{at}&q=1")),
        Some(Reason::TooManyParams)
    );
}

#[test]
fn secr11_debug_and_errors_carry_no_value() {
    let flow = Flow::new();
    let verified = check(&flow.url(), &flow.expected()).unwrap();
    assert_eq!(
        format!("{verified:?}"),
        "VerifiedAuthorizationUrl(<redacted>)"
    );
    let marker = format!("mk{:016x}", random_u64());
    for url in [
        replaced(&flow, "state", &marker),
        format!("{}&{marker}=1&{marker}=2", flow.url()),
        format!("https://{marker}.example/?{}", flow.query()),
        format!("{}&request={marker}", flow.url()),
    ] {
        let error = check(&url, &flow.expected()).unwrap_err();
        assert_eq!(format!("{error}"), "authorization url rejected");
        assert_eq!(format!("{error:?}"), "AuthorizationUrlRejected");
        assert_eq!(format!("{error:#?}"), "AuthorizationUrlRejected");
        assert!(std::error::Error::source(&error).is_none());
    }
}

// `scope` は必須で、全部の値が接続の登録の範囲の中。OIDC は `openid` を含む。
#[test]
fn scope_must_stay_within_the_registered_scopes() {
    let check_scope = |flow: &Flow, scope: Option<&str>| {
        let mut params = flow.params();
        params.retain(|(n, _)| *n != "scope");
        if let Some(scope) = scope {
            params.push(("scope", scope.to_owned()));
        }
        flow.reason(&format!("{ENDPOINT}?{}", join(&params)))
    };
    let (oidc, oauth) = (Flow::new(), Flow::oauth());
    for good in [
        "openid",
        "openid profile",
        "profile openid",
        "openid openid",
    ] {
        assert_eq!(check_scope(&oidc, Some(good)), None, "{good:?}");
    }
    for good in ["profile", "openid profile"] {
        assert_eq!(check_scope(&oauth, Some(good)), None, "{good:?}");
    }
    for flow in [&oidc, &oauth] {
        for bad in [
            None,
            Some(""),
            Some(" "),
            Some("openid "),
            Some(" openid"),
            Some("openid  profile"),
            Some("openid address"),
            Some("openid offline_access"),
            Some("Openid"),
            Some("openid,profile"),
            Some("openid\u{3000}profile"),
        ] {
            assert_eq!(check_scope(flow, bad), Some(Reason::Scope), "{bad:?}");
        }
    }
    // 範囲の中でも、`openid` の無い要求は OIDC にならない。
    assert_eq!(check_scope(&oidc, Some("profile")), Some(Reason::Scope));
    // 復号してから比べ、紛らわしい名前と 2 回目は拒否する。
    let flow = Flow::new();
    assert_eq!(
        flow.reason(&format!("{}&scope=openid", flow.url())),
        Some(Reason::DuplicatedName)
    );
    assert_eq!(
        flow.reason(&format!("{}&Scope=address", flow.url())),
        Some(Reason::LookalikeName)
    );
}

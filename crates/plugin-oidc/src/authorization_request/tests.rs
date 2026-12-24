//! 認可要求の引数の組と URL の試験。合格は〔モック〕の範囲で、`PLG-6` を満たした証拠ではない（`ACPT-7`）。

use core::time::Duration;

use fandhe_auth_core::external_login::{ConnectionId, ReauthRequirement};
use fandhe_auth_secret::SecretString;

use super::{
    AuthorizationEndpoint, AuthorizationRequestParams, AuthorizationUrl,
    InvalidAuthorizationRequest,
};
use crate::id_token::ConnectionClientId;
use crate::pkce::{CodeChallenge, Sha256Port, code_challenge};
use crate::reauth::{OidcReauthParams, reauth_params};
use crate::token_exchange::{
    ClientSecretMethod, ConnectionTokenClient, RedirectUri, TokenEndpoint,
};

struct Fixed;

impl Sha256Port for Fixed {
    fn digest(&self, _: &[u8]) -> [u8; 32] {
        [7; 32]
    }
}

fn client() -> ConnectionTokenClient {
    ConnectionTokenClient::new(
        ConnectionClientId::new(ConnectionId::new("conn-a").unwrap(), "client-a").unwrap(),
        TokenEndpoint::new("https://idp.example/token").unwrap(),
        RedirectUri::new("https://app.example/callback").unwrap(),
        ClientSecretMethod::ClientSecretBasic,
    )
}

fn challenge() -> CodeChallenge {
    code_challenge(&SecretString::new("v".repeat(43)), &Fixed).unwrap()
}

fn no_reauth() -> OidcReauthParams {
    reauth_params(ReauthRequirement::NotRequired, None)
}

fn build(
    scopes: &[&str],
    state: &str,
    nonce: &str,
    reauth: &OidcReauthParams,
) -> Result<Vec<(String, String)>, InvalidAuthorizationRequest> {
    let client = client();
    let challenge = challenge();
    let state = SecretString::new(state);
    let nonce = SecretString::new(nonce);
    let params =
        AuthorizationRequestParams::new(&client, scopes, &state, &nonce, &challenge, reauth)?;
    Ok(params
        .pairs()
        .into_iter()
        .map(|(n, v)| (n.to_owned(), v.to_owned()))
        .collect())
}

fn owned(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
        .collect()
}

#[test]
fn plg_6_required_parameters_appear_once_and_plain_never() {
    let got = build(&["openid", "email"], "s-1", "n-1", &no_reauth()).unwrap();
    let challenge = challenge();
    let want = owned(&[
        ("response_type", "code"),
        ("client_id", "client-a"),
        ("redirect_uri", "https://app.example/callback"),
        ("scope", "openid email"),
        ("state", "s-1"),
        ("nonce", "n-1"),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
    ]);
    assert_eq!(got, want);
    assert!(got.iter().all(|(_, v)| v != "plain"));
}

#[test]
fn plg_39_reauth_pairs_are_appended() {
    let reauth = reauth_params(ReauthRequirement::Required, Some(Duration::from_secs(90)));
    let got = build(&["openid"], "s", "n", &reauth).unwrap();
    let extra: Vec<(String, String)> = reauth
        .query_pairs()
        .into_iter()
        .map(|(n, v)| (n.to_owned(), v))
        .collect();
    assert_eq!(extra.len(), 2);
    assert_eq!(&got[got.len() - 2..], extra.as_slice());
}

#[test]
fn plg_6_empty_values_and_bad_scopes_are_rejected() {
    let none = no_reauth();
    let rejected = Err(InvalidAuthorizationRequest);
    assert_eq!(build(&["openid"], "", "n", &none), rejected);
    assert_eq!(build(&["openid"], "s", "", &none), rejected);
    let scopes: [&[&str]; 7] = [
        &[],
        &["email"],
        &["openid", "openid"],
        &["openid", ""],
        &["openid email"],
        &["openid", "a\"b"],
        &["openid", "a\\b"],
    ];
    for bad in scopes {
        assert_eq!(build(bad, "s", "n", &none), rejected, "{bad:?}");
    }
}

#[test]
fn secr_11_debug_shows_no_value() {
    let client = client();
    let challenge = challenge();
    let state = SecretString::new("state-value");
    let nonce = SecretString::new("nonce-value");
    let params = AuthorizationRequestParams::new(
        &client,
        &["openid"],
        &state,
        &nonce,
        &challenge,
        &no_reauth(),
    )
    .unwrap();
    assert_eq!(
        format!("{params:?}"),
        "AuthorizationRequestParams(<redacted>)"
    );
}

fn url(state: &str, nonce: &str, reauth: &OidcReauthParams) -> AuthorizationUrl {
    let client = client();
    let challenge = challenge();
    let state = SecretString::new(state);
    let nonce = SecretString::new(nonce);
    let endpoint = AuthorizationEndpoint::new("https://idp.example/authorize").unwrap();
    AuthorizationRequestParams::new(&client, &["openid"], &state, &nonce, &challenge, reauth)
        .unwrap()
        .into_url(&endpoint)
}

#[test]
fn plg_6_url_has_required_parameters_once_and_no_plain_or_verifier() {
    let url = url("s-1", "n-1", &no_reauth());
    let challenge = challenge();
    let code_challenge = format!("code_challenge={}", challenge.as_str());
    let query = [
        "response_type=code",
        "client_id=client-a",
        "redirect_uri=https%3A%2F%2Fapp.example%2Fcallback",
        "scope=openid",
        "state=s-1",
        "nonce=n-1",
        &code_challenge,
        "code_challenge_method=S256",
    ]
    .join("&");
    let want = format!("https://idp.example/authorize?{query}");
    assert_eq!(url.expose(), want);
    assert_eq!(url.expose().matches("code_challenge_method=").count(), 1);
    assert!(!url.expose().contains("plain"));
    assert!(!url.expose().contains("code_verifier"));
    assert!(!url.expose().contains(&"v".repeat(43)));
}

#[test]
fn plg_6_url_values_cannot_add_parameters() {
    let url = url(
        "a&code_challenge_method=plain#f",
        "b =\r\n\u{7}+%\u{e9}",
        &no_reauth(),
    );
    let url = url.expose();
    assert!(url.contains("&state=a%26code_challenge_method%3Dplain%23f&"));
    assert!(url.contains("&nonce=b%20%3D%0D%0A%07%2B%25%C3%A9&"));
    assert_eq!(url.matches('&').count(), 7);
    assert!(!url.contains('#'));
    assert!(url.bytes().all(|b| b.is_ascii_graphic()));
}

#[test]
fn plg_39_url_carries_reauth_pairs() {
    let reauth = reauth_params(ReauthRequirement::Required, Some(Duration::from_secs(90)));
    let url = url("s", "n", &reauth);
    assert!(url.expose().ends_with("&prompt=login&max_age=90"));
}

#[test]
fn plg_6_endpoint_with_query_or_unsafe_form_is_rejected() {
    for bad in [
        "https://idp.example/authorize?code_challenge_method=plain",
        "https://idp.example/authorize?",
        "https://idp.example/authorize#f",
        "https://user@idp.example/authorize",
        "https://a.example\\.b.example/authorize",
        "https://idp.example/a\\b",
        "http://idp.example/authorize",
        "https:///authorize",
        "https://idp.example/a b",
        "https://idp.example/a\r\nb",
        "https://idp.example/\u{7}",
        "",
    ] {
        assert!(AuthorizationEndpoint::new(bad).is_none(), "{bad:?}");
    }
    assert!(AuthorizationEndpoint::new(crate::google::AUTHORIZATION_ENDPOINT).is_some());
}

#[test]
fn secr_11_url_debug_shows_no_value() {
    let url = url("state-value", "nonce-value", &no_reauth());
    assert_eq!(format!("{url:?}"), "AuthorizationUrl(<redacted>)");
}

#[test]
fn plg_6_backslash_is_rejected_for_every_registered_url() {
    let bad = "https://a.example\\.b.example/path";
    assert!(AuthorizationEndpoint::new(bad).is_none());
    assert!(TokenEndpoint::new(bad).is_none());
    assert!(RedirectUri::new(bad).is_none());
}

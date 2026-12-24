//! 認可要求の引数の組と URL の試験。合格は〔モック〕の範囲で、`PLG-6` を満たした証拠ではない（`ACPT-7`）。

use core::time::Duration;
use std::hash::{BuildHasher, RandomState};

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

/// 実行時に組み立てる値（呼ぶたびに違う）。固定の秘密値を置かない（`SECR-23`）。
/// unreserved だけなので符号化で変わらない。
fn made(label: &str) -> String {
    format!("{label}-{:016x}", RandomState::new().hash_one(label))
}

fn verifier() -> String {
    made("ver") + &"~".repeat(43)
}

fn challenge(verifier: &str) -> CodeChallenge {
    code_challenge(&SecretString::new(verifier), &Fixed).unwrap()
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
    let challenge = challenge(&verifier());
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
    let (state, nonce) = (made("state"), made("nonce"));
    let got = build(&["openid", "email"], &state, &nonce, &no_reauth()).unwrap();
    let challenge = challenge(&verifier());
    let want = owned(&[
        ("response_type", "code"),
        ("client_id", "client-a"),
        ("redirect_uri", "https://app.example/callback"),
        ("scope", "openid email"),
        ("state", &state),
        ("nonce", &nonce),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
    ]);
    assert!(got == want, "pairs");
    assert!(got.iter().all(|(_, v)| v != "plain"));
}

#[test]
fn plg_39_reauth_pairs_are_appended() {
    let reauth = reauth_params(ReauthRequirement::Required, Some(Duration::from_secs(90)));
    let got = build(&["openid"], &made("state"), &made("nonce"), &reauth).unwrap();
    let extra: Vec<(String, String)> = reauth
        .query_pairs()
        .into_iter()
        .map(|(n, v)| (n.to_owned(), v))
        .collect();
    assert_eq!(extra.len(), 2);
    assert!(got[got.len() - 2..] == extra[..], "reauth pairs");
}

#[test]
fn plg_6_empty_values_and_bad_scopes_are_rejected() {
    let none = no_reauth();
    let rejected = Err(InvalidAuthorizationRequest);
    let (state, nonce) = (made("state"), made("nonce"));
    assert!(build(&["openid"], "", &nonce, &none) == rejected);
    assert!(build(&["openid"], &state, "", &none) == rejected);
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
        assert!(build(bad, &state, &nonce, &none) == rejected, "{bad:?}");
    }
}

#[test]
fn secr_11_debug_shows_no_value() {
    let client = client();
    let challenge = challenge(&verifier());
    let state = SecretString::new(made("state"));
    let nonce = SecretString::new(made("nonce"));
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
    url_for(&verifier(), state, nonce, reauth)
}

fn url_for(
    verifier: &str,
    state: &str,
    nonce: &str,
    reauth: &OidcReauthParams,
) -> AuthorizationUrl {
    let client = client();
    let challenge = challenge(verifier);
    let state = SecretString::new(state);
    let nonce = SecretString::new(nonce);
    let endpoint = AuthorizationEndpoint::new("https://idp.example/authorize").unwrap();
    AuthorizationRequestParams::new(&client, &["openid"], &state, &nonce, &challenge, reauth)
        .unwrap()
        .into_url(&endpoint)
}

#[test]
fn plg_6_url_has_required_parameters_once_and_no_plain_or_verifier() {
    let (state, nonce) = (made("state"), made("nonce"));
    let verifier = verifier();
    let url = url_for(&verifier, &state, &nonce, &no_reauth());
    let challenge = challenge(&verifier);
    let code_challenge = format!("code_challenge={}", challenge.as_str());
    let state_field = format!("state={state}");
    let nonce_field = format!("nonce={nonce}");
    let query = [
        "response_type=code",
        "client_id=client-a",
        "redirect_uri=https%3A%2F%2Fapp.example%2Fcallback",
        "scope=openid",
        &state_field,
        &nonce_field,
        &code_challenge,
        "code_challenge_method=S256",
    ]
    .join("&");
    let want = format!("https://idp.example/authorize?{query}");
    assert!(url.expose() == want, "url");
    assert_eq!(url.expose().matches("code_challenge_method=").count(), 1);
    assert!(!url.expose().contains("plain"));
    assert!(!url.expose().contains("code_verifier"));
    assert!(!url.expose().contains(&verifier));
}

#[test]
fn plg_6_url_values_cannot_add_parameters() {
    let (state, nonce) = (made("state"), made("nonce"));
    let url = url(
        &format!("{state}&code_challenge_method=plain#f"),
        &format!("{nonce} =\r\n\u{7}+%\u{e9}"),
        &no_reauth(),
    );
    let url = url.expose();
    // 期待の側は手で書いた符号化で、本番の関数を使わない。
    let want_state = format!("&state={state}%26code_challenge_method%3Dplain%23f&");
    let want_nonce = format!("&nonce={nonce}%20%3D%0D%0A%07%2B%25%C3%A9&");
    assert!(url.contains(&want_state), "state");
    assert!(url.contains(&want_nonce), "nonce");
    assert_eq!(url.matches('&').count(), 7);
    assert!(!url.contains('#'));
    assert!(url.bytes().all(|b| b.is_ascii_graphic()));
}

#[test]
fn plg_39_url_carries_reauth_pairs() {
    let reauth = reauth_params(ReauthRequirement::Required, Some(Duration::from_secs(90)));
    let url = url(&made("state"), &made("nonce"), &reauth);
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
    let url = url(&made("state"), &made("nonce"), &no_reauth());
    assert_eq!(format!("{url:?}"), "AuthorizationUrl(<redacted>)");
}

#[test]
fn plg_6_backslash_is_rejected_for_every_registered_url() {
    let bad = "https://a.example\\.b.example/path";
    assert!(AuthorizationEndpoint::new(bad).is_none());
    assert!(TokenEndpoint::new(bad).is_none());
    assert!(RedirectUri::new(bad).is_none());
}

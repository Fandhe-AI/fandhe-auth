//! 認可要求の引数の組の試験。合格は〔モック〕の範囲で、`PLG-6` を満たした証拠ではない（`ACPT-7`）。

use core::time::Duration;

use fandhe_auth_core::external_login::{ConnectionId, ReauthRequirement};
use fandhe_auth_secret::SecretString;

use super::{AuthorizationRequestParams, InvalidAuthorizationRequest};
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

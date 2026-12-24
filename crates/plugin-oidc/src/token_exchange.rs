//! 認可コードをトークンに替える通信と、応答の検証（`PLG-6`・`PLG-38`・`PLG-42`。名前・置き場は〔提案〕）。
//!
//! - client secret の送り方は接続ごとに [`ClientSecretMethod`] の 1 つを必ず指定する。既定値と自動の選択は無い
//!   （`D-2026-12-24-6` の (3)(a)。この決定は、この repo の submodule の pin より後の spec にある）。
//!   ID トークンを使わない OAuth の接続にも同じ決まりを当てる。接続の登録時の検査は `TASK-743` で、
//!   そのとき型を本体へ移すか、本体にも同じ値を置く。
//! - 送信は接続に絞った口 [`ConnectionOutbound`] だけを通る（`HOST-8`・`HOST-9`・`PLG-22`）。秘密は URL に載せない。
//! - 応答の ID トークンは crate 内の検証の入口にだけ渡す。アクセストークンと refresh トークンは取り出さない。
//! - 交換の成功はログインの受理ではない（ID トークンの検証と `nonce` の照合は別の段。`ACPT-7`）。
//! - 限界: 受信中の上限と打ち切り時間は `OutboundHttp` の実装が持つ。
//! - 応答の `Content-Type` は見ず、本文の形だけで判定する。
//! - ID トークンの無い応答は必ず拒否する。ID トークンを使わない OAuth だけの接続のコード交換は未実装
//!   （実装するときは、client secret の送り方に同じ決まりを当てる）。
//!
//! 送り方は 2 つの名前の完全一致だけで作れる。
//!
//! ```
//! use fandhe_auth_plugin_oidc::token_exchange::ClientSecretMethod;
//! assert_eq!(
//!     ClientSecretMethod::from_name("client_secret_post"),
//!     Some(ClientSecretMethod::ClientSecretPost)
//! );
//! assert_eq!(ClientSecretMethod::from_name(""), None);
//! ```
//!
//! `Default` と `FromStr` は無い。
//!
//! ```compile_fail
//! use fandhe_auth_plugin_oidc::token_exchange::ClientSecretMethod;
//! let _ = ClientSecretMethod::default();
//! ```
//!
//! ```compile_fail
//! use fandhe_auth_plugin_oidc::token_exchange::ClientSecretMethod;
//! let _: ClientSecretMethod = "client_secret_basic".parse().unwrap();
//! ```
//!
//! 接続の設定は、送り方を省いて（`Option` で）作れない。
//!
//! ```compile_fail
//! use fandhe_auth_plugin_oidc::id_token::ConnectionClientId;
//! use fandhe_auth_plugin_oidc::token_exchange::*;
//! fn f(c: ConnectionClientId, e: TokenEndpoint, r: RedirectUri) {
//!     let _ = ConnectionTokenClient::new(c, e, r, None);
//! }
//! ```
//!
//! 交換の結果からトークンは取り出せない。
//!
//! ```compile_fail
//! use fandhe_auth_plugin_oidc::token_exchange::ExchangedIdToken;
//! fn f(x: &ExchangedIdToken) {
//!     let _ = x.id_token();
//! }
//! ```

use core::fmt;

use fandhe_auth_core::external_login::{ConnectionId, PluginError};
use fandhe_auth_core::outbound_http::{ConnectionOutbound, OutboundHttp};
use fandhe_auth_core::secret_provider::ConnectionSecrets;
use fandhe_auth_secret::SecretString;

use crate::form::{base64_encode_into, base64_len, percent_encode_into};
use crate::https_url::is_plain_https_url;
use crate::id_token::{ConnectionClientId, IdToken};
use crate::jose::json::{TopMember, decode_string, top_level_members};
use crate::outbound::post_form_once;
use crate::pkce::is_code_verifier_shape;

/// トークンエンドポイントへの client secret の送り方（RFC 6749 の 2.3.1）。
///
/// 値は接続の登録済みの設定からだけ渡す。discovery などの応答から作らない。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientSecretMethod {
    /// `Authorization: Basic` ヘッダで送る。
    ClientSecretBasic,
    /// 本文の `client_secret` で送る。
    ClientSecretPost,
}

impl ClientSecretMethod {
    /// 設定の名前から作る。`client_secret_basic`・`client_secret_post` の完全一致だけを受け、ほかは `None`。
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "client_secret_basic" => Some(Self::ClientSecretBasic),
            "client_secret_post" => Some(Self::ClientSecretPost),
            _ => None,
        }
    }
}

/// 接続に登録したトークンエンドポイント。`Debug` は値を出さない。
#[derive(Clone, PartialEq, Eq)]
pub struct TokenEndpoint(String);

impl TokenEndpoint {
    /// クエリ・フラグメント・userinfo の無い `https` の URL だけを受ける。
    pub fn new(url: impl Into<String>) -> Option<Self> {
        let url = url.into();
        is_plain_https_url(&url).then_some(Self(url))
    }
}

impl fmt::Debug for TokenEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TokenEndpoint(<redacted>)")
    }
}

/// 接続に登録した `redirect_uri`。認可要求とコード交換で同じ値を送る。`Debug` は値を出さない。
#[derive(Clone, PartialEq, Eq)]
pub struct RedirectUri(String);

impl RedirectUri {
    /// クエリ・フラグメント・userinfo の無い `https` の URL だけを受ける。
    pub fn new(url: impl Into<String>) -> Option<Self> {
        let url = url.into();
        is_plain_https_url(&url).then_some(Self(url))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for RedirectUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RedirectUri(<redacted>)")
    }
}

/// 接続ごとの、認可要求とコード交換の設定。値は接続の登録済みの設定からだけ渡す。
// TODO(TASK-743): 検査済みの接続の型から作る形に置き換える。
#[derive(Clone, PartialEq, Eq)]
pub struct ConnectionTokenClient {
    client_id: ConnectionClientId,
    token_endpoint: TokenEndpoint,
    redirect_uri: RedirectUri,
    method: ClientSecretMethod,
}

impl ConnectionTokenClient {
    /// 接続 ID は `client_id` が持つ。送り方は必ず指定する。
    pub fn new(
        client_id: ConnectionClientId,
        token_endpoint: TokenEndpoint,
        redirect_uri: RedirectUri,
        method: ClientSecretMethod,
    ) -> Self {
        Self {
            client_id,
            token_endpoint,
            redirect_uri,
            method,
        }
    }

    /// 接続の ID。
    pub fn connection_id(&self) -> &ConnectionId {
        self.client_id.connection_id()
    }

    pub(crate) fn client_id(&self) -> &str {
        self.client_id.client_id()
    }

    pub(crate) fn redirect_uri(&self) -> &str {
        self.redirect_uri.as_str()
    }
}

impl fmt::Debug for ConnectionTokenClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionTokenClient")
            .field("method", &self.method)
            .finish_non_exhaustive()
    }
}

/// 応答の本文の大きさの上限（バイト）。値は未決で、既定は持たず呼び出し元が渡す。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TokenExchangeLimits {
    max_body_len: usize,
}

impl TokenExchangeLimits {
    /// 本文の上限（バイト）を指定して作る。
    pub const fn new(max_body_len: usize) -> Self {
        Self { max_body_len }
    }
}

/// コード交換で得た ID トークンと、得た接続の ID。まだ検証していない。
///
/// 作れるのは [`exchange_code`] の成功だけ。`Clone`・`Display`・`Default` は無く、`Debug` は固定。
pub struct ExchangedIdToken {
    connection_id: ConnectionId,
    id_token: IdToken,
}

impl ExchangedIdToken {
    /// 交換した接続の ID。
    pub fn connection_id(&self) -> &ConnectionId {
        &self.connection_id
    }

    // 読むのは検証の入口（`id_token_verify`）だけ。
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "used once the production port exists (#7561)")
    )]
    pub(crate) fn id_token(&self) -> &IdToken {
        &self.id_token
    }
}

impl fmt::Debug for ExchangedIdToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ExchangedIdToken(<redacted>)")
    }
}

/// 認可コードを ID トークンに替える。要求は 1 回だけで、再試行しない。
///
/// 前提: `code` はコールバックの照合を通った値、`code_verifier` はその流れの値。`http` は `client` と同じ接続の口で、
/// 許可リストにトークンエンドポイントがある。
///
/// # Errors
/// - 送らずに `IdpUnavailable`: 接続 ID の不一致、空の client secret・`code`、RFC 7636 の形でない `code_verifier`、
///   許可リスト外の宛先。
/// - `IdpUnavailable`: 通信の失敗と 5xx。
/// - `InvalidResponse`: 200 と 5xx 以外の状態（3xx・400 の誤り応答を含む）、上限超え、受けられない本文。
pub async fn exchange_code<H: OutboundHttp + ?Sized>(
    client: &ConnectionTokenClient,
    secrets: &ConnectionSecrets,
    code: &SecretString,
    code_verifier: &SecretString,
    limits: &TokenExchangeLimits,
    http: &ConnectionOutbound<'_, H>,
) -> Result<ExchangedIdToken, PluginError> {
    let connection_id = client.connection_id();
    // 別の接続の秘密を送らない（`HOST-8`・`HOST-3`）。口の接続は送信の直前にも照合される。
    if secrets.connection_id() != connection_id
        || http.connection_id() != connection_id
        || secrets.client_secret().expose().is_empty()
        || code.expose().is_empty()
        || !is_code_verifier_shape(code_verifier.expose().as_bytes())
    {
        return Err(PluginError::IdpUnavailable);
    }
    let (authorization, body) = token_request(client, secrets, code, code_verifier);
    let response = post_form_once(
        http,
        connection_id,
        client.token_endpoint.0.clone(),
        authorization,
        body,
        limits.max_body_len,
    )
    .await?;
    let id_token = id_token_of(response.body().expose()).ok_or(PluginError::InvalidResponse)?;
    Ok(ExchangedIdToken {
        connection_id: connection_id.clone(),
        id_token,
    })
}

/// `Authorization` の値（Basic のときだけ）と form の本文。2 つの送り方を同時には使わない。
fn token_request(
    client: &ConnectionTokenClient,
    secrets: &ConnectionSecrets,
    code: &SecretString,
    code_verifier: &SecretString,
) -> (Option<SecretString>, SecretString) {
    let secret = secrets.client_secret().expose();
    let mut fields = vec![
        ("grant_type", "authorization_code"),
        ("code", code.expose()),
        ("redirect_uri", client.redirect_uri()),
        ("code_verifier", code_verifier.expose()),
    ];
    let authorization = match client.method {
        ClientSecretMethod::ClientSecretBasic => Some(basic(client.client_id(), secret)),
        ClientSecretMethod::ClientSecretPost => {
            fields.push(("client_id", client.client_id()));
            fields.push(("client_secret", secret));
            None
        }
    };
    // 先に最大の長さを確保し、再確保で秘密の写しを残さない。
    let capacity = fields.iter().map(|(n, v)| n.len() + v.len() * 3 + 2).sum();
    let mut body = String::with_capacity(capacity);
    for (name, value) in fields {
        if !body.is_empty() {
            body.push('&');
        }
        body.push_str(name);
        body.push('=');
        percent_encode_into(&mut body, value);
    }
    (authorization, SecretString::new(body))
}

/// `Basic` の値。id と secret はそれぞれ form の符号化に掛けてから `:` でつなぐ（RFC 6749 の 2.3.1）。
fn basic(client_id: &str, client_secret: &str) -> SecretString {
    let mut pair = String::with_capacity((client_id.len() + client_secret.len()) * 3 + 1);
    percent_encode_into(&mut pair, client_id);
    pair.push(':');
    percent_encode_into(&mut pair, client_secret);
    let pair = SecretString::new(pair);
    const SCHEME: &str = "Basic ";
    let bytes = pair.expose().as_bytes();
    let mut value = String::with_capacity(SCHEME.len() + base64_len(bytes.len()));
    value.push_str(SCHEME);
    base64_encode_into(&mut value, bytes);
    SecretString::new(value)
}

/// 200 の本文を信頼しない入力として読み、ID トークンだけを返す。受けられなければ `None`。
///
/// object 以外・重複キー・`error` のメンバー・`Bearer` でない `token_type`・空か欠けた `access_token`／`id_token`
/// は受けない。`access_token` は字句で確かめるだけで、復号も写しもしない。ほかのメンバーは無視する。
fn id_token_of(body: &str) -> Option<IdToken> {
    let members = top_level_members(body)?;
    let raw = |name: &str| {
        members
            .iter()
            .find(|m: &&TopMember<'_>| m.key == name)
            .map(|m| m.raw)
    };
    if raw("error").is_some() {
        return None;
    }
    if !decode_string(raw("token_type")?)?.eq_ignore_ascii_case("Bearer") {
        return None;
    }
    let access = raw("access_token")?;
    if !access.starts_with('"') || access == "\"\"" {
        return None;
    }
    IdToken::new(SecretString::new(decode_string(raw("id_token")?)?))
}

//! OIDC の接続の登録の検査（仮称 `validate_oidc_connection`。`PLG-42`）。
//!
//! 役割: 検査表（`method_check`）の OIDC の登録の段の固有の行を順に確かめ、欠け・許されない値を拒否する。
//! 共通の項目は `connection_validate`、登録の口は `connection_registry` が持つ。
//! 契約: 検査を省く引数・設定・feature を置かない（`PLG-43`・`DPOL-30`）。検査の無い行は拒否する。
//! 誤りは項目と種類だけを持ち、設定の値を持たない（`PLG-38`・`SECR-23`）。client secret の値は受けない（`HOST-3`）。
//! I/O・時刻・乱数・ログは持たない（`DPOL-1`）。
//!
//! 状態: 名前は仮称で〔提案〕、人の確認待ち。この module があることは `PLG-42` を満たしたことを意味しない（`ACPT-7`）。

use core::fmt;

use super::connection_check::{
    ConnectionConfigError, ConnectionConfigErrorKind, all_allowed, check_registration,
    https_endpoint, https_url, pkce_s256, present, redirect_uri, same_connection, scope_list,
    url_value,
};
use super::method_check::CheckId;
#[cfg(test)]
use super::method_check::CheckItem;
use super::{ClientSecretMethod, ConnectionId};
use crate::outbound_http::{OutboundAllowlist, OutboundMethod, OutboundRequest};
use crate::plugin_registry::ExternalAuthMethod;

/// ID トークンの署名方式の候補（`PLG-42`・`D-2026-12-19-6`）。完全一致だけを受ける。自社の発行用の型は使わない（`PLG-28`）。
const ID_TOKEN_ALGS: [&str; 2] = ["RS256", "ES256"];

/// 未検査の OIDC の接続の設定（仮称）。`new` で作り、`with_*` で項目を入れる。欄は非公開で、`Default` は実装しない。
///
/// 全ての項目が必須で、欠け・許されない値は [`ConnectionRegistry`](super::ConnectionRegistry) が拒否する。
/// URL はクエリ・フラグメント・userinfo の無い `https` を使い、ほかの接続の秘密を入れない。`Debug` は値を出さない。
///
/// `#[non_exhaustive]` を付けない理由: 欄が非公開で、crate の外から構造体リテラルで作れないため。
#[derive(Clone, PartialEq, Eq)]
pub struct OidcConnectionConfig {
    pub(crate) issuer: Option<String>,
    pub(crate) client_id: Option<String>,
    /// 接続ごとに 1 つ。
    pub(crate) id_token_signing_alg: Option<String>,
    pub(crate) jwks_uri: Option<String>,
    pub(crate) token_endpoint: Option<String>,
    /// 提供元が使える PKCE の方式の宣言。空は未宣言。
    pub(crate) code_challenge_methods: Vec<String>,
    pub(crate) client_secret_method: Option<ClientSecretMethod>,
    /// 利用者を送り出す先。
    pub(crate) authorization_endpoint: Option<String>,
    /// 戻り先。
    pub(crate) redirect_uri: Option<String>,
    /// この接続で要求してよい scope。1 要素に 1 つ。`openid` を含める。
    pub(crate) allowed_scopes: Vec<String>,
}

impl OidcConnectionConfig {
    /// 全ての項目が未設定の設定。欠けは登録簿の検査が拒否し、既定値で埋めない（`HOST-17`）。
    #[must_use]
    #[expect(
        clippy::new_without_default,
        reason = "an unset config has no meaningful default (HOST-17)"
    )]
    pub fn new() -> Self {
        Self {
            issuer: None,
            client_id: None,
            id_token_signing_alg: None,
            jwks_uri: None,
            token_endpoint: None,
            code_challenge_methods: Vec::new(),
            client_secret_method: None,
            authorization_endpoint: None,
            redirect_uri: None,
            allowed_scopes: Vec::new(),
        }
    }

    /// 提供元の `issuer`。登録の後に変えられない。
    #[must_use]
    pub fn with_issuer(mut self, value: impl Into<String>) -> Self {
        self.issuer = Some(value.into());
        self
    }

    /// 提供元に登録した client ID。利用者ごとに別の識別子を返す提供元（pairwise の `sub`）では、変えると同じ人が
    /// 別人になりうる。
    #[must_use]
    pub fn with_client_id(mut self, value: impl Into<String>) -> Self {
        self.client_id = Some(value.into());
        self
    }

    /// ID トークンの署名方式（`RS256` か `ES256`）。
    #[must_use]
    pub fn with_id_token_signing_alg(mut self, value: impl Into<String>) -> Self {
        self.id_token_signing_alg = Some(value.into());
        self
    }

    /// 提供元の公開鍵の宛先。許可リスト内であること。
    #[must_use]
    pub fn with_jwks_uri(mut self, value: impl Into<String>) -> Self {
        self.jwks_uri = Some(value.into());
        self
    }

    /// コードの交換の宛先。許可リスト内であること。
    #[must_use]
    pub fn with_token_endpoint(mut self, value: impl Into<String>) -> Self {
        self.token_endpoint = Some(value.into());
        self
    }

    /// 提供元が使える PKCE の方式の宣言。`S256` を含める。
    #[must_use]
    pub fn with_code_challenge_methods(mut self, value: Vec<String>) -> Self {
        self.code_challenge_methods = value;
        self
    }

    /// client secret の送り方。秘密の値は持たない。
    #[must_use]
    pub fn with_client_secret_method(mut self, value: ClientSecretMethod) -> Self {
        self.client_secret_method = Some(value);
        self
    }

    /// 利用者を送り出す先。
    #[must_use]
    pub fn with_authorization_endpoint(mut self, value: impl Into<String>) -> Self {
        self.authorization_endpoint = Some(value.into());
        self
    }

    /// 戻り先。接続どうしで重ねられない。経路の `%`、`.`・`..` だけの区切り、続けた `/`、非 ASCII は登録できない。
    #[must_use]
    pub fn with_redirect_uri(mut self, value: impl Into<String>) -> Self {
        self.redirect_uri = Some(value.into());
        self
    }

    /// この接続で要求してよい scope。1 要素に 1 つ。`openid` を含める。
    /// 開始では、認可要求の URL の `scope` がこの中かを照らす（#8216。開始の入口は未公開）。
    #[must_use]
    pub fn with_allowed_scopes(mut self, value: Vec<String>) -> Self {
        self.allowed_scopes = value;
        self
    }
    // 読む口は保存の実装が列へ入れるためのもので、値は未検査のまま返す（`D-2026-12-29-1` の (3)(s)）。

    /// 設定した `issuer`。未設定は `None`。
    #[must_use]
    pub fn issuer(&self) -> Option<&str> {
        self.issuer.as_deref()
    }

    /// 設定した `client_id`。
    #[must_use]
    pub fn client_id(&self) -> Option<&str> {
        self.client_id.as_deref()
    }

    /// 設定した ID トークンの署名方式の名前。
    #[must_use]
    pub fn id_token_signing_alg(&self) -> Option<&str> {
        self.id_token_signing_alg.as_deref()
    }

    /// 設定した `jwks_uri`。
    #[must_use]
    pub fn jwks_uri(&self) -> Option<&str> {
        self.jwks_uri.as_deref()
    }

    /// 設定した `token_endpoint`。
    #[must_use]
    pub fn token_endpoint(&self) -> Option<&str> {
        self.token_endpoint.as_deref()
    }

    /// 設定した PKCE の方式の名前（順序を保つ）。
    #[must_use]
    pub fn code_challenge_methods(&self) -> &[String] {
        &self.code_challenge_methods
    }

    /// 設定した client secret の送り方（値は持たない）。
    #[must_use]
    pub fn client_secret_method(&self) -> Option<ClientSecretMethod> {
        self.client_secret_method
    }

    /// 設定した `authorization_endpoint`。
    #[must_use]
    pub fn authorization_endpoint(&self) -> Option<&str> {
        self.authorization_endpoint.as_deref()
    }

    /// 設定した戻り先。
    #[must_use]
    pub fn redirect_uri(&self) -> Option<&str> {
        self.redirect_uri.as_deref()
    }

    /// 設定した `allowed_scopes`（順序を保つ）。
    #[must_use]
    pub fn allowed_scopes(&self) -> &[String] {
        &self.allowed_scopes
    }
}

// 設定の値をログへ出さない（`SECR-23`）。
impl fmt::Debug for OidcConnectionConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcConnectionConfig")
            .finish_non_exhaustive()
    }
}

/// OIDC の接続の設定の固有の項目を確かめる。
///
/// - 前提: `allowlist` はその接続の登録済みの許可リスト。提供元の応答から作らない（`HOST-8`）。
/// - 戻り値: `Ok` は固有の登録の項目だけの合格で、接続を登録・有効化してよいことを表さない。
/// - エラー: 最初に見つけた 1 件。
pub(crate) fn validate_oidc_connection(
    connection_id: &ConnectionId,
    config: &OidcConnectionConfig,
    allowlist: &OutboundAllowlist,
) -> Result<(), ConnectionConfigError> {
    check_registration(ExternalAuthMethod::Oidc, |item| {
        validate_item(item, connection_id, config, allowlist)
    })
}

/// 試験だけが任意の行を渡す口。本番ビルドには無い（`PLG-43`）。
#[cfg(test)]
pub(super) fn validate_rows_for_test(
    rows: &[CheckItem],
    connection_id: &ConnectionId,
    config: &OidcConnectionConfig,
    allowlist: &OutboundAllowlist,
) -> Result<(), ConnectionConfigError> {
    super::connection_check::check_rows_for_test(rows, |item| {
        validate_item(item, connection_id, config, allowlist)
    })
}

/// 1 項目の検査。ほかの項目が先に通ったことを前提にしない。
fn validate_item(
    item: CheckId,
    connection_id: &ConnectionId,
    config: &OidcConnectionConfig,
    allowlist: &OutboundAllowlist,
) -> Result<(), ConnectionConfigErrorKind> {
    use ConnectionConfigErrorKind::{NotAllowed, NotImplemented, Unset};
    match item {
        CheckId::Issuer => https_url(&config.issuer).map(drop),
        CheckId::ClientId => url_value(&config.client_id).map(drop),
        CheckId::AllowedSigningAlgorithms => {
            let alg = present(&config.id_token_signing_alg)?;
            if ID_TOKEN_ALGS.contains(&alg) {
                Ok(())
            } else {
                Err(NotAllowed)
            }
        }
        CheckId::JwksUri => https_url(&config.jwks_uri).map(drop),
        CheckId::PkceS256Support => pkce_s256(&config.code_challenge_methods),
        CheckId::ClientSecretMethod => config.client_secret_method.map(drop).ok_or(Unset),
        CheckId::AuthorizationEndpoint => https_endpoint(&config.authorization_endpoint),
        CheckId::RedirectUri => redirect_uri(&config.redirect_uri),
        CheckId::AllowedScopes => {
            scope_list(&config.allowed_scopes)?;
            // `openid` の無い要求は OIDC にならない。
            if config.allowed_scopes.iter().any(|s| s == "openid") {
                Ok(())
            } else {
                Err(NotAllowed)
            }
        }
        CheckId::DestinationAllowlist => destinations(connection_id, config, allowlist),
        _ => Err(NotImplemented),
    }
}

/// discovery・`jwks_uri`・`token_endpoint` の宛先がこの接続の許可リスト内か。URL の形の拒否も照合が兼ねる。
///
/// `PLG-42` が OIDC で名指すのは `jwks_uri` だけ。ほかの 2 つは `HOST-8` に合わせた厳しい側の読み〔提案〕。
/// 認可のエンドポイントはブラウザの行き先なので対象外（形は固有の行が確かめる）。
fn destinations(
    connection_id: &ConnectionId,
    config: &OidcConnectionConfig,
    allowlist: &OutboundAllowlist,
) -> Result<(), ConnectionConfigErrorKind> {
    same_connection(connection_id, allowlist)?;
    let issuer = present(&config.issuer)?;
    let jwks_uri = present(&config.jwks_uri)?;
    // `token_endpoint` は固有の行が無いので、長さと scheme をここで確かめる。
    let token_endpoint = https_url(&config.token_endpoint)?;
    // 共通部品（plugin-oidc）の discovery の URL と同じ規則。
    let base = issuer.strip_suffix('/').unwrap_or(issuer);
    let discovery = format!("{base}/.well-known/openid-configuration");
    let requests = [
        OutboundRequest::new(OutboundMethod::Get, discovery),
        OutboundRequest::new(OutboundMethod::Get, jwks_uri),
        OutboundRequest::new(OutboundMethod::Post, token_endpoint),
    ];
    all_allowed(allowlist, &requests)
}

//! OAuth 2.0 の接続の登録の検査（仮称 `validate_oauth_connection`。`PLG-42`）。
//!
//! 役割: 検査表（`method_check`）の OAuth 2.0 の登録の段の固有の行を順に確かめ、欠け・許されない値を拒否する。
//! 共通の項目は `connection_validate`、登録の口は `connection_registry` が持つ。署名方式と issuer は要求しない（`PLG-42`）。
//! 契約: 検査を省く引数・設定・feature を置かない（`PLG-43`・`DPOL-30`）。検査の無い行は拒否する。
//! client secret の値は受けない（`HOST-3`）。I/O・時刻・乱数・ログは持たない（`DPOL-1`）。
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
use crate::plugin_registry::{ExternalAuthMethod, SubjectSource, subject_source_allowed};

/// 未検査の OAuth 2.0 の接続の設定（仮称）。`new` で作り、`with_*` で項目を入れる。欄は非公開で、`Default` は実装しない。
///
/// 全ての項目が必須で、欠け・許されない値は [`ConnectionRegistry`](super::ConnectionRegistry) が拒否する。
/// URL はクエリ・フラグメント・userinfo の無い `https` を使い、ほかの接続の秘密を入れない。`Debug` は値を出さない。
///
/// `#[non_exhaustive]` を付けない理由: 欄が非公開で、crate の外から構造体リテラルで作れないため。
#[derive(Clone, PartialEq, Eq)]
pub struct OAuthConnectionConfig {
    pub(crate) client_id: Option<String>,
    pub(crate) authorization_endpoint: Option<String>,
    pub(crate) token_endpoint: Option<String>,
    pub(crate) userinfo_endpoint: Option<String>,
    /// 提供元が使える PKCE の方式の宣言。空は未宣言。
    pub(crate) code_challenge_methods: Vec<String>,
    /// subject にする識別子の出所の宣言（`PLG-15`）。
    pub(crate) subject_source: Option<SubjectSource>,
    pub(crate) client_secret_method: Option<ClientSecretMethod>,
    /// 戻り先。
    pub(crate) redirect_uri: Option<String>,
    /// 利用者の識別子がどのサービスのものかを示す名前。根拠の照合が `assertion.issuer()` と完全一致で照らす。
    /// 外部 Identity の鍵の一部で、登録の後に変えられない（登録簿の変更の検査が拒否する）。
    /// 秘密値・個人情報を入れない。形は [`namespace_form_ok`]。
    pub(crate) identity_namespace: Option<String>,
    /// この接続で要求してよい scope。1 要素に 1 つ。
    pub(crate) allowed_scopes: Vec<String>,
}

impl OAuthConnectionConfig {
    /// 全ての項目が未設定の設定。欠けは登録簿の検査が拒否し、既定値で埋めない（`HOST-17`）。
    #[must_use]
    #[expect(
        clippy::new_without_default,
        reason = "an unset config has no meaningful default (HOST-17)"
    )]
    pub fn new() -> Self {
        Self {
            client_id: None,
            authorization_endpoint: None,
            token_endpoint: None,
            userinfo_endpoint: None,
            code_challenge_methods: Vec::new(),
            subject_source: None,
            client_secret_method: None,
            redirect_uri: None,
            identity_namespace: None,
            allowed_scopes: Vec::new(),
        }
    }

    /// 提供元に登録した client ID。
    #[must_use]
    pub fn with_client_id(mut self, value: impl Into<String>) -> Self {
        self.client_id = Some(value.into());
        self
    }

    /// 利用者を送り出す先。
    #[must_use]
    pub fn with_authorization_endpoint(mut self, value: impl Into<String>) -> Self {
        self.authorization_endpoint = Some(value.into());
        self
    }

    /// コードの交換の宛先。許可リスト内であること。
    #[must_use]
    pub fn with_token_endpoint(mut self, value: impl Into<String>) -> Self {
        self.token_endpoint = Some(value.into());
        self
    }

    /// 利用者の識別子を取る宛先。許可リスト内であること。
    #[must_use]
    pub fn with_userinfo_endpoint(mut self, value: impl Into<String>) -> Self {
        self.userinfo_endpoint = Some(value.into());
        self
    }

    /// 提供元が使える PKCE の方式の宣言。`S256` を含める。
    #[must_use]
    pub fn with_code_challenge_methods(mut self, value: Vec<String>) -> Self {
        self.code_challenge_methods = value;
        self
    }

    /// subject にする識別子の出所の宣言。
    #[must_use]
    pub fn with_subject_source(mut self, value: SubjectSource) -> Self {
        self.subject_source = Some(value);
        self
    }

    /// client secret の送り方。秘密の値は持たない。
    #[must_use]
    pub fn with_client_secret_method(mut self, value: ClientSecretMethod) -> Self {
        self.client_secret_method = Some(value);
        self
    }

    /// 戻り先。接続どうしで重ねられない。経路の `%`、`.`・`..` だけの区切り、続けた `/`、非 ASCII は登録できない。
    #[must_use]
    pub fn with_redirect_uri(mut self, value: impl Into<String>) -> Self {
        self.redirect_uri = Some(value.into());
        self
    }

    /// 利用者の識別子がどのサービスのものかを示す名前。登録の後に変えられない。秘密値・個人情報を入れない。
    #[must_use]
    pub fn with_identity_namespace(mut self, value: impl Into<String>) -> Self {
        self.identity_namespace = Some(value.into());
        self
    }

    /// この接続で要求してよい scope。1 要素に 1 つ。
    /// 開始では、認可要求の URL の `scope` がこの中かを照らす（#8216。開始の入口は未公開）。
    #[must_use]
    pub fn with_allowed_scopes(mut self, value: Vec<String>) -> Self {
        self.allowed_scopes = value;
        self
    }
    // 読む口は保存の実装が列へ入れるためのもので、値は未検査のまま返す（`D-2026-12-29-1` の (3)(s)）。

    /// 設定した `client_id`。未設定は `None`。
    #[must_use]
    pub fn client_id(&self) -> Option<&str> {
        self.client_id.as_deref()
    }

    /// 設定した `authorization_endpoint`。
    #[must_use]
    pub fn authorization_endpoint(&self) -> Option<&str> {
        self.authorization_endpoint.as_deref()
    }

    /// 設定した `token_endpoint`。
    #[must_use]
    pub fn token_endpoint(&self) -> Option<&str> {
        self.token_endpoint.as_deref()
    }

    /// 設定した `userinfo_endpoint`。
    #[must_use]
    pub fn userinfo_endpoint(&self) -> Option<&str> {
        self.userinfo_endpoint.as_deref()
    }

    /// 設定した PKCE の方式の名前（順序を保つ）。
    #[must_use]
    pub fn code_challenge_methods(&self) -> &[String] {
        &self.code_challenge_methods
    }

    /// 設定した利用者の識別子の出所。
    #[must_use]
    pub fn subject_source(&self) -> Option<SubjectSource> {
        self.subject_source
    }

    /// 設定した client secret の送り方（値は持たない）。
    #[must_use]
    pub fn client_secret_method(&self) -> Option<ClientSecretMethod> {
        self.client_secret_method
    }

    /// 設定した戻り先。
    #[must_use]
    pub fn redirect_uri(&self) -> Option<&str> {
        self.redirect_uri.as_deref()
    }

    /// 設定した `identity_namespace`。
    #[must_use]
    pub fn identity_namespace(&self) -> Option<&str> {
        self.identity_namespace.as_deref()
    }

    /// 設定した `allowed_scopes`（順序を保つ）。
    #[must_use]
    pub fn allowed_scopes(&self) -> &[String] {
        &self.allowed_scopes
    }
}

// 設定の値をログへ出さない（`SECR-23`）。
impl fmt::Debug for OAuthConnectionConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthConnectionConfig")
            .finish_non_exhaustive()
    }
}

/// OAuth 2.0 の接続の設定の固有の項目を確かめる。
///
/// - 前提: `allowlist` はその接続の登録済みの許可リスト。提供元の応答から作らない（`HOST-8`）。
/// - 戻り値: `Ok` は固有の登録の項目だけの合格で、接続を登録・有効化してよいことを表さない。
/// - エラー: 最初に見つけた 1 件。
pub(crate) fn validate_oauth_connection(
    connection_id: &ConnectionId,
    config: &OAuthConnectionConfig,
    allowlist: &OutboundAllowlist,
) -> Result<(), ConnectionConfigError> {
    check_registration(ExternalAuthMethod::OAuth, |item| {
        validate_item(item, connection_id, config, allowlist)
    })
}

/// 試験だけが任意の行を渡す口。本番ビルドには無い（`PLG-43`）。
#[cfg(test)]
pub(super) fn validate_rows_for_test(
    rows: &[CheckItem],
    connection_id: &ConnectionId,
    config: &OAuthConnectionConfig,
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
    config: &OAuthConnectionConfig,
    allowlist: &OutboundAllowlist,
) -> Result<(), ConnectionConfigErrorKind> {
    use ConnectionConfigErrorKind::{NotAllowed, NotImplemented, Unset};
    match item {
        CheckId::ClientId => url_value(&config.client_id).map(drop),
        CheckId::AuthorizationEndpoint => https_endpoint(&config.authorization_endpoint),
        CheckId::RedirectUri => redirect_uri(&config.redirect_uri),
        CheckId::AllowedScopes => scope_list(&config.allowed_scopes),
        CheckId::IdentityNamespace => {
            if namespace_form_ok(present(&config.identity_namespace)?) {
                Ok(())
            } else {
                Err(NotAllowed)
            }
        }
        CheckId::TokenEndpoint => https_url(&config.token_endpoint).map(drop),
        CheckId::UserinfoEndpoint => https_url(&config.userinfo_endpoint).map(drop),
        CheckId::PkceS256Support => pkce_s256(&config.code_challenge_methods),
        CheckId::SubjectSource => {
            let source = config.subject_source.ok_or(Unset)?;
            if subject_source_allowed(ExternalAuthMethod::OAuth, source) {
                Ok(())
            } else {
                Err(NotAllowed)
            }
        }
        CheckId::ClientSecretMethod => config.client_secret_method.map(drop).ok_or(Unset),
        CheckId::DestinationAllowlist => destinations(connection_id, config, allowlist),
        _ => Err(NotImplemented),
    }
}

/// 名前空間の長さの上限（バイト。使える文字は ASCII だけなので文字数と同じ）。
const MAX_NAMESPACE_LEN: usize = 128;

/// 識別子の名前空間の形（2026-12-28 の利用者の答え。#7788 に記録）。
///
/// 1〜128 文字の英小文字・数字・`.` `_` `-` `:` `/` で、先頭と末尾は英小文字か数字。値は直さずに拒む。
fn namespace_form_ok(value: &str) -> bool {
    let alnum = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    let bytes = value.as_bytes();
    bytes.len() <= MAX_NAMESPACE_LEN
        && bytes
            .iter()
            .all(|c| alnum(c) || matches!(c, b'.' | b'_' | b'-' | b':' | b'/'))
        && bytes.first().is_some_and(alnum)
        && bytes.last().is_some_and(alnum)
}

/// 認可・トークン・userinfo の 3 つがこの接続の許可リスト内か。
///
/// `PLG-42` は OAuth 2.0 で 3 つを名指すので、OIDC と違い認可のエンドポイントも照合する。
fn destinations(
    connection_id: &ConnectionId,
    config: &OAuthConnectionConfig,
    allowlist: &OutboundAllowlist,
) -> Result<(), ConnectionConfigErrorKind> {
    same_connection(connection_id, allowlist)?;
    let authorization_endpoint = present(&config.authorization_endpoint)?;
    let token_endpoint = present(&config.token_endpoint)?;
    let userinfo_endpoint = present(&config.userinfo_endpoint)?;
    let requests = [
        OutboundRequest::new(OutboundMethod::Get, authorization_endpoint),
        OutboundRequest::new(OutboundMethod::Post, token_endpoint),
        OutboundRequest::new(OutboundMethod::Get, userinfo_endpoint),
    ];
    all_allowed(allowlist, &requests)
}

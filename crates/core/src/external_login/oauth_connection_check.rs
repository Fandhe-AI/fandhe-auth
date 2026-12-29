//! OAuth 2.0 の接続の登録の検査（仮称 `validate_oauth_connection`。`PLG-42`）。
//!
//! 役割: 検査表（`method_check`）の OAuth 2.0 の登録の段の固有の行を順に確かめ、欠け・許されない値を拒否する。
//! 共通の項目は `connection_validate`、登録の口は `connection_registry` が持つ。署名方式と issuer は要求しない（`PLG-42`）。
//! 契約: 検査を省く引数・設定・feature を置かない（`PLG-43`・`DPOL-30`）。検査の無い行は拒否する。
//! client secret の値は受けない（`HOST-3`）。I/O・時刻・乱数・ログは持たない（`DPOL-1`）。
//!
//! 状態: 名前は仮称で〔提案〕、人の確認待ち。この module があることは `PLG-42` を満たしたことを意味しない（`ACPT-7`）。

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "no public registration entry exists yet (TASK-743); only tests call these"
    )
)]

use core::fmt;

use super::connection_check::{
    ConnectionConfigError, ConnectionConfigErrorKind, all_allowed, check_registration,
    https_endpoint, https_url, pkce_s256, present, same_connection, scope_list, url_value,
};
use super::method_check::CheckId;
#[cfg(test)]
use super::method_check::CheckItem;
use super::{ClientSecretMethod, ConnectionId};
use crate::outbound_http::{OutboundAllowlist, OutboundMethod, OutboundRequest};
use crate::plugin_registry::{ExternalAuthMethod, SubjectSource, subject_source_allowed};

/// 未検査の OAuth 2.0 の接続の設定。欠けを表せる形で受け、既定値で埋めない（`HOST-17`）。`Default` は実装しない。
pub(crate) struct OAuthConnectionConfig {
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
        CheckId::RedirectUri => https_endpoint(&config.redirect_uri),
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

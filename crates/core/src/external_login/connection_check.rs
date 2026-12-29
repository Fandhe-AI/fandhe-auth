//! 接続の登録の検査で方式が共有する部品（`PLG-42`）。
//!
//! 役割: 拒否の型、表の登録の段の行（固有・共通）を順に回す処理、値・PKCE の宣言・宛先の確かめ。
//! 契約: 本番の口は方式だけを受け、行の一覧を受けない（`PLG-43`）。誤りは設定の値を持たない（`SECR-23`）。
//!
//! 状態: 名前は仮称で〔提案〕、人の確認待ち（`ACPT-7`）。

use core::fmt;
use std::collections::BTreeSet;

use super::ConnectionId;
use super::authorization_url::MAX_URL_BYTES;
use super::method_check::{CheckId, CheckItem, CheckStage, method_check_table};
use crate::device_authorization::is_scope_char;
use crate::outbound_http::{OutboundAllowlist, OutboundRequest};
use crate::plugin_registry::ExternalAuthMethod;
use crate::url_syntax;

/// PKCE の必須の方式（`PLG-6`）。
const PKCE_METHOD: &str = "S256";

/// 接続の登録の拒否の種類（仮称）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConnectionConfigErrorKind {
    /// 未設定・空。
    Unset,
    /// 許されない値・宛先。
    NotAllowed,
    /// 表の項目に検査が無い。
    NotImplemented,
    /// 方式を今は登録できない（SAML。`D-2026-12-19-12`）。
    MethodNotRegistrable,
    /// ほかの接続と重なる値。
    Duplicate,
    /// 登録の後に変えてはならない値の変更。
    Changed,
}

/// 接続の登録の拒否（仮称）。項目名と種類だけを持ち、設定の値と接続 ID を持たない（`SECR-23`）。
///
/// `#[non_exhaustive]` を付けない理由: 欄が非公開で、crate の外から構造体リテラルで作れないため。
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ConnectionConfigError {
    pub(crate) item: CheckId,
    pub(crate) kind: ConnectionConfigErrorKind,
}

impl ConnectionConfigError {
    /// 拒否した項目名。
    ///
    /// 設定の項目は欄の名前（`client_id`・`redirect_uri` など）で返す。ほかは次の名前。
    /// `method`（Plugin の記述子の方式と合わない・方式を変えた・方式を登録できない）、`self_issuer`（自社の発行者の
    /// 指定が空か、外部の識別子の名前がそれと一致する）。`allowlist` は次の場合。宛先の許可リストが別の接続のもの、
    /// 形の正しい宛先が許可リストに無い、`issuer` から作る discovery の URL（OIDC）が照合に通らない。
    /// 宛先の欠けと形の誤りは、その欄の名前で返す。項目は後から増えうる。
    #[must_use]
    pub fn item(&self) -> &'static str {
        item_name(self.item)
    }

    /// 拒否の種類。
    #[must_use]
    pub fn kind(&self) -> ConnectionConfigErrorKind {
        self.kind
    }
}

// 検査表の内部の識別子ではなく、公開の項目名を出す。
impl fmt::Debug for ConnectionConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionConfigError")
            .field("item", &self.item())
            .field("kind", &self.kind)
            .finish()
    }
}

impl fmt::Display for ConnectionConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self.kind {
            ConnectionConfigErrorKind::Unset => "unset",
            ConnectionConfigErrorKind::NotAllowed => "not allowed",
            ConnectionConfigErrorKind::NotImplemented => "not implemented",
            ConnectionConfigErrorKind::MethodNotRegistrable => "method not registrable",
            ConnectionConfigErrorKind::Duplicate => "duplicate",
            ConnectionConfigErrorKind::Changed => "changed",
        };
        write!(f, "invalid {}: {kind}", self.item())
    }
}

impl std::error::Error for ConnectionConfigError {}

/// 公開する項目名（`item`・`Debug`・`Display` が出す名前）。登録の段の行に無い識別子は `connection`。
pub(super) fn item_name(item: CheckId) -> &'static str {
    match item {
        CheckId::ConnectionId => "connection_id",
        CheckId::PluginId => "plugin_id",
        CheckId::DescriptorMethodConsistency | CheckId::ConfigCheck => "method",
        CheckId::SelfIssuerCollision => "self_issuer",
        CheckId::DestinationAllowlist => "allowlist",
        CheckId::Issuer => "issuer",
        CheckId::ClientId => "client_id",
        CheckId::AllowedSigningAlgorithms => "id_token_signing_alg",
        CheckId::JwksUri => "jwks_uri",
        CheckId::PkceS256Support => "code_challenge_methods",
        CheckId::ClientSecretMethod => "client_secret_method",
        CheckId::AuthorizationEndpoint => "authorization_endpoint",
        CheckId::TokenEndpoint => "token_endpoint",
        CheckId::UserinfoEndpoint => "userinfo_endpoint",
        CheckId::RedirectUri => "redirect_uri",
        CheckId::AllowedScopes => "allowed_scopes",
        CheckId::IdentityNamespace => "identity_namespace",
        CheckId::SubjectSource => "subject_source",
        CheckId::IdpEntityId => "idp_entity_id",
        CheckId::IdpVerificationKey => "idp_verification_key",
        CheckId::SpAudience => "sp_audience",
        CheckId::AcsUrl => "acs_url",
        _ => "connection",
    }
}

/// 宛先の照合の拒否のうち、宛先の欄そのものの欠けと形の誤りは、その欄の項目にする。拒否か合格かは変えない。
pub(super) fn attribute_destination(
    error: ConnectionConfigError,
    fields: &[(CheckId, &Option<String>)],
) -> ConnectionConfigError {
    if error.item != CheckId::DestinationAllowlist {
        return error;
    }
    fields
        .iter()
        .find_map(|&(item, value)| {
            let kind = match https_url(value) {
                Ok(url) if OutboundAllowlist::destination_form_ok(url) => return None,
                Ok(_) => ConnectionConfigErrorKind::NotAllowed,
                Err(kind) => kind,
            };
            Some(ConnectionConfigError { item, kind })
        })
        .unwrap_or(error)
}

/// `method` の表の固有の登録の行を順に確かめる。
///
/// - 前提: `check` は検査の無い項目を `NotImplemented` で拒む。
/// - エラー: 最初に見つけた 1 件。
pub(super) fn check_registration(
    method: ExternalAuthMethod,
    check: impl Fn(CheckId) -> Result<(), ConnectionConfigErrorKind>,
) -> Result<(), ConnectionConfigError> {
    check_rows(method_check_table(method).specific, with_item(check))
}

/// `method` の表の共通の登録の行を順に確かめる。
///
/// - 前提: `check` は検査の無い項目を `NotImplemented` で拒む。
/// - エラー: `check` が返した 1 件目をそのまま返す（固有の検査の項目名を保つ）。
pub(super) fn check_common_registration(
    method: ExternalAuthMethod,
    check: impl Fn(CheckId) -> Result<(), ConnectionConfigError>,
) -> Result<(), ConnectionConfigError> {
    check_rows(method_check_table(method).common, check)
}

/// 拒否の種類を、確かめた項目に結び付ける。
fn with_item(
    check: impl Fn(CheckId) -> Result<(), ConnectionConfigErrorKind>,
) -> impl Fn(CheckId) -> Result<(), ConnectionConfigError> {
    move |item| check(item).map_err(|kind| ConnectionConfigError { item, kind })
}

fn check_rows(
    rows: &[CheckItem],
    check: impl Fn(CheckId) -> Result<(), ConnectionConfigError>,
) -> Result<(), ConnectionConfigError> {
    for row in rows.iter().filter(|r| r.stage == CheckStage::Registration) {
        check(row.id)?;
    }
    Ok(())
}

/// 試験だけが任意の行を渡す口。本番ビルドには無い（`PLG-43`）。
#[cfg(test)]
pub(super) fn check_rows_for_test(
    rows: &[CheckItem],
    check: impl Fn(CheckId) -> Result<(), ConnectionConfigErrorKind>,
) -> Result<(), ConnectionConfigError> {
    check_rows(rows, with_item(check))
}

/// 共通の行の試験だけが任意の行を渡す口。本番ビルドには無い（`PLG-43`）。
#[cfg(test)]
pub(super) fn check_common_rows_for_test(
    rows: &[CheckItem],
    check: impl Fn(CheckId) -> Result<(), ConnectionConfigError>,
) -> Result<(), ConnectionConfigError> {
    check_rows(rows, check)
}

/// 接続に許す scope の一覧（`allowed_scopes`。2026-12-29 の利用者の答え。#8201）。値は直さない。
///
/// - 拒否する: 空の一覧、scope-token（RFC 6749 3.3）でない要素、同じ要素の 2 度書き（大文字小文字は区別する）、
///   空白 1 文字でつないだ全長が [`MAX_URL_BYTES`] を超える一覧（超える一覧を全部載せた認可要求は、URL の照合で
///   必ず落ちる）。
pub(super) fn scope_list(scopes: &[String]) -> Result<(), ConnectionConfigErrorKind> {
    if scopes.is_empty() {
        return Err(ConnectionConfigErrorKind::Unset);
    }
    // 要素の間の空白は、要素の数より 1 つ少ない。長さを先に見て、後の走査の量を抑える。
    let joined = scopes.iter().fold(scopes.len() - 1, |total, scope| {
        total.saturating_add(scope.len())
    });
    if joined > MAX_URL_BYTES {
        return Err(ConnectionConfigErrorKind::NotAllowed);
    }
    let mut seen = BTreeSet::new();
    let ok = scopes.iter().all(|scope| {
        !scope.is_empty() && scope.bytes().all(is_scope_char) && seen.insert(scope.as_str())
    });
    if ok {
        Ok(())
    } else {
        Err(ConnectionConfigErrorKind::NotAllowed)
    }
}

/// 未設定・空文字・空白だけを拒否して値を返す。値は切り詰めない。
pub(super) fn present(value: &Option<String>) -> Result<&str, ConnectionConfigErrorKind> {
    value
        .as_deref()
        .filter(|v| !v.trim().is_empty())
        .ok_or(ConnectionConfigErrorKind::Unset)
}

/// 必須で、認可要求の引数に載せられる値（制御文字を含まず、URL 全体の上限 [`MAX_URL_BYTES`] 以下）。値は直さない。
/// 単独で URL の上限を超える値は、URL の照合で必ず落ちる。
pub(super) fn url_value(value: &Option<String>) -> Result<&str, ConnectionConfigErrorKind> {
    let value = present(value)?;
    if value.len() > MAX_URL_BYTES || value.chars().any(char::is_control) {
        Err(ConnectionConfigErrorKind::NotAllowed)
    } else {
        Ok(value)
    }
}

/// 必須で、小文字の `https://` で始まる URL（制御文字を含まず [`MAX_URL_BYTES`] 以下。`PLG-42`）。値は直さない。
/// 形のほかの条件はここで見ず、宛先の照合（[`all_allowed`]）が持つ。
pub(super) fn https_url(value: &Option<String>) -> Result<&str, ConnectionConfigErrorKind> {
    let value = url_value(value)?;
    if value.starts_with("https://") {
        Ok(value)
    } else {
        Err(ConnectionConfigErrorKind::NotAllowed)
    }
}

/// 必須で、クエリ・フラグメント・userinfo の無い `https` の URL。値は直さない。
pub(super) fn https_endpoint(value: &Option<String>) -> Result<(), ConnectionConfigErrorKind> {
    if url_syntax::https_endpoint_ok(url_value(value)?) {
        Ok(())
    } else {
        Err(ConnectionConfigErrorKind::NotAllowed)
    }
}

/// 戻り先。[`https_endpoint`] の条件に加え、紛らわしい書き方の経路を拒否する（`D-2026-12-29-2` の (3)(a)）。
///
/// 拒否するのは、経路の `%`、`.` か `..` だけの区切り、続けた `/`。ブラウザや受け口が別の経路に読み替えうる書き方を
/// 登録に残さないためで、残る値は host の大文字小文字・既定の port・末尾の `/` だけをそろえて重複を比べる。
/// 非 ASCII・空白・制御文字・`\`・`?`・`#` は [`https_endpoint`] が拒否する。値は直さない。
pub(super) fn redirect_uri(value: &Option<String>) -> Result<(), ConnectionConfigErrorKind> {
    https_endpoint(value)?;
    let value = present(value)?;
    let rest = value.split_once("://").map_or(value, |(_, rest)| rest);
    let (_, path) = url_syntax::split_authority(rest);
    let ambiguous = path.contains('%')
        || path.contains("//")
        || path.split('/').any(|segment| matches!(segment, "." | ".."));
    if ambiguous {
        Err(ConnectionConfigErrorKind::NotAllowed)
    } else {
        Ok(())
    }
}

/// 提供元の PKCE の方式の宣言に `S256` の完全一致があるか。
pub(super) fn pkce_s256(methods: &[String]) -> Result<(), ConnectionConfigErrorKind> {
    if methods.is_empty() {
        Err(ConnectionConfigErrorKind::Unset)
    } else if methods.iter().any(|m| m == PKCE_METHOD) {
        Ok(())
    } else {
        Err(ConnectionConfigErrorKind::NotAllowed)
    }
}

/// 許可リストがこの接続のものか。別の接続のリストは拒む。
pub(super) fn same_connection(
    connection_id: &ConnectionId,
    allowlist: &OutboundAllowlist,
) -> Result<(), ConnectionConfigErrorKind> {
    if allowlist.connection_id() == connection_id {
        Ok(())
    } else {
        Err(ConnectionConfigErrorKind::NotAllowed)
    }
}

/// 全ての宛先が許可リスト内か。URL の形の拒否も照合が兼ねる。
pub(super) fn all_allowed(
    allowlist: &OutboundAllowlist,
    requests: &[OutboundRequest],
) -> Result<(), ConnectionConfigErrorKind> {
    requests.iter().try_for_each(|r| {
        allowlist
            .check(r)
            .map_err(|_| ConnectionConfigErrorKind::NotAllowed)
    })
}

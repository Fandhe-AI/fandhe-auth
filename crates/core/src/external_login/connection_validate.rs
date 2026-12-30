//! 接続の登録の検査の入口（仮称 `validate_connection`。`PLG-42`）と、通った接続だけを表す型。
//!
//! 役割: 検査表の共通の登録の行を順に確かめ、`ConfigCheck` で方式の固有の検査を流す。
//! 契約:
//! - [`ValidConnection`] を作るのは [`validate_connection`] だけ。
//! - 検査を省く引数・設定・feature を置かない（`PLG-43`・`DPOL-30`）。検査の無い行は拒否する。
//! - SAML は常に拒否する（`D-2026-12-19-12`）。誤りと `Debug` は設定の値を持たない（`SECR-23`）。
//!
//! I/O・時刻・乱数・ログは持たない（`DPOL-1`）。
//! 状態: 名前は仮称で〔提案〕、人の確認待ち。この module があることは `PLG-42` を満たしたことを意味しない（`ACPT-7`）。

use core::fmt;

use super::connection_check::{
    ConnectionConfigError, ConnectionConfigErrorKind, attribute_destination,
    check_common_registration,
};
use super::method_check::CheckId;
#[cfg(test)]
use super::method_check::CheckItem;
use super::oauth_connection_check::{OAuthConnectionConfig, validate_oauth_connection};
use super::oidc_connection_check::{OidcConnectionConfig, validate_oidc_connection};
use super::saml_connection_check::{SamlConnectionConfig, validate_saml_connection};
use super::{ConnectionId, PluginId};
use crate::outbound_http::OutboundAllowlist;
use crate::plugin_registry::{ExternalAuthMethod, PluginDescriptor, PluginRegistry};
use crate::url_syntax;

/// 方式ごとの未検査の設定。方式はここから導くので、方式と設定の型は食い違わない。
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum MethodConfig {
    Oidc {
        config: OidcConnectionConfig,
        allowlist: OutboundAllowlist,
    },
    OAuth {
        config: OAuthConnectionConfig,
        allowlist: OutboundAllowlist,
    },
    /// 本体から送る宛先が無いので、許可リストを要求しない（`PLG-42`）。
    Saml(SamlConnectionConfig),
}

impl MethodConfig {
    pub(crate) fn method(&self) -> ExternalAuthMethod {
        match self {
            Self::Oidc { .. } => ExternalAuthMethod::Oidc,
            Self::OAuth { .. } => ExternalAuthMethod::OAuth,
            Self::Saml(_) => ExternalAuthMethod::Saml,
        }
    }
}

impl fmt::Debug for MethodConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MethodConfig(..)")
    }
}

/// 未検査の接続の設定（仮称）。欄は非公開で、方式ごとの関数で作る。
///
/// 検査は [`ConnectionRegistry`](super::ConnectionRegistry) が行う。作れたことは検査を通ったことを意味しない。
/// SAML の設定は作れるが、登録簿は常に拒否する（`D-2026-12-19-12`）。client secret の値は持たない（送り方だけを
/// 設定に持つ。`HOST-3`・`HOST-4`）。
///
/// `==` は全ての欄を比べる（許可リストの宛先は順序と重複を見ない）。
///
/// `#[non_exhaustive]` を付けない理由: 欄が非公開で、crate の外から構造体リテラルで作れないため。
#[derive(Clone, PartialEq, Eq)]
pub struct ConnectionConfig {
    pub(crate) connection_id: ConnectionId,
    pub(crate) plugin_id: PluginId,
    pub(crate) method: MethodConfig,
}

impl ConnectionConfig {
    /// OIDC の接続の設定。`allowlist` はその接続の宛先の許可リストで、提供元の応答から作らない（`HOST-8`）。
    /// 同じ接続 ID で作り、`issuer` の discovery の URL（`/.well-known/openid-configuration`）・`jwks_uri`・
    /// `token_endpoint` を含める。
    #[must_use]
    pub fn oidc(
        connection_id: ConnectionId,
        plugin_id: PluginId,
        config: OidcConnectionConfig,
        allowlist: OutboundAllowlist,
    ) -> Self {
        Self {
            connection_id,
            plugin_id,
            method: MethodConfig::Oidc { config, allowlist },
        }
    }

    /// OAuth 2.0 の接続の設定。`allowlist` の前提は [`Self::oidc`] と同じで、含めるのは
    /// `authorization_endpoint`・`token_endpoint`・`userinfo_endpoint`。
    #[must_use]
    pub fn oauth(
        connection_id: ConnectionId,
        plugin_id: PluginId,
        config: OAuthConnectionConfig,
        allowlist: OutboundAllowlist,
    ) -> Self {
        Self {
            connection_id,
            plugin_id,
            method: MethodConfig::OAuth { config, allowlist },
        }
    }

    /// SAML の接続の設定。保存の形を組み立てるためだけにある。
    ///
    /// **今は登録できない（`D-2026-12-19-12`）。1 件でも保存すると `load`・`load_next` が全件を拒否する（起動時なら
    /// 外部ログインが全部止まる）。本番の保存先に入れない。**
    #[must_use]
    pub fn saml(
        connection_id: ConnectionId,
        plugin_id: PluginId,
        config: SamlConnectionConfig,
    ) -> Self {
        Self {
            connection_id,
            plugin_id,
            method: MethodConfig::Saml(config),
        }
    }

    // 読む口は保存の実装が列へ入れるためのもので、値は未検査のまま返す（`D-2026-12-29-1` の (3)(s)）。

    /// 接続 ID。
    #[must_use]
    pub fn connection_id(&self) -> &ConnectionId {
        &self.connection_id
    }

    /// Plugin の識別子。
    #[must_use]
    pub fn plugin_id(&self) -> &PluginId {
        &self.plugin_id
    }

    /// 認証の方式。
    #[must_use]
    pub fn method(&self) -> ExternalAuthMethod {
        self.method.method()
    }

    /// OIDC の固有の設定。ほかの方式は `None`。
    #[must_use]
    pub fn oidc_config(&self) -> Option<&OidcConnectionConfig> {
        match &self.method {
            MethodConfig::Oidc { config, .. } => Some(config),
            MethodConfig::OAuth { .. } | MethodConfig::Saml(_) => None,
        }
    }

    /// OAuth 2.0 の固有の設定。ほかの方式は `None`。
    #[must_use]
    pub fn oauth_config(&self) -> Option<&OAuthConnectionConfig> {
        match &self.method {
            MethodConfig::OAuth { config, .. } => Some(config),
            MethodConfig::Oidc { .. } | MethodConfig::Saml(_) => None,
        }
    }

    /// SAML の固有の設定。ほかの方式は `None`。
    #[must_use]
    pub fn saml_config(&self) -> Option<&SamlConnectionConfig> {
        match &self.method {
            MethodConfig::Saml(config) => Some(config),
            MethodConfig::Oidc { .. } | MethodConfig::OAuth { .. } => None,
        }
    }

    /// 宛先の許可リスト。SAML は持たない。
    #[must_use]
    pub fn allowlist(&self) -> Option<&OutboundAllowlist> {
        match &self.method {
            MethodConfig::Oidc { allowlist, .. } | MethodConfig::OAuth { allowlist, .. } => {
                Some(allowlist)
            }
            MethodConfig::Saml(_) => None,
        }
    }
}

impl fmt::Debug for ConnectionConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ConnectionConfig(..)")
    }
}

/// 登録の検査を通った接続（仮称）。作る公開の口は無く、[`ConnectionRegistry::connection`] で読む。
///
/// 検査に使った許可リストを持ち、差し替えられない（`HOST-8`）。
///
/// `#[non_exhaustive]` を付けない理由: 欄が非公開で、crate の外から構造体リテラルで作れないため。
///
/// [`ConnectionRegistry::connection`]: super::ConnectionRegistry::connection
///
/// `compile_fail` は別の誤りでも合格になるため、同じ形で型を名指しする合格の例を先に置く。
///
/// ```
/// use fandhe_auth_core::external_login::{ConnectionConfig, ValidConnection};
/// fn _make(_config: ConnectionConfig) -> Option<ValidConnection> {
///     None
/// }
/// ```
///
/// ```compile_fail
/// use fandhe_auth_core::external_login::{ConnectionConfig, ValidConnection};
/// fn _make(config: ConnectionConfig) -> Option<ValidConnection> {
///     Some(ValidConnection { config })
/// }
/// ```
pub struct ValidConnection {
    config: ConnectionConfig,
}

impl ValidConnection {
    /// 接続 ID。
    #[must_use]
    pub fn connection_id(&self) -> &ConnectionId {
        &self.config.connection_id
    }

    /// Plugin の識別子。
    #[must_use]
    pub fn plugin_id(&self) -> &PluginId {
        &self.config.plugin_id
    }

    /// 認証の方式。
    #[must_use]
    pub fn method(&self) -> ExternalAuthMethod {
        self.config.method.method()
    }

    /// 検査を通った OIDC の固有の設定。ほかの方式は `None`。
    ///
    /// 値は登録の検査に通ったもの。複製して書き換えても、検査済みの接続には戻らない。
    #[must_use]
    pub fn oidc_config(&self) -> Option<&OidcConnectionConfig> {
        self.config.oidc_config()
    }

    pub(super) fn config(&self) -> &ConnectionConfig {
        &self.config
    }

    pub(crate) fn method_config(&self) -> &MethodConfig {
        &self.config.method
    }

    /// 戻り先を、重複を比べる形にそろえたもの。戻り先を持たない SAML は `None`。登録した値は変えない。
    ///
    /// そろえる範囲は [`comparison_form`]。紛らわしい書き方は登録の検査が先に拒否する（`D-2026-12-29-2` の (3)(a)）。
    pub(super) fn redirect_form(&self) -> Option<String> {
        let redirect_uri = match &self.config.method {
            MethodConfig::Oidc { config, .. } => config.redirect_uri.as_deref(),
            MethodConfig::OAuth { config, .. } => config.redirect_uri.as_deref(),
            MethodConfig::Saml(_) => None,
        };
        redirect_uri.map(comparison_form)
    }

    /// 登録の検査に使った `token_endpoint`。SAML は持たない。
    pub(super) fn token_endpoint(&self) -> Option<&str> {
        match &self.config.method {
            MethodConfig::Oidc { config, .. } => config.token_endpoint.as_deref(),
            MethodConfig::OAuth { config, .. } => config.token_endpoint.as_deref(),
            MethodConfig::Saml(_) => None,
        }
    }

    /// 登録の検査に使った許可リスト。SAML は持たない。
    pub(super) fn allowlist(&self) -> Option<&OutboundAllowlist> {
        match &self.config.method {
            MethodConfig::Oidc { allowlist, .. } | MethodConfig::OAuth { allowlist, .. } => {
                Some(allowlist)
            }
            MethodConfig::Saml(_) => None,
        }
    }
}

/// 登録済みの接続 `before` を `after` に置き換えてよいかを見る。登録の後に変えてはならない値は、外部 Identity の
/// 鍵と、その鍵を作る方式と Plugin（`IDLK-1`。`D-2026-12-29-1` の (3)(v)・`D-2026-12-29-2` の (3)(b)）。名前は仮称で
/// Claude の案。
///
/// - 拒否する: 接続 ID の違う 2 つ、方式の違い、OIDC の `issuer` の違い、OAuth 2.0 の `identity_namespace` の違い、
///   Plugin の ID の違い（利用者の識別子を応答のどこから読むかは Plugin で変わる）。値はバイトの完全一致で比べる。
/// - 受ける: 宛先と `client_id` の変更。正当な変更があるため。別の提供元へ変えるときは新しい接続にする。
/// - 限界: `issuer`・名前を変えずに宛先を別の提供元へ変えても通り、別の提供元の同じ識別子を持つ別人が、元の利用者
///   としてログインできることがある。本体は気付けない。
///   `after` の検査はしない（登録簿の口が [`validate_connection`] と合わせて呼ぶ）。
pub(super) fn check_connection_change(
    before: &ValidConnection,
    after: &ConnectionConfig,
) -> Result<(), ConnectionConfigError> {
    let changed = |item| {
        Err(ConnectionConfigError {
            item,
            kind: ConnectionConfigErrorKind::Changed,
        })
    };
    if before.connection_id() != &after.connection_id {
        return changed(CheckId::ConnectionId);
    }
    match (before.method_config(), &after.method) {
        (MethodConfig::Oidc { config: old, .. }, MethodConfig::Oidc { config: new, .. }) => {
            if old.issuer != new.issuer {
                return changed(CheckId::Issuer);
            }
        }
        (MethodConfig::OAuth { config: old, .. }, MethodConfig::OAuth { config: new, .. }) => {
            if old.identity_namespace != new.identity_namespace {
                return changed(CheckId::IdentityNamespace);
            }
        }
        // 方式の変更（登録できない SAML どうしも、ここで拒否する）。名前の有無からではなく、方式を直接比べる。
        (MethodConfig::Oidc { .. } | MethodConfig::OAuth { .. } | MethodConfig::Saml(_), _) => {
            return changed(CheckId::DescriptorMethodConsistency);
        }
    }
    // 方式の違いは方式の項目で返したいので、方式の後で比べる。
    if before.plugin_id() != &after.plugin_id {
        return changed(CheckId::PluginId);
    }
    Ok(())
}

impl fmt::Debug for ValidConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ValidConnection(..)")
    }
}

/// 接続の設定を検査表の登録の段の全ての行で確かめる。
///
/// - 前提: `own_issuers` は自社の発行者と、その許可リストの値を合わせた並び（`PLG-29`）。
/// - エラー: 最初に見つけた 1 件。並びが空か空白の要素を含むときは方式によらず拒否する。
/// - 接続 ID の重複はここで見ない（登録の口が拒む）。
pub(crate) fn validate_connection(
    config: ConnectionConfig,
    plugins: &PluginRegistry,
    own_issuers: &[&str],
) -> Result<ValidConnection, ConnectionConfigError> {
    let descriptor = plugins.descriptor(&config.plugin_id);
    check_connection(&config, descriptor, own_issuers)?;
    Ok(ValidConnection { config })
}

fn check_connection(
    config: &ConnectionConfig,
    descriptor: Option<&PluginDescriptor>,
    own_issuers: &[&str],
) -> Result<(), ConnectionConfigError> {
    check_common_registration(config.method.method(), |item| {
        check_item(item, config, descriptor, own_issuers)
    })
}

/// 共通の 1 行の検査。
fn check_item(
    item: CheckId,
    config: &ConnectionConfig,
    descriptor: Option<&PluginDescriptor>,
    own_issuers: &[&str],
) -> Result<(), ConnectionConfigError> {
    use ConnectionConfigErrorKind::{NotAllowed, NotImplemented, Unset};
    let reject = |kind| ConnectionConfigError { item, kind };
    match item {
        // 型は空文字だけを拒むので、空白だけの ID はここで未設定にする（ID は切り詰めない）。
        CheckId::ConnectionId if config.connection_id.as_str().trim().is_empty() => {
            Err(reject(Unset))
        }
        CheckId::ConnectionId => Ok(()),
        // 未登録の Plugin の接続は有効にしない（`PLG-23`）。
        CheckId::PluginId => descriptor.map(drop).ok_or_else(|| reject(NotAllowed)),
        CheckId::DescriptorMethodConsistency => descriptor
            .filter(|d| d.method() == config.method.method())
            .map(drop)
            .ok_or_else(|| reject(NotAllowed)),
        CheckId::SelfIssuerCollision => self_issuer(&config.method, own_issuers).map_err(reject),
        // 「その方式の設定の検査を全部通ること」と読む。
        CheckId::ConfigCheck => check_method_config(&config.connection_id, &config.method),
        _ => Err(reject(NotImplemented)),
    }
}

/// 方式の固有の検査を流す。
fn check_method_config(
    connection_id: &ConnectionId,
    method: &MethodConfig,
) -> Result<(), ConnectionConfigError> {
    match method {
        MethodConfig::Oidc { config, allowlist } => {
            validate_oidc_connection(connection_id, config, allowlist).map_err(|error| {
                attribute_destination(
                    error,
                    &[
                        (CheckId::JwksUri, &config.jwks_uri),
                        (CheckId::TokenEndpoint, &config.token_endpoint),
                    ],
                )
            })
        }
        MethodConfig::OAuth { config, allowlist } => {
            validate_oauth_connection(connection_id, config, allowlist).map_err(|error| {
                attribute_destination(
                    error,
                    &[
                        (
                            CheckId::AuthorizationEndpoint,
                            &config.authorization_endpoint,
                        ),
                        (CheckId::TokenEndpoint, &config.token_endpoint),
                        (CheckId::UserinfoEndpoint, &config.userinfo_endpoint),
                    ],
                )
            })
        }
        MethodConfig::Saml(config) => refuse_saml(validate_saml_connection(config)),
    }
}

/// SAML は固有の検査を通っても登録しない（`D-2026-12-19-12`）。外す口は置かない（`DPOL-30`）。
pub(super) fn refuse_saml(
    specific: Result<(), ConnectionConfigError>,
) -> Result<(), ConnectionConfigError> {
    specific?;
    Err(ConnectionConfigError {
        item: CheckId::ConfigCheck,
        kind: ConnectionConfigErrorKind::MethodNotRegistrable,
    })
}

/// 接続が名乗る識別子の名前（OIDC の issuer、OAuth 2.0 の名前空間、SAML のエンティティ ID）。
fn identity_name(method: &MethodConfig) -> Option<&str> {
    match method {
        MethodConfig::Oidc { config, .. } => config.issuer.as_deref(),
        MethodConfig::OAuth { config, .. } => config.identity_namespace.as_deref(),
        MethodConfig::Saml(config) => config.idp_entity_id.as_deref(),
    }
}

/// 外部の識別子の名前が自社の発行者と一致しないこと（`PLG-29`）。
///
/// OAuth 2.0 は名前空間を比べる。名前の欠けは固有の行が拒む。
fn self_issuer(
    method: &MethodConfig,
    own_issuers: &[&str],
) -> Result<(), ConnectionConfigErrorKind> {
    if own_issuers.is_empty() || own_issuers.iter().any(|v| v.trim().is_empty()) {
        return Err(ConnectionConfigErrorKind::Unset);
    }
    let Some(external) = identity_name(method).map(comparison_form) else {
        return Ok(());
    };
    if own_issuers
        .iter()
        .any(|own| comparison_form(own) == external)
    {
        Err(ConnectionConfigErrorKind::NotAllowed)
    } else {
        Ok(())
    }
}

/// 一致の比較に使う形。広くそろえるほど拒否が増える向き。
///
/// 前後の空白、scheme と authority の大文字小文字、port の先頭ゼロ、https の既定 port、末尾の `/` をそろえる。
/// percent-encoding と host の末尾の `.` はそろえない。`://` の無い値は前後の空白を除くだけ。
fn comparison_form(value: &str) -> String {
    let value = value.trim();
    let Some((scheme, rest)) = value.split_once("://") else {
        return value.to_owned();
    };
    let (authority, tail) = url_syntax::split_authority(rest);
    let origin = origin_form(scheme, authority);
    format!("{origin}{}", tail.trim_end_matches('/'))
}

/// scheme と authority をそろえた形。
fn origin_form(scheme: &str, authority: &str) -> String {
    let scheme = scheme.to_ascii_lowercase();
    let mut authority = authority.to_ascii_lowercase();
    if let Some((host, port)) = authority.rsplit_once(':')
        && port.bytes().all(|b| b.is_ascii_digit())
    {
        let number = port.trim_start_matches('0');
        authority = if port.is_empty() || (scheme == "https" && number == "443") {
            host.to_owned()
        } else {
            format!("{host}:{number}")
        };
    }
    format!("{scheme}://{authority}")
}

/// 試験だけが、登録簿を通さず記述子を渡す口。[`ValidConnection`] は作らない。
#[cfg(test)]
pub(super) fn check_connection_for_test(
    config: &ConnectionConfig,
    descriptor: Option<&PluginDescriptor>,
    own_issuers: &[&str],
) -> Result<(), ConnectionConfigError> {
    check_connection(config, descriptor, own_issuers)
}

/// 試験だけが任意の行を渡す口。本番ビルドには無い（`PLG-43`）。
#[cfg(test)]
pub(super) fn check_rows_with_config_for_test(
    rows: &[CheckItem],
    config: &ConnectionConfig,
    descriptor: Option<&PluginDescriptor>,
    own_issuers: &[&str],
) -> Result<(), ConnectionConfigError> {
    super::connection_check::check_common_rows_for_test(rows, |item| {
        check_item(item, config, descriptor, own_issuers)
    })
}

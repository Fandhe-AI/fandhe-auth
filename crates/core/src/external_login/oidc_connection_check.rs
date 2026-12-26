//! OIDC の接続の登録の検査（仮称 `validate_oidc_connection`。`PLG-42`）。
//!
//! 役割: 検査表（`method_check`）の OIDC の登録の段の固有の行を順に確かめ、欠け・許されない値を拒否する。
//! 共通の項目と、登録・有効化の口はここに無い。
//! 契約: 検査を省く引数・設定・feature を置かない（`PLG-43`・`DPOL-30`）。検査の無い行は拒否する。
//! 誤りは項目と種類だけを持ち、設定の値を持たない（`PLG-38`・`SECR-23`）。client secret の値は受けない（`HOST-3`）。
//! I/O・時刻・乱数・ログは持たない（`DPOL-1`）。
//!
//! 状態: 名前は仮称で〔提案〕、人の確認待ち。この module があることは `PLG-42` を満たしたことを意味しない（`ACPT-7`）。

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "no connection registration entry calls this yet (TASK-743, #5434); only tests call these"
    )
)]

use core::fmt;

use super::method_check::{CheckId, CheckItem, CheckStage, method_check_table};
use super::{ClientSecretMethod, ConnectionId};
use crate::outbound_http::{OutboundAllowlist, OutboundMethod, OutboundRequest};
use crate::plugin_registry::ExternalAuthMethod;

/// ID トークンの署名方式の候補（`PLG-42`・`D-2026-12-19-6`）。完全一致だけを受ける。自社の発行用の型は使わない（`PLG-28`）。
const ID_TOKEN_ALGS: [&str; 2] = ["RS256", "ES256"];

/// PKCE の必須の方式（`PLG-6`）。
const PKCE_METHOD: &str = "S256";

/// 未検査の OIDC の接続の設定。欠けを表せる形で受け、既定値で埋めない（`HOST-17`）。`Default` は実装しない。
pub(crate) struct OidcConnectionConfig {
    pub(crate) issuer: Option<String>,
    pub(crate) client_id: Option<String>,
    /// 接続ごとに 1 つ。
    pub(crate) id_token_signing_alg: Option<String>,
    pub(crate) jwks_uri: Option<String>,
    pub(crate) token_endpoint: Option<String>,
    /// 提供元が使える PKCE の方式の宣言。空は未宣言。
    pub(crate) code_challenge_methods: Vec<String>,
    pub(crate) client_secret_method: Option<ClientSecretMethod>,
}

// 設定の値をログへ出さない（`SECR-23`）。
impl fmt::Debug for OidcConnectionConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcConnectionConfig")
            .finish_non_exhaustive()
    }
}

/// 拒否の種類。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConnectionConfigErrorKind {
    /// 未設定・空。
    Unset,
    /// 許されない値・宛先。
    NotAllowed,
    /// 表の項目に検査が無い。
    NotImplemented,
}

/// 拒否した項目と種類。設定の値は持たない。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ConnectionConfigError {
    pub(crate) item: CheckId,
    pub(crate) kind: ConnectionConfigErrorKind,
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
    let rows = method_check_table(ExternalAuthMethod::Oidc).specific;
    validate_rows(rows, connection_id, config, allowlist)
}

/// `rows` の登録の段の行を順に確かめる。表と分けているのは、検査の無い行の拒否を試験するため。
fn validate_rows(
    rows: &[CheckItem],
    connection_id: &ConnectionId,
    config: &OidcConnectionConfig,
    allowlist: &OutboundAllowlist,
) -> Result<(), ConnectionConfigError> {
    for row in rows.iter().filter(|r| r.stage == CheckStage::Registration) {
        validate_item(row.id, connection_id, config, allowlist)
            .map_err(|kind| ConnectionConfigError { item: row.id, kind })?;
    }
    Ok(())
}

/// 試験だけが任意の行を渡す口。本番ビルドには無い（`PLG-43`）。
#[cfg(test)]
pub(super) fn validate_rows_for_test(
    rows: &[CheckItem],
    connection_id: &ConnectionId,
    config: &OidcConnectionConfig,
    allowlist: &OutboundAllowlist,
) -> Result<(), ConnectionConfigError> {
    validate_rows(rows, connection_id, config, allowlist)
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
        CheckId::Issuer => present(&config.issuer).map(drop),
        CheckId::ClientId => present(&config.client_id).map(drop),
        CheckId::AllowedSigningAlgorithms => {
            let alg = present(&config.id_token_signing_alg)?;
            if ID_TOKEN_ALGS.contains(&alg) {
                Ok(())
            } else {
                Err(NotAllowed)
            }
        }
        CheckId::JwksUri => present(&config.jwks_uri).map(drop),
        CheckId::PkceS256Support => {
            let methods = &config.code_challenge_methods;
            if methods.is_empty() {
                Err(Unset)
            } else if methods.iter().any(|m| m == PKCE_METHOD) {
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

/// 未設定と空文字を拒否して値を返す。
fn present(value: &Option<String>) -> Result<&str, ConnectionConfigErrorKind> {
    value
        .as_deref()
        .filter(|v| !v.is_empty())
        .ok_or(ConnectionConfigErrorKind::Unset)
}

/// discovery・`jwks_uri`・`token_endpoint` の宛先がこの接続の許可リスト内か。URL の形の拒否も照合が兼ねる。
///
/// `PLG-42` が OIDC で名指すのは `jwks_uri` だけ。ほかの 2 つは `HOST-8` に合わせた厳しい側の読み〔提案〕。
/// 認可のエンドポイントはブラウザの行き先なので対象外。
fn destinations(
    connection_id: &ConnectionId,
    config: &OidcConnectionConfig,
    allowlist: &OutboundAllowlist,
) -> Result<(), ConnectionConfigErrorKind> {
    if allowlist.connection_id() != connection_id {
        return Err(ConnectionConfigErrorKind::NotAllowed);
    }
    let issuer = present(&config.issuer)?;
    let jwks_uri = present(&config.jwks_uri)?;
    let token_endpoint = present(&config.token_endpoint)?;
    // 共通部品（plugin-oidc）の discovery の URL と同じ規則。
    let base = issuer.strip_suffix('/').unwrap_or(issuer);
    let discovery = format!("{base}/.well-known/openid-configuration");
    let requests = [
        OutboundRequest::new(OutboundMethod::Get, discovery),
        OutboundRequest::new(OutboundMethod::Get, jwks_uri),
        OutboundRequest::new(OutboundMethod::Post, token_endpoint),
    ];
    requests.iter().try_for_each(|r| {
        allowlist
            .check(r)
            .map_err(|_| ConnectionConfigErrorKind::NotAllowed)
    })
}

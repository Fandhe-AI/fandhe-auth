//! discovery の文書を取得し、接続の設定の期待値と照合する（`TASK-739` 2/10。名前・置き場・誤りの対応付けは〔提案〕）。
//!
//! - 応答は信頼しない入力で、値は採用しない。JWKS の取得先は登録済みの `jwks_uri` のまま（`HOST-8`・`PLG-30`）。
//! - 照らすのは `issuer` と `jwks_uri` だけで、バイト単位の完全一致（正規化しない）。
//! - 通信は接続ごとの許可リストで絞った口（`ConnectionOutbound`）だけを受ける（`HOST-7`〜`HOST-9`）。
//! - 本番の経路には結線していない。呼ぶ時機とキャッシュは後続の段で決める。
//!
//! 照合の結果は、照合の関数の成功だけが作る。
//!
//! ```
//! use fandhe_auth_plugin_oidc::discovery::{DiscoveryLimits, DiscoveryVerified};
//! let _ = DiscoveryLimits::new(1024);
//! fn read(v: &DiscoveryVerified) -> &str { v.connection_id().as_str() }
//! ```
//!
//! ```compile_fail
//! use fandhe_auth_core::external_login::ConnectionId;
//! use fandhe_auth_plugin_oidc::discovery::DiscoveryVerified;
//! let _ = DiscoveryVerified { connection_id: ConnectionId::new("a").unwrap() };
//! ```
//!
//! ```compile_fail
//! use fandhe_auth_plugin_oidc::discovery::DiscoveryVerified;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<DiscoveryVerified>();
//! ```
//!
//! 上限に既定値は無い。
//!
//! ```compile_fail
//! use fandhe_auth_plugin_oidc::discovery::DiscoveryLimits;
//! let _ = DiscoveryLimits::default();
//! ```

use core::fmt;

use fandhe_auth_core::external_login::{ConnectionId, PluginError};
use fandhe_auth_core::outbound_http::{ConnectionOutbound, OutboundHttp};

use crate::https_url::is_plain_https_url;
use crate::id_token::ConnectionIssuer;
use crate::jose::json;
use crate::jwks::ConnectionKeySource;
use crate::outbound::get_once;

/// discovery の取得の設定。応答の本文の上限（バイト）は未決の値で、呼び出し元が渡す。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiscoveryLimits {
    max_body_len: usize,
}

impl DiscoveryLimits {
    /// 本文の上限（バイト）を指定して作る。
    pub const fn new(max_body_len: usize) -> Self {
        Self { max_body_len }
    }
}

/// discovery の照合を通った印。作れるのは [`verify_connection_discovery`] の成功だけで、応答の値は持たない。
pub struct DiscoveryVerified {
    connection_id: ConnectionId,
}

impl DiscoveryVerified {
    /// 照合した接続の ID。
    pub fn connection_id(&self) -> &ConnectionId {
        &self.connection_id
    }
}

impl fmt::Debug for DiscoveryVerified {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiscoveryVerified")
            .field("connection_id", &self.connection_id)
            .finish_non_exhaustive()
    }
}

/// `issuer` から作る取得先へ 1 回だけ取りに行き、`issuer` と `jwks_uri` を接続の設定と照らす。
///
/// - 前提: `issuer` と `key_source` は同じ接続の登録済みの値で、`http` はその接続に絞った口。
/// - 送信しない拒否（`Issuer`）: 接続 ID の取り違え、issuer が素の `https` の URL でない。
/// - `Issuer`: 応答の `issuer` の欠落・型違い・不一致。`InvalidResponse`: `jwks_uri` の同じ失敗、
///   200 と 5xx 以外の状態、大きさの超過、JSON の不正・重複キー。
/// - `IdpUnavailable`: 通信の失敗と 5xx。送信しない拒否として、別の接続の口と許可リスト外の取得先。
pub async fn verify_connection_discovery<H: OutboundHttp + ?Sized>(
    issuer: &ConnectionIssuer,
    key_source: &ConnectionKeySource,
    limits: &DiscoveryLimits,
    http: &ConnectionOutbound<'_, H>,
) -> Result<DiscoveryVerified, PluginError> {
    if issuer.connection_id() != key_source.connection_id() {
        return Err(PluginError::Issuer);
    }
    let expected_issuer = issuer.issuer().as_str();
    let url = discovery_url(expected_issuer).ok_or(PluginError::Issuer)?;
    let response = get_once(http, issuer.connection_id(), url, limits.max_body_len).await?;
    let members =
        json::top_level_members(response.body().expose()).ok_or(PluginError::InvalidResponse)?;
    let matches = |name: &str, expected: &str| {
        members
            .iter()
            .find(|m| m.key == name)
            .and_then(|m| json::decode_string(m.raw))
            .is_some_and(|observed| observed == expected)
    };
    if !matches("issuer", expected_issuer) {
        return Err(PluginError::Issuer);
    }
    if !matches("jwks_uri", key_source.jwks_uri().as_str()) {
        return Err(PluginError::InvalidResponse);
    }
    Ok(DiscoveryVerified {
        connection_id: issuer.connection_id().clone(),
    })
}

// OpenID Connect Discovery 1.0 の 4.1。登録の検査（TASK-743）の代わりではなく、送信前の締め。
fn discovery_url(issuer: &str) -> Option<String> {
    if !is_plain_https_url(issuer) {
        return None;
    }
    let base = issuer.strip_suffix('/').unwrap_or(issuer);
    Some(format!("{base}/.well-known/openid-configuration"))
}

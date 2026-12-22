//! Provider のメタデータ（OpenID Connect Discovery 1.0）の取得の口と検査。
//!
//! 署名方式の欄は置かない。許可する方式は RP の登録の設定から組み立てる（`OCL-54`・`SIGN-6`）。

use std::future::Future;

use super::StartRejected;
use crate::thin_verifier::ExpectedIssuer;

/// 取得の失敗。値は運ばない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MetadataFetchFailed;

/// 解析済みのメタデータ。未検査の値。
#[derive(Debug, Clone)]
pub(crate) struct ProviderMetadata {
    pub(crate) issuer: String,
    pub(crate) authorization_endpoint: String,
    /// `code_challenge_methods_supported`。欄が無ければ空。
    pub(crate) code_challenge_methods: Vec<String>,
}

/// メタデータの取得の口。既定の実装は置かない（`HOST-23`）。
///
/// 実装の義務（型では保証できない）:
/// - 渡された発行者の `/.well-known/openid-configuration` だけを取る
/// - TLS を検証し、リダイレクトを追わず、有限の時間で返す
/// - 必須の欄の欠けと JSON の重複キーは失敗にする
// TODO(TASK-685): 本番の実装と JSON の解析の置き場。
pub(crate) trait ProviderMetadataSource {
    fn fetch(
        &self,
        issuer: &ExpectedIssuer,
    ) -> impl Future<Output = Result<ProviderMetadata, MetadataFetchFailed>> + Send;
}

/// 検査を通ったメタデータ。[`ProviderMetadata::verify`] だけで作る。
#[derive(Debug)]
pub(crate) struct VerifiedMetadata {
    authorization_endpoint: String,
}

impl VerifiedMetadata {
    pub(crate) fn authorization_endpoint(&self) -> &str {
        &self.authorization_endpoint
    }
}

impl ProviderMetadata {
    /// - `issuer`: 設定の発行者とバイト列で一致（正規化しない）
    /// - endpoint: `https` で、userinfo・query・fragment なし
    /// - PKCE: `S256` の広告が必須。`plain` へは下げない
    pub(super) fn verify(
        self,
        expected: &ExpectedIssuer,
    ) -> Result<VerifiedMetadata, StartRejected> {
        if self.issuer != expected.as_str() {
            return Err(StartRejected::IssuerMismatch);
        }
        let endpoint = self.authorization_endpoint;
        let plain_authority = https_authority(&endpoint).is_some_and(|a| !a.contains('@'));
        if !plain_authority || endpoint.contains(['?', '#']) {
            return Err(StartRejected::AuthorizationEndpointInvalid);
        }
        if !self.code_challenge_methods.iter().any(|m| m == "S256") {
            return Err(StartRejected::S256NotSupported);
        }
        Ok(VerifiedMetadata {
            authorization_endpoint: endpoint,
        })
    }
}

/// `https` の URL の authority。空白・制御文字・非 ASCII・`\` を含む URL と、host が空の URL は `None`。
/// `\` はブラウザが `/` と読み、authority の区切りがずれる。
pub(super) fn https_authority(url: &str) -> Option<&str> {
    if !url.bytes().all(|b| b.is_ascii_graphic() && b != b'\\') {
        return None;
    }
    let authority = url
        .strip_prefix("https://")?
        .split(['/', '?', '#'])
        .next()?;
    let host_start = authority.rsplit('@').next()?;
    (!host_start.is_empty() && !host_start.starts_with(':')).then_some(authority)
}

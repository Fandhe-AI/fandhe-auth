//! Provider のメタデータ（OpenID Connect Discovery 1.0）の取得の口と検査。
//!
//! 署名方式の欄は置かない。許可する方式は RP の登録の設定から組み立てる（`OCL-54`・`SIGN-6`）。

use std::future::Future;

use super::StartRejected;
use crate::thin_verifier::{ExpectedIssuer, port_ok};

/// 取得の失敗。値は運ばない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MetadataFetchFailed;

/// 解析済みのメタデータ。未検査の値。
#[derive(Debug, Clone)]
pub(crate) struct ProviderMetadata {
    pub(crate) issuer: String,
    pub(crate) authorization_endpoint: String,
    pub(crate) token_endpoint: String,
    /// `code_challenge_methods_supported`。欄が無ければ空。
    pub(crate) code_challenge_methods: Vec<String>,
}

/// メタデータの取得の口。既定の実装は置かない（`HOST-23`）。
///
/// 実装の義務（型では保証できない）:
/// - 渡された発行者の `/.well-known/openid-configuration` だけを取る
/// - TLS を検証し、リダイレクトを追わず、有限の時間で返す
/// - 信頼する CA は設定で渡されたものだけにし、OS の信頼ストアは使わない
///   （`HOST-7` の (1)・`DPOL-46`。どちらもこの口を名指ししていないので、同じ条件を当てる読み）
/// - 応答の大きさの上限は未決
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
    token_endpoint: String,
}

impl VerifiedMetadata {
    pub(crate) fn authorization_endpoint(&self) -> &str {
        &self.authorization_endpoint
    }

    /// 認可コードと `code_verifier` の送り先。
    pub(crate) fn token_endpoint(&self) -> &str {
        &self.token_endpoint
    }
}

impl ProviderMetadata {
    /// - `issuer`: 設定の発行者とバイト列で一致（正規化しない）
    /// - endpoint: [`is_https_url`] を満たし、query・fragment なし
    /// - PKCE: `S256` の広告が必須。`plain` へは下げない
    pub(super) fn verify(
        self,
        expected: &ExpectedIssuer,
    ) -> Result<VerifiedMetadata, StartRejected> {
        if self.issuer != expected.as_str() {
            return Err(StartRejected::IssuerMismatch);
        }
        let endpoint = self.authorization_endpoint;
        if !is_https_url(&endpoint) || endpoint.contains(['?', '#']) {
            return Err(StartRejected::AuthorizationEndpointInvalid);
        }
        let token_endpoint = self.token_endpoint;
        if !is_https_url(&token_endpoint) || token_endpoint.contains(['?', '#']) {
            return Err(StartRejected::TokenEndpointInvalid);
        }
        if !self.code_challenge_methods.iter().any(|m| m == "S256") {
            return Err(StartRejected::S256NotSupported);
        }
        Ok(VerifiedMetadata {
            authorization_endpoint: endpoint,
            token_endpoint,
        })
    }
}

/// 開始で使う `https` の絶対 URL か。全体が [`char_ok`] の文字だけで `%XX` の構文が正しく、
/// authority は host と省略可の port だけ（userinfo・IP リテラルの角括弧は受けない）。
pub(super) fn is_https_url(url: &str) -> bool {
    if !url.bytes().all(char_ok) || !percent_encoding_ok(url) {
        return false;
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    host_ok(host) && port.is_none_or(port_ok)
}

/// URL に現れてよい文字。`\` はブラウザが `/` と読み、authority の区切りがずれる。
/// 写しの元は core の `url_syntax::char_ok`（client は core に依存できない。`LIB-16`）。
fn char_ok(b: u8) -> bool {
    b.is_ascii_graphic()
        && !matches!(
            b,
            b'\\' | b'"' | b'<' | b'>' | b'^' | b'`' | b'{' | b'|' | b'}'
        )
}

/// 全ての `%` の後に 2 桁の 16 進数が続く（RFC 3986 の 2.1）。
/// 写しの元は core の `url_syntax::percent_encoding_ok`（`LIB-16`）。
fn percent_encoding_ok(s: &str) -> bool {
    let b = s.as_bytes();
    b.iter().enumerate().all(|(i, &c)| {
        c != b'%'
            || b.get(i + 1..i + 3)
                .is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit))
    })
}

/// ドット区切りの各ラベルが、英数字とハイフンだけで空でない。
/// 写しの元は core の `url_syntax::host_ok`（client は core に依存できない。`LIB-16`）。
fn host_ok(host: &str) -> bool {
    host.split('.').all(|label| {
        !label.is_empty()
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

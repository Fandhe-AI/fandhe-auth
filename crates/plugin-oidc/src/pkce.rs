//! PKCE の `code_challenge` の計算（`PLG-26`。方式は `PLG-6` の S256 だけ。名前・置き場は〔提案〕）。
//!
//! - `code_verifier` を作るのは本体（`PLG-6`）。この module は受けて計算するだけ。
//! - SHA-256 は口 [`Sha256Port`] で受け、自作しない（`DPOL-47`・`LIB-21`）。
//! - `plain` を表せる型・引数・feature は置かない（`DPOL-30`〜`DPOL-32`）。

use fandhe_auth_secret::SecretString;

use crate::jose::base64url;

/// SHA-256 の口。既定の実装は置かない（`HOST-23`）。
///
/// 実装する側の義務: 検証済みの既存の crate で計算し、入力と結果を保持も記録もしない。
pub(crate) trait Sha256Port {
    fn digest(&self, input: &[u8]) -> [u8; 32];
}

/// `code_verifier` が RFC 7636 の 4.1 の形でない。値も長さも運ばない（`SECR-23`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct InvalidCodeVerifier;

/// `S256` の `code_challenge`。作れるのは [`code_challenge`] の成功だけ。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CodeChallenge(String);

impl CodeChallenge {
    /// パディングなし base64url の 43 文字。
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    /// 認可要求に付ける引数の組。順序は固定。URL のエンコードは組み立ての側が行う。
    pub(crate) fn query_pairs(&self) -> [(&'static str, &str); 2] {
        [
            ("code_challenge", self.as_str()),
            ("code_challenge_method", "S256"),
        ]
    }
}

/// `code_verifier` が RFC 7636 の 4.1 の形（unreserved の 43〜128 文字）なら `true`。
pub(crate) fn is_code_verifier_shape(verifier: &[u8]) -> bool {
    let unreserved = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~');
    (43..=128).contains(&verifier.len()) && verifier.iter().all(unreserved)
}

/// `verifier` の `S256` の `code_challenge`（RFC 7636 の 4.2）。形が違えば口を呼ばずに拒否する。
pub(crate) fn code_challenge(
    verifier: &SecretString,
    sha256: &dyn Sha256Port,
) -> Result<CodeChallenge, InvalidCodeVerifier> {
    let verifier = verifier.expose().as_bytes();
    if !is_code_verifier_shape(verifier) {
        return Err(InvalidCodeVerifier);
    }
    Ok(CodeChallenge(base64url::encode(&sha256.digest(verifier))))
}

#[cfg(test)]
mod tests;

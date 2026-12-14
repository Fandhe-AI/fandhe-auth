//! 認可コードフローの PKCE の値の生成（仮称。TASK-730 2/8。`PLG-6`・`HOST-2`）。
//!
//! 役割: `code_verifier` を `Rng` から作り（[`generate_code_verifier`]）、S256 の `code_challenge` を計算する（[`code_challenge`]）。
//! 乱数が使えなければ何も作らず `Err`（fail-closed）。方式は S256 の 1 つだけで、選ぶ設定・feature・例外を置かない
//! （`PLG-43`・`DPOL-30`〜`DPOL-32`）。SHA-256 は自作せず `dpop` と同じ口で受ける（`DPOL-47`・`LIB-21`）。
//!
//! やらないこと: 認可の要求へ付ける（3/8）／`FlowState` への暗号化した保存と交換での利用（4/8・`TASK-793`）／
//! S256 非対応の IdP の拒否（`TASK-743`）。計算を本体と Plugin のどちらが持つかは未決（記録票 7 章の 1）で、
//! この関数は本体の部品の〔提案〕にとどまり、Plugin 側の計算（`TASK-739`）を置き換えない。
//! この module があることは `PLG-6` を満たしたことを意味しない（`ACPT-7`・`CG-2`）。

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until the begin and exchange steps wire it (#5458, #5459, TASK-793); only tests call these yet"
    )
)]

use core::fmt;

use fandhe_auth_secret::SecretString;

use super::random_hex;
use crate::dpop::base64url;
use crate::dpop::thumbprint::Sha256Port;
use crate::ports::{Rng, RngError};

/// `code_verifier` の乱数の量（バイト）。仮の値で、人が決める未決（記録票 7 章の 4）。
/// 16 進で 2 倍の長さになり、RFC 7636 の 43〜128 文字と、128 ビット以上の下限に収まることだけを縛る。
pub(crate) const CODE_VERIFIER_ENTROPY_BYTES: usize = 32;
const _: () =
    assert!(CODE_VERIFIER_ENTROPY_BYTES * 2 >= 43 && CODE_VERIFIER_ENTROPY_BYTES * 2 <= 128);
const _: () = assert!(CODE_VERIFIER_ENTROPY_BYTES * 8 >= 128);

/// 生成した `code_verifier`。交換のとき Plugin に渡す直前だけ [`CodeVerifier::expose`] で取り出す（`SECR-16`）。
/// `Debug` は固定の文字列で、`Display`・`PartialEq`・`Default`・`Clone` は実装しない（`SECR-11`・`SECR-12`）。
pub(crate) struct CodeVerifier {
    value: SecretString,
}

impl CodeVerifier {
    /// 値を取り出す唯一の口。
    pub(crate) fn expose(&self) -> &str {
        self.value.expose()
    }
}

impl fmt::Debug for CodeVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CodeVerifier(<redacted>)")
    }
}

/// `Rng` から `code_verifier` を作る（`HOST-2`）。失敗したら何も作らず `Err`。
pub(crate) fn generate_code_verifier(rng: &dyn Rng) -> Result<CodeVerifier, RngError> {
    Ok(CodeVerifier {
        value: random_hex(rng, CODE_VERIFIER_ENTROPY_BYTES)?,
    })
}

/// `code_challenge_method`。S256 だけで、`plain` の列挙子を置かない（`PLG-6`・`PLG-43`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChallengeMethod {
    /// `BASE64URL(SHA-256(code_verifier))`。
    S256,
}

impl ChallengeMethod {
    /// 認可の要求に載せる値。
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::S256 => "S256",
        }
    }
}

/// S256 の `code_challenge`。公開して送る値で秘密値ではない。
#[derive(Debug, Clone)]
pub(crate) struct CodeChallenge {
    value: String,
}

impl CodeChallenge {
    /// パディングなしの base64url（43 文字）。
    pub(crate) fn as_str(&self) -> &str {
        &self.value
    }

    /// 方式。常に S256。
    pub(crate) const fn method(&self) -> ChallengeMethod {
        ChallengeMethod::S256
    }
}

/// `code_verifier` の ASCII のバイト列を口の SHA-256 にかけ、パディングなしの base64url にする。方式は S256 固定。
pub(crate) fn code_challenge(verifier: &CodeVerifier, digest: &dyn Sha256Port) -> CodeChallenge {
    CodeChallenge {
        value: base64url::encode(&digest.digest(verifier.expose().as_bytes())),
    }
}

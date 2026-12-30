//! 認可要求ごとの値（`state`・`nonce`・PKCE の `code_verifier`）の生成と `code_challenge`（`OCL-47`）。
//!
//! 乱数と SHA-256 は trait で受け、暗号の処理は自作しない（`DPOL-4`・`DPOL-47`）。値の量は仮の値。

use std::fmt::{self, Write as _};

use fandhe_auth_secret::SecretString;

use super::state_cookie::StateCookieName;
use crate::pending_port::PendingStartKey;

const STATE_BYTES: usize = 16;
const NONCE_BYTES: usize = 16;
const CODE_VERIFIER_BYTES: usize = 32;
/// Cookie の名前に使う `state` のダイジェストの先頭のバイト数（仮の値）。
const STATE_TAG_BYTES: usize = 9;
/// 上の値の base64url の文字数。
pub(super) const STATE_TAG_CHARS: usize = STATE_TAG_BYTES / 3 * 4;
const _: () = assert!(STATE_TAG_BYTES.is_multiple_of(3));
/// 保存の鍵のハッシュの入力の前に付ける用途の語（仮の値）。
/// ブラウザに出る Cookie の名前の値が、保存の鍵の一部にならないようにする。
const STATE_STORE_KEY_PURPOSE: &[u8] = b"fandhe-auth/client/state-store-key/v1";

// 128 ビット以上と、RFC 7636 の `code_verifier` の 43〜128 文字（16 進で 2 倍）。
const _: () = assert!(STATE_BYTES >= 16 && NONCE_BYTES >= 16 && CODE_VERIFIER_BYTES >= 16);
const _: () = assert!(CODE_VERIFIER_BYTES * 2 >= 43 && CODE_VERIFIER_BYTES * 2 <= 128);

/// 乱数の失敗。値は運ばない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RandomFailed;

/// 乱数の口。実装は暗号論的な乱数で `buf` 全体を埋め、できなければ失敗を返す（`HOST-2`）。
///
/// 実装の義務（型では保証できない）: 作った値を保持も記録もしない。
pub(crate) trait RandomSource: Send + Sync {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RandomFailed>;
}

/// SHA-256 の口。実装は既存の crate で計算する（`DPOL-4`）。
///
/// 実装の義務（型では保証できない）: 受けた値（`state`・`nonce`・`code_verifier`・アクセストークン）と
/// 計算した値を保持も記録もしない。
pub(crate) trait Sha256Port {
    fn digest(&self, input: &[u8]) -> [u8; 32];
}

/// `N` バイトの乱数を小文字の 16 進にする。
pub(super) fn random_hex<const N: usize>(
    random: &dyn RandomSource,
) -> Result<SecretString, RandomFailed> {
    let mut bytes = [0u8; N];
    random.fill(&mut bytes)?;
    let mut hex = String::with_capacity(N * 2);
    for b in bytes {
        write!(hex, "{b:02x}").map_err(|_| RandomFailed)?;
    }
    Ok(SecretString::new(hex))
}

/// 長さと SHA-256 が一致した後で値を比べる。値の直接の比較に進むのはダイジェストが一致したときだけで、
/// 結果の正しさは `sha256` の実装に頼らない。定数時間比較は自作せず（`DPOL-47`）、時間差は測っていない。
pub(super) fn digest_eq(
    expected: &SecretString,
    presented: &SecretString,
    sha256: &dyn Sha256Port,
) -> bool {
    let (expected, presented) = (expected.expose(), presented.expose());
    expected.len() == presented.len()
        && sha256.digest(expected.as_bytes()) == sha256.digest(presented.as_bytes())
        && expected == presented
}

pub(crate) struct RequestState(SecretString);

impl RequestState {
    /// 復号した値から作る。形が違えば作らない。
    pub(super) fn from_opened(value: &str) -> Option<Self> {
        opened_hex::<STATE_BYTES>(value).map(Self)
    }

    pub(super) fn generate(random: &dyn RandomSource) -> Result<Self, RandomFailed> {
        random_hex::<STATE_BYTES>(random).map(Self)
    }

    /// 提示された値がこの要求の値と同じか。
    pub(super) fn matches(&self, presented: &SecretString, sha256: &dyn Sha256Port) -> bool {
        digest_eq(&self.0, presented, sha256)
    }

    /// この要求に結び付ける Cookie の名前。
    pub(super) fn cookie_name(&self, sha256: &dyn Sha256Port) -> StateCookieName {
        StateCookieName::derive(&self.0, sha256)
    }

    /// この要求の開始した値を保存する鍵。
    pub(super) fn store_key(&self, sha256: &dyn Sha256Port) -> PendingStartKey {
        PendingStartKey::derive(&self.0, sha256)
    }

    pub(super) fn expose(&self) -> &str {
        self.0.expose()
    }
}

impl fmt::Debug for RequestState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RequestState(<redacted>)")
    }
}

pub(crate) struct Nonce(SecretString);

impl Nonce {
    /// 復号した値から作る。形が違えば作らない。
    pub(super) fn from_opened(value: &str) -> Option<Self> {
        opened_hex::<NONCE_BYTES>(value).map(Self)
    }

    pub(super) fn generate(random: &dyn RandomSource) -> Result<Self, RandomFailed> {
        random_hex::<NONCE_BYTES>(random).map(Self)
    }

    /// 提示された値がこの要求の値と同じか。
    pub(super) fn matches(&self, presented: &SecretString, sha256: &dyn Sha256Port) -> bool {
        digest_eq(&self.0, presented, sha256)
    }

    pub(super) fn expose(&self) -> &str {
        self.0.expose()
    }
}

impl fmt::Debug for Nonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Nonce(<redacted>)")
    }
}

pub(crate) struct CodeVerifier(SecretString);

impl CodeVerifier {
    /// 復号した値から作る。形が違えば作らない。
    pub(super) fn from_opened(value: &str) -> Option<Self> {
        opened_hex::<CODE_VERIFIER_BYTES>(value).map(Self)
    }

    pub(super) fn generate(random: &dyn RandomSource) -> Result<Self, RandomFailed> {
        random_hex::<CODE_VERIFIER_BYTES>(random).map(Self)
    }

    pub(super) fn expose(&self) -> &str {
        self.0.expose()
    }
}

impl fmt::Debug for CodeVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CodeVerifier(<redacted>)")
    }
}

/// `S256` の `code_challenge`（RFC 7636 の 4.2）。
pub(super) fn code_challenge(verifier: &CodeVerifier, sha256: &dyn Sha256Port) -> String {
    base64url(&sha256.digest(verifier.expose().as_bytes()))
}

/// 復号した値の形の確かめ。生成する形（`N` バイトの小文字の 16 進）だけを通す。
pub(super) fn opened_hex<const N: usize>(value: &str) -> Option<SecretString> {
    let well_formed = value.len() == N * 2
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    well_formed.then(|| SecretString::new(value))
}

/// `state` から導く保存の鍵。SHA-256 の全体で、`state` そのものは含まない。
pub(super) fn state_store_key(value: &SecretString, sha256: &dyn Sha256Port) -> SecretString {
    let input = [STATE_STORE_KEY_PURPOSE, value.expose().as_bytes()].concat();
    SecretString::new(base64url(&sha256.digest(&input)))
}

/// `state` から導く、Cookie の名前に付ける短い値。`state` そのものは含まない。
pub(super) fn state_tag(value: &SecretString, sha256: &dyn Sha256Port) -> String {
    base64url(&sha256.digest(value.expose().as_bytes())[..STATE_TAG_BYTES])
}

/// ID トークンの `at_hash` の期待値。SHA-256 の左半分で、許可する署名方式はどちらも SHA-256 を使う。
/// 結果の正しさは `sha256` の実装に頼る。
pub(super) fn at_hash(access_token: &SecretString, sha256: &dyn Sha256Port) -> String {
    base64url(&sha256.digest(access_token.expose().as_bytes())[..16])
}

/// パディングなし・URL safe の符号化。写しの元は core の `dpop::base64url::encode`
/// （client は core に依存できない。`LIB-16`）。復号は置かない（`TASK-685`）。
pub(super) fn base64url(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(data.len() / 3 * 4 + 3);
    for chunk in data.chunks(3) {
        let n = chunk.iter().fold(0u32, |a, b| (a << 8) | u32::from(*b)) << (8 * (3 - chunk.len()));
        for k in 0..=chunk.len() {
            let idx = usize::try_from((n >> (18 - 6 * k)) & 63).unwrap_or(0);
            out.push(char::from(ALPHABET[idx]));
        }
    }
    out
}

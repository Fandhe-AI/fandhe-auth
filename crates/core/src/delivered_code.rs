//! メール・SMS で届ける認証コードの生成部（TASK-764 1/10）。
//!
//! 根拠は `AMTH-8`・`LIFE-63`・`HOST-2`・`HOST-17`・`SECR-34`・`D-2026-12-19-5` の (3)(b)(c)。
//! ログイン用のコードと復旧の確認コード（`LIFE-63`）で共通の生成部で、乱数は [`Rng`] からだけ得る。
//! 保存の形（TASK-764 2/10）は [`DeliveredCode::digest_for_storage`] が作る HMAC-SHA-256 のダイジェストで、平文を残さない
//! （`AMTH-9`・`AUDB-76`・`SECR-34`・`SECR-9`。HMAC は `low_entropy_hmac` の型と口を使い、鍵は口の実装の中だけ。`D-2026-12-19-6` の (3)(a)）。
//! 提出されたコードとの照合・期限・一度だけの消費・計数はこの段では作らない（後の段で扱う）。これがあっても `AMTH-8`・`AMTH-9` を満たしたことにはならない（`ACPT-7`）。
//! 名前・置き場は仮称で、人の確認待ち。長さは 6〜10 桁（上限は `D-2026-12-31-3` の (3)(n)）。

use std::fmt;

use fandhe_auth_secret::SecretString;

use crate::auth_config::AuthConfig;
use crate::low_entropy_hmac::{
    LowEntropyHmac, LowEntropyHmacError, LowEntropyKind, LowEntropyMacPort,
};
use crate::ports::{Rng, RngError};

/// 長さの下限（`AMTH-8` の 2026-12-19 の追記。`D-2026-12-19-5` の (3)(c)）。
const MIN_LENGTH: u8 = 6;

/// 長さの上限（`D-2026-12-31-3` の (3)(n)）。
const MAX_LENGTH: u8 = 10;

/// 文字集合として受ける唯一の指定（ASCII の数字を正規の順に並べたもの）。
const DIGITS: &str = "0123456789";

/// 1 バイトを採る上限。`256 - 256 % 10`。これ以上は捨てて、剰余の偏りを除く。
const REJECT_LIMIT: u8 = 250;

/// 1 回に `Rng` から取るバイト数。
const CHUNK: usize = 32;

/// 検査を通ったコードの形。作れるのは [`CodeFormat::from_config`] だけ。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CodeFormat {
    length: u8,
}

/// 設定の検査の拒否（`AMTH-8`）。設定値は文言に含めない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CodeFormatError {
    /// 長さが 6 未満。
    TooShort,
    /// 長さが 10 を超える。
    TooLong,
    /// 数字以外の文字集合（並べ替え・欠け・重複・空白を含む）。
    UnsupportedAlphabet,
}

impl fmt::Display for CodeFormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooShort => "invalid delivered_code_length: too short",
            Self::TooLong => "invalid delivered_code_length: too long",
            Self::UnsupportedAlphabet => "invalid delivered_code_alphabet: unsupported",
        })
    }
}

impl std::error::Error for CodeFormatError {}

impl CodeFormat {
    /// 設定から形を作る。6〜10 の外の長さと、`0123456789` と完全に一致しない文字集合は拒否する。
    /// 並べ替えも拒否するのは安全側に倒した案で、spec は数字以外の拒否までしか言わない。
    ///
    /// # Errors
    ///
    /// 長さまたは文字集合が条件を満たさないとき [`CodeFormatError`]。
    pub(crate) fn from_config(config: &AuthConfig) -> Result<Self, CodeFormatError> {
        let length = config.delivered_code_length();
        if length < MIN_LENGTH {
            return Err(CodeFormatError::TooShort);
        }
        if length > MAX_LENGTH {
            return Err(CodeFormatError::TooLong);
        }
        if config.delivered_code_alphabet() != DIGITS {
            return Err(CodeFormatError::UnsupportedAlphabet);
        }
        Ok(Self { length })
    }
}

/// 生成の失敗。値は含めず、途中までのコードも返さない（`HOST-2`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GenerateCodeError {
    /// `Rng` の失敗。
    Random(RngError),
    /// 採れるバイトが埋め直しの上限までに足りなかった。
    Exhausted,
}

impl fmt::Display for GenerateCodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Random(_) => "code generation failed: randomness unavailable",
            Self::Exhausted => "code generation failed: exhausted",
        })
    }
}

impl std::error::Error for GenerateCodeError {}

/// 届けるコード。比較・複製・`Display`・直列化を持たない（`SECR-11`）。
pub(crate) struct DeliveredCode {
    value: SecretString,
}

// SECR-13・SECR-30: 値を出さない固定の文字列。
impl fmt::Debug for DeliveredCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DeliveredCode(..)")
    }
}

impl DeliveredCode {
    /// HMAC と配送へ渡す直前にだけ使う（`SECR-16`）。ログ・誤り・記録に渡さない。
    pub(crate) fn expose(&self) -> &str {
        self.value.expose()
    }
}

/// 保存するコードの用途。用途ごとに HMAC の用途の語が違い、別の用途の照合では一致しない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DeliveredCodePurpose {
    /// ログイン用（`AMTH-8`）。
    Login,
    /// 復旧の確認コード（`LIFE-63`）。
    RecoveryConfirmation,
}

impl DeliveredCodePurpose {
    fn kind(self) -> LowEntropyKind {
        match self {
            Self::Login => LowEntropyKind::DeliveredLoginCode,
            Self::RecoveryConfirmation => LowEntropyKind::RecoveryConfirmationCode,
        }
    }
}

/// 保存の失敗。値も原因も運ばない。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum StoreCodeError {
    /// 入力が不正。
    InvalidInput,
    /// 口が失敗した。平文・鍵なしのハッシュでは代替しない。
    Unavailable,
}

impl fmt::Debug for StoreCodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidInput => "StoreCodeError::InvalidInput",
            Self::Unavailable => "StoreCodeError::Unavailable",
        })
    }
}

impl fmt::Display for StoreCodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidInput => "code storage failed: invalid input",
            Self::Unavailable => "code storage failed: unavailable",
        })
    }
}

impl std::error::Error for StoreCodeError {}

/// コードの保存の形（HMAC-SHA-256 の 32 バイト）。平文の欄を持たない。
///
/// `Clone`・`PartialEq`・`Hash`・`Display`・直列化を持たず、`Debug` は固定の文字列（`SECR-11`）。
/// 6 桁のコードでは別の記録の間でダイジェストが同じになるのが普通なので、検索の鍵にも一意の鍵にもしない。
/// 別の手段（要求の ID など。後の段）で引いた記録とだけ比べる。照合の関数はこの段に無い。
pub(crate) struct StoredCodeDigest {
    hmac: LowEntropyHmac,
    purpose: DeliveredCodePurpose,
}

impl StoredCodeDigest {
    pub(crate) fn purpose(&self) -> DeliveredCodePurpose {
        self.purpose
    }

    /// 保存の列に入れる 32 バイト。
    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        self.hmac.as_bytes()
    }
}

impl fmt::Debug for StoredCodeDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StoredCodeDigest(..)")
    }
}

impl DeliveredCode {
    /// 平文を残さない保存の形を作る。値は複製せず `LowEntropyHmac::of` へ渡す（`SECR-15`・`SECR-30`）。
    ///
    /// # Errors
    ///
    /// 入力が不正なら [`StoreCodeError::InvalidInput`]、口の失敗なら [`StoreCodeError::Unavailable`]。
    pub(crate) fn digest_for_storage(
        &self,
        purpose: DeliveredCodePurpose,
        port: &dyn LowEntropyMacPort,
    ) -> Result<StoredCodeDigest, StoreCodeError> {
        let hmac = LowEntropyHmac::of(purpose.kind(), &self.value, port).map_err(|e| match e {
            LowEntropyHmacError::InvalidInput => StoreCodeError::InvalidInput,
            LowEntropyHmacError::Unavailable => StoreCodeError::Unavailable,
        })?;
        Ok(StoredCodeDigest { hmac, purpose })
    }
}

/// `format` の長さの数字のコードを `rng` から作る（`AMTH-8`・`HOST-2`）。
///
/// 棄却法で 10 通りを等確率にする。`Rng` の失敗・埋め直しの上限は値を作らずに `Err`。
/// 消去は `SecretString` の共有実装に任せ、独自の処理を置かない（`SECR-22`）。
/// 作業用の `buf` と失敗時の途中の `out` は消去しない（`zeroize` の採否は未定で、最善努力の範囲外）。
///
/// # Errors
///
/// [`GenerateCodeError::Random`]（`rng` の失敗）または [`GenerateCodeError::Exhausted`]。
pub(crate) fn generate_code(
    format: &CodeFormat,
    rng: &dyn Rng,
) -> Result<DeliveredCode, GenerateCodeError> {
    let length = usize::from(format.length);
    // 埋め直しの上限。要件の値ではなく、固定値を返す Rng で無限に回らないための実装の定数。
    let max_refills = length.div_ceil(CHUNK) + 4;
    let mut out = String::with_capacity(length);
    let mut buf = [0u8; CHUNK];
    for _ in 0..max_refills {
        rng.fill(&mut buf).map_err(GenerateCodeError::Random)?;
        for &b in &buf {
            if b < REJECT_LIMIT {
                out.push(char::from(b'0' + b % 10));
                if out.len() == length {
                    return Ok(DeliveredCode {
                        value: SecretString::new(out),
                    });
                }
            }
        }
    }
    Err(GenerateCodeError::Exhausted)
}

#[cfg(test)]
mod generate_tests;
#[cfg(test)]
mod store_tests;

//! デバイス認可のユーザーコードの文字集合・生成・入力の正規化（`DGRT-5`・`DGRT-17`・`DGRT-18`。TASK-413）。
//!
//! 名前・置き場は仮称で人の確認待ち（ACPT-7・`LIB-15`）。乱数は [`Rng`] からだけ得る。
//! 重複の防止・保存の形・照会は持たない。`DGRT-17`・`DGRT-18` は検討中。

use std::fmt;

use fandhe_auth_secret::SecretString;

use crate::ports::{Rng, RngError};

/// 母音と `Y` を除いた英大文字 20 文字。
pub(crate) const USER_CODE_ALPHABET: [u8; 20] = *b"BCDFGHJKLMNPQRSTVWXZ";

/// `c` が集合の 1 文字なら `true`。大文字小文字や区切りは吸収しない。
#[must_use]
pub(crate) fn is_user_code_char(c: char) -> bool {
    // `as u8` は非 ASCII を切り詰めて集合内に化けさせるため使わない。
    u8::try_from(c).is_ok_and(|b| USER_CODE_ALPHABET.contains(&b))
}

/// コードの文字数（区切りを除く）。設定では変えられない。
const CODE_LEN: usize = 8;

/// この文字数の後に `-` を入れる。
const GROUP_LEN: usize = 4;

/// 入力欄の最大の長さ（文字）。組込み先の入力欄もこの値を使う（`DGRT-18`）。
pub(crate) const USER_CODE_INPUT_MAX_LEN: usize = 32;

/// 1 バイトを採る上限。これ以上は捨てて、剰余の偏りを除く。
const REJECT_LIMIT: u8 = 240;
const _: () = assert!(REJECT_LIMIT as usize == 256 - 256 % USER_CODE_ALPHABET.len());

/// 1 回に `Rng` から取るバイト数。
const CHUNK: usize = 32;

/// `Rng` を呼ぶ回数の上限。要件の値ではなく、固定値を返す `Rng` で無限に回らないための定数。
const MAX_FILLS: usize = 4;

/// 1 バイトを 1 文字にする。偏りを避けるため、上限以上のバイトは `None`。
fn symbol(b: u8) -> Option<u8> {
    (b < REJECT_LIMIT).then(|| USER_CODE_ALPHABET[usize::from(b) % USER_CODE_ALPHABET.len()])
}

/// 表示形を組む。`taken` は `out` に入れた文字数（区切りを除く）。
fn push_symbol(out: &mut String, taken: usize, symbol: char) {
    if taken == GROUP_LEN {
        out.push('-');
    }
    out.push(symbol);
}

/// 表示形（4 文字・`-`・4 文字）のユーザーコード。比較・複製・`Display`・直列化を持たない（`SECR-11`）。
/// 生成と入力の正規化は同じ内部の形を作る。形は仮置きで、保存（`TASK-508`）で揃える。
pub(crate) struct UserCode {
    value: SecretString,
}

impl UserCode {
    /// 表示と HMAC へ渡す直前にだけ `expose` する（`SECR-16`）。ログ・誤り・記録に渡さない。
    pub(crate) fn as_secret(&self) -> &SecretString {
        &self.value
    }

    /// 入力の表記の揺れを、生成と同じ表示形に揃える（`DGRT-18`）。
    ///
    /// 大文字小文字・`-`・前後の ASCII 空白を無視する。呼び出し側は、拒否を照会の不一致・期限切れと
    /// 見分けられない 404 にし（`DGRT-35`）、失敗の計数から外さない（`DGRT-16`）。
    ///
    /// # Errors
    ///
    /// 上限を超える長さ・集合外の文字・8 文字でない入力は [`UserCodeRejected`]。
    pub(crate) fn normalize(input: &SecretString) -> Result<Self, UserCodeRejected> {
        let raw = input.expose();
        // 受理しうる入力は ASCII だけなので、バイト長で見ても受理の結果は変わらない。
        if raw.len() > USER_CODE_INPUT_MAX_LEN {
            return Err(UserCodeRejected);
        }
        // Unicode の大文字化・空白除去は、集合外の文字を集合内に化けさせうるので使わない。
        let symbols = raw
            .trim_matches(|c: char| c.is_ascii_whitespace())
            .chars()
            .filter(|&c| c != '-')
            .map(|c| c.to_ascii_uppercase());
        // 拒否の経路に平文の写しを残さないため、検査してから組み立てる。
        if symbols.clone().count() != CODE_LEN || !symbols.clone().all(is_user_code_char) {
            return Err(UserCodeRejected);
        }
        let mut out = String::with_capacity(CODE_LEN + 1);
        for (taken, c) in symbols.enumerate() {
            push_symbol(&mut out, taken, c);
        }
        Ok(Self {
            value: SecretString::new(out),
        })
    }
}

/// 入力したコードの通常の拒否。理由・入力の値・長さを持たない（`DGRT-18`・`SECR-11`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UserCodeRejected;

impl UserCodeRejected {
    /// 応答の HTTP ステータス。
    pub(crate) const fn status(self) -> u16 {
        404
    }
}

impl fmt::Display for UserCodeRejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("user code rejected")
    }
}

impl std::error::Error for UserCodeRejected {}

// SECR-11・SECR-30: 値を出さない固定の文字列。
impl fmt::Debug for UserCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UserCode(..)")
    }
}

/// 生成の失敗。値は含めない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GenerateUserCodeError {
    /// `Rng` の失敗。
    Random(RngError),
    /// 採れるバイトが `Rng` を呼ぶ回数の上限までに足りなかった。
    Exhausted,
}

impl fmt::Display for GenerateUserCodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Random(_) => "user code generation failed: randomness unavailable",
            Self::Exhausted => "user code generation failed: exhausted",
        })
    }
}

impl std::error::Error for GenerateUserCodeError {}

/// 集合から 8 文字を一様に選び、表示形にする（`DGRT-5`）。重複の検査はしない。
///
/// # Errors
///
/// `rng` の失敗は `Random`、採れるバイトが足りなければ `Exhausted`。途中の値は返さない（`HOST-2`）。
pub(crate) fn generate_user_code(rng: &dyn Rng) -> Result<UserCode, GenerateUserCodeError> {
    let mut out = String::with_capacity(CODE_LEN + 1);
    let mut taken = 0;
    let mut buf = [0u8; CHUNK];
    for _ in 0..MAX_FILLS {
        rng.fill(&mut buf).map_err(GenerateUserCodeError::Random)?;
        for c in buf.iter().copied().filter_map(symbol) {
            push_symbol(&mut out, taken, char::from(c));
            taken += 1;
            if taken == CODE_LEN {
                return Ok(UserCode {
                    value: SecretString::new(out),
                });
            }
        }
    }
    Err(GenerateUserCodeError::Exhausted)
}

#[cfg(test)]
mod normalize_tests;
#[cfg(test)]
mod tests;

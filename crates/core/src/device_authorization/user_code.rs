//! デバイス認可のユーザーコードの文字集合と生成（`DGRT-5`・`DGRT-17`。TASK-413 2/6）。
//!
//! 名前・置き場は仮称で人の確認待ち（ACPT-7・`LIB-15`）。乱数は [`Rng`] からだけ得る。
//! 入力の正規化・重複の防止・保存の形は持たない。`DGRT-17` の集合と桁数は検討中。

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

/// 表示形（4 文字・`-`・4 文字）のユーザーコード。比較・複製・`Display`・直列化を持たない（`SECR-11`）。
/// 内部の形は仮置きで、正規化（#1297）と保存（`TASK-508`）で揃える。
pub(crate) struct UserCode {
    value: SecretString,
}

impl UserCode {
    /// 表示と HMAC へ渡す直前にだけ `expose` する（`SECR-16`）。ログ・誤り・記録に渡さない。
    pub(crate) fn as_secret(&self) -> &SecretString {
        &self.value
    }
}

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
            if taken == GROUP_LEN {
                out.push('-');
            }
            out.push(char::from(c));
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
mod tests;

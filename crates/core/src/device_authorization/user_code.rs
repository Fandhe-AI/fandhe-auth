//! デバイス認可のユーザーコードの文字集合（`DGRT-5`・`DGRT-17`。TASK-413 1/6）。
//!
//! 名前・置き場は仮称で人の確認待ち（ACPT-7・`LIB-15`）。
//! 生成・桁数・区切り・入力の正規化は持たない。`DGRT-17` の集合と桁数は検討中。

/// 母音と `Y` を除いた英大文字 20 文字。
pub(crate) const USER_CODE_ALPHABET: [u8; 20] = *b"BCDFGHJKLMNPQRSTVWXZ";

/// `c` が集合の 1 文字なら `true`。大文字小文字や区切りは吸収しない。
#[must_use]
pub(crate) fn is_user_code_char(c: char) -> bool {
    // `as u8` は非 ASCII を切り詰めて集合内に化けさせるため使わない。
    u8::try_from(c).is_ok_and(|b| USER_CODE_ALPHABET.contains(&b))
}

#[cfg(test)]
mod tests;

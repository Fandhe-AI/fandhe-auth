//! `sub` の形式条件の検査（TASK-330 3/8。#473。`CLM-4`）。
//!
//! 存在する・空でない・ASCII のみ・上限以下の 4 つを、任意の `sub` 文字列に当てる（保存した値にも使う。`D-2026-10-23-5`）。
//! 上限は自社 RP の受理条件で、正本は自社 RP が持つ。本体は値も既定値も持たず、呼び出し側から受ける（`A-2026-10-15-7`）。
//! 違反の種別は値・長さ・上限を運ばない（`SECR-23`・`AGCR-27`）。
//! 範囲外: base64url の文字種と 64 文字の上限（`CLM-9`・TASK-331）・発行の経路への結線。
//! この部品があっても `CLM-4` を満たしたことにはならない（ACPT-7）。置き場と名前は仮称で、人の確認待ち（`LIB-15`）。

use core::fmt;
use core::num::NonZeroUsize;

/// `sub` の長さの上限（文字数）。0 は作れない。既定値は置かない。
///
/// ASCII を確かめた後に比べるので、文字数とバイト数は一致する。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct SubLengthLimit(NonZeroUsize);

impl SubLengthLimit {
    /// 上限を作る。0 は全件拒否になる設定の誤りとして `None`。
    pub(crate) fn new(max_chars: usize) -> Option<Self> {
        NonZeroUsize::new(max_chars).map(Self)
    }

    /// 上限の値。
    pub(crate) fn get(self) -> usize {
        self.0.get()
    }
}

impl fmt::Debug for SubLengthLimit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SubLengthLimit(..)")
    }
}

/// 形式条件の違反の種別。値を運ばない。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SubFormatViolation {
    /// `sub` が無い。
    Absent,
    /// 空。
    Empty,
    /// ASCII 以外を含む。
    NonAscii,
    /// 上限を超える。
    TooLong,
}

impl fmt::Debug for SubFormatViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Absent => f.write_str("SubFormatViolation::Absent"),
            Self::Empty => f.write_str("SubFormatViolation::Empty"),
            Self::NonAscii => f.write_str("SubFormatViolation::NonAscii"),
            Self::TooLong => f.write_str("SubFormatViolation::TooLong"),
        }
    }
}

/// `sub` の形式条件を検査する。存在 → 空 → ASCII → 長さの順で、最初の違反を返す。上限と同じ長さは受理する。
pub(crate) fn check_sub_format(
    sub: Option<&str>,
    limit: SubLengthLimit,
) -> Result<(), SubFormatViolation> {
    let sub = sub.ok_or(SubFormatViolation::Absent)?;
    if sub.is_empty() {
        return Err(SubFormatViolation::Empty);
    }
    if !sub.is_ascii() {
        return Err(SubFormatViolation::NonAscii);
    }
    if sub.len() > limit.get() {
        return Err(SubFormatViolation::TooLong);
    }
    Ok(())
}

#[cfg(test)]
mod tests;

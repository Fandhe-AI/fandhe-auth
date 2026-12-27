//! 表示名 `client_name` の検査（`OCL-63`。TASK-296 の #6292）。
//!
//! 長さは Unicode のスカラー値で 1〜64、拒否する符号位置を含まず、前後に White_Space が無く、NFC であること
//! （`D-2026-12-01-1`・`D-2026-12-11-1` の (3)(問5)・`D-2026-12-11-3` の (3)(表8)・`D-2026-12-18-6` の (3)(b)）。
//! 値は削らず書き換えない。検査を外す設定は置かない。HTML へ出す前のエスケープ（`UISF-2`）の代わりにならない。
//! `load::load_registrations` が必ず呼ぶ。

use std::fmt;

use super::ClientRegistration;
use crate::unicode_text::{has_surrounding_white_space, is_nfc, is_rejected_code_point};

pub(super) const ITEM: &str = "client_name";
const MAX_CHARS: usize = 64;

/// 拒否の理由。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RejectionReason {
    /// 長さが 1〜64（スカラー値）の外。
    Length,
    /// 拒否する符号位置を含む。
    RejectedCodePoint,
    /// 先頭か末尾に White_Space がある。
    SurroundingWhiteSpace,
    /// NFC でない。
    NotNfc,
}

/// 項目名つきの拒否。値・長さ・該当した文字は持たない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RegistrationRejected {
    item: &'static str,
    reason: RejectionReason,
}

impl RegistrationRejected {
    /// 拒否した項目名。
    pub(crate) fn item(&self) -> &'static str {
        self.item
    }
    /// 拒否の理由。
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "no production caller until an entry point that consumes registrations is published"
        )
    )]
    pub(crate) fn reason(&self) -> RejectionReason {
        self.reason
    }
}

impl fmt::Display for RegistrationRejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let why = match self.reason {
            RejectionReason::Length => "length must be 1 to 64 characters",
            RejectionReason::RejectedCodePoint => "contains a rejected code point",
            RejectionReason::SurroundingWhiteSpace => "has leading or trailing white space",
            RejectionReason::NotNfc => "is not in NFC",
        };
        write!(f, "{}: {why}", self.item)
    }
}

impl std::error::Error for RegistrationRejected {}

/// 表示名を検査する。順序は長さ・拒否する符号位置・前後の空白・NFC で、重い計算の前に長さを 64 文字に限る。
pub(crate) fn check_client_name(
    registration: &ClientRegistration,
) -> Result<(), RegistrationRejected> {
    let s = registration.client_name().as_str();
    let reject = |reason| Err(RegistrationRejected { item: ITEM, reason });
    // 65 文字目までで数えるのを止める。
    let count = s.chars().take(MAX_CHARS + 1).count();
    if !(1..=MAX_CHARS).contains(&count) {
        return reject(RejectionReason::Length);
    }
    if s.chars().any(is_rejected_code_point) {
        return reject(RejectionReason::RejectedCodePoint);
    }
    if has_surrounding_white_space(s) {
        return reject(RejectionReason::SurroundingWhiteSpace);
    }
    if !is_nfc(s) {
        return reject(RejectionReason::NotNfc);
    }
    Ok(())
}

#[cfg(test)]
mod tests;

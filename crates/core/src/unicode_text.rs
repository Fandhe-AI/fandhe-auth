//! 表示名などの文字列の検査に使う Unicode の判定（`OCL-63`。TASK-296）。crate 内にとどめる。
//!
//! 版は 18.0.0 に固定し（`tables::UNICODE_VERSION`）、表は `scripts/gen-unicode-tables.sh` の生成物（`D-2026-12-18-6` の (3)(b)）。
//! Rust の標準ライブラリの判定は版が Rust に連動するので使わない。
//! 拒否する符号位置の判定は [`is_rejected_code_point`] の 1 つだけに置く。TODO(#3871): `DGRT-33` の (イ) も同じ関数を使う。

mod nfc;
mod tables;
#[cfg(test)]
mod tests;

fn in_ranges(ranges: &[(u32, u32)], c: char) -> bool {
    let cp = u32::from(c);
    ranges
        .binary_search_by(|&(lo, hi)| {
            if hi < cp {
                std::cmp::Ordering::Less
            } else if lo > cp {
                std::cmp::Ordering::Greater
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

/// 拒否する符号位置か（Cc・Cf・Zl・Zp と Default_Ignorable_Code_Point の和集合。その外には足さない）。
pub(crate) fn is_rejected_code_point(c: char) -> bool {
    in_ranges(tables::REJECTED, c)
}

/// White_Space の符号位置か。
fn is_white_space(c: char) -> bool {
    in_ranges(tables::WHITE_SPACE, c)
}

/// 先頭か末尾に White_Space があるか（空の文字列は `false`）。
pub(crate) fn has_surrounding_white_space(s: &str) -> bool {
    s.chars().next().is_some_and(is_white_space)
        || s.chars().next_back().is_some_and(is_white_space)
}

/// NFC の値か（書き換えず、判定だけ行う）。
pub(crate) fn is_nfc(s: &str) -> bool {
    nfc::is_nfc(s)
}

//! ユーザーコードの文字集合の試験（`DGRT-5`・`DGRT-17`）。生成したコードの検査は含まない。

use super::{USER_CODE_ALPHABET, is_user_code_char};

// DGRT-17: A〜Z から母音と Y を除いた並び。
#[test]
fn alphabet_is_uppercase_letters_without_vowels_and_y() {
    let expected: Vec<u8> = (b'A'..=b'Z').filter(|b| !b"AEIOUY".contains(b)).collect();
    assert_eq!(USER_CODE_ALPHABET.as_slice(), expected.as_slice());
}

// DGRT-17: 重複があると 1 文字あたりの選択肢が減る。
#[test]
fn alphabet_has_no_duplicates() {
    let unique: std::collections::BTreeSet<u8> = USER_CODE_ALPHABET.iter().copied().collect();
    assert_eq!(unique.len(), USER_CODE_ALPHABET.len());
}

// DGRT-5: 全ての char のうち、受け付けるのは集合の文字だけ。
#[test]
fn only_alphabet_chars_are_accepted_over_all_chars() {
    let accepted: Vec<char> = ('\0'..=char::MAX)
        .filter(|c| is_user_code_char(*c))
        .collect();
    let expected: Vec<char> = USER_CODE_ALPHABET.iter().copied().map(char::from).collect();
    assert_eq!(accepted, expected);
}

// DGRT-5: 紛らわしい入力の代表例。`\u{FF22}` は全角の B、`\u{0142}` は下位バイトが B。
#[test]
fn representative_chars_outside_the_alphabet_are_rejected() {
    for c in [
        'A', 'E', 'I', 'O', 'U', 'Y', 'b', 'z', '0', '1', '-', ' ', '\u{FF22}', '\u{0142}',
    ] {
        assert!(!is_user_code_char(c), "accepted U+{:04X}", u32::from(c));
    }
}

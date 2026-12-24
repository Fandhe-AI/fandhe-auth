//! ユーザーコードの入力の正規化の試験（`DGRT-18`）。
//! 失敗の表示にはケースの番号だけを出し、コードの値は出さない（`SECR-11`）。

use std::error::Error as _;

use fandhe_auth_secret::SecretString;
use ring::rand::{SecureRandom, SystemRandom};

use super::{
    USER_CODE_ALPHABET, USER_CODE_INPUT_MAX_LEN, UserCode, UserCodeRejected, generate_user_code,
};
use crate::ports::{Rng, RngError};

struct SystemRng(SystemRandom);

impl Rng for SystemRng {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        self.0.fill(buf).map_err(|_| RngError::Unavailable)
    }
}

/// 集合の先頭から `len` 文字（固定のコード文字列を持たないため）。
fn symbols(len: usize) -> String {
    USER_CODE_ALPHABET
        .iter()
        .cycle()
        .take(len)
        .map(|&b| char::from(b))
        .collect()
}

/// 8 文字を表示形にする。
fn display_form(plain: &str) -> String {
    format!("{}-{}", &plain[..4], &plain[4..])
}

fn normalize(input: &str) -> Result<UserCode, UserCodeRejected> {
    UserCode::normalize(&SecretString::new(input.to_owned()))
}

fn assert_accepts(case: usize, input: &str, expected: &str) {
    let ok = normalize(input).is_ok_and(|c| c.as_secret().expose() == expected);
    assert!(ok, "case {case}");
}

fn assert_rejects(case: usize, input: &str) {
    assert!(normalize(input).is_err(), "case {case}");
}

// DGRT-18: 大文字小文字・区切りの `-`・前後の空白を無視し、同じ値になる。
#[test]
fn notation_variants_normalize_to_the_display_form() {
    let plain = symbols(8);
    let lower = plain.to_ascii_lowercase();
    let display = display_form(&plain);
    let mixed: String = plain
        .chars()
        .enumerate()
        .map(|(i, c)| {
            if i % 2 == 0 {
                c.to_ascii_lowercase()
            } else {
                c
            }
        })
        .collect();
    let inputs = [
        display.clone(),
        plain.clone(),
        lower.clone(),
        mixed,
        format!(" {display}"),
        format!("{display} "),
        format!("\t{plain}\r\n"),
        format!("  {}  ", display_form(&lower)),
        format!("-{plain}"),
        format!("{plain}-"),
        format!("--{}--{}--", &plain[..2], &plain[2..]),
    ];
    for (case, input) in inputs.iter().enumerate() {
        assert_accepts(case, input, &display);
    }
}

// DGRT-5・DGRT-18: 生成した値は、表記を崩して入力しても同じ値に戻る。
#[test]
fn generated_codes_round_trip() {
    let rng = SystemRng(SystemRandom::new());
    for case in 0..1_000 {
        let code = generate_user_code(&rng).expect("generate");
        let value = code.as_secret().expose();
        let typed = format!(" {} ", value.replace('-', "").to_ascii_lowercase());
        assert_accepts(case, value, value);
        assert_accepts(case, &typed, value);
        let again = normalize(&typed)
            .and_then(|once| UserCode::normalize(once.as_secret()))
            .is_ok_and(|c| c.as_secret().expose() == value);
        assert!(again, "case {case}");
    }
}

// DGRT-18: 1 文字を全ての `char` に差し替えても、受理は集合の文字とその小文字だけ。
#[test]
fn only_the_set_and_its_lowercase_are_accepted_per_position() {
    let expected: Vec<char> = {
        let mut v: Vec<char> = USER_CODE_ALPHABET
            .iter()
            .flat_map(|&b| [char::from(b), char::from(b.to_ascii_lowercase())])
            .collect();
        v.sort_unstable();
        v
    };
    let rest = symbols(7);
    for position in [0, 3, 7] {
        let accepted: Vec<char> = ('\0'..=char::MAX)
            .filter(|&c| {
                let mut input = rest.clone();
                input.insert(position, c);
                normalize(&input).is_ok()
            })
            .collect();
        assert!(accepted == expected, "position {position}");
    }
}

// DGRT-18: 集合外の文字を含む入力は拒否する。似た文字も化けさせない。
#[test]
fn characters_outside_the_set_are_rejected() {
    let plain = symbols(8);
    let outsiders = [
        'A', 'e', 'I', 'o', 'U', 'Y', 'y', '0', '1', '9', '_', ' ', '\t', '\0', '\u{00A0}',
        '\u{017F}', '\u{2010}', '\u{212A}', '\u{3000}', '\u{FF0D}', '\u{FF22}',
    ];
    for (case, &c) in outsiders.iter().enumerate() {
        let replaced = format!("{}{c}{}", &plain[..4], &plain[5..]);
        assert_rejects(case, &replaced);
        // 8 文字はそろっていて、集合外の 1 文字が途中に余分にある。
        let inserted = format!("{}{c}{}", &plain[..4], &plain[4..]);
        assert_rejects(case, &inserted);
    }
    // ASCII でない空白は、前後にあっても除かない。
    for (case, c) in ['\u{00A0}', '\u{3000}', '\u{2003}'].into_iter().enumerate() {
        assert_rejects(case, &format!("{c}{plain}"));
        assert_rejects(case, &format!("{plain}{c}"));
    }
}

// DGRT-18: 8 文字でない入力は拒否する。
#[test]
fn wrong_symbol_counts_are_rejected() {
    let inputs = [
        String::new(),
        "   ".to_owned(),
        "---".to_owned(),
        " - ".to_owned(),
        symbols(1),
        symbols(7),
        symbols(9),
        display_form(&symbols(8)).repeat(2),
    ];
    for (case, input) in inputs.iter().enumerate() {
        assert_rejects(case, input);
    }
}

// DGRT-18: 上限は前後の空白を含む生の長さで見る。超える入力は切り詰めない。
#[test]
fn input_longer_than_the_maximum_is_rejected() {
    assert_eq!(USER_CODE_INPUT_MAX_LEN, 32);
    let plain = symbols(8);
    let display = display_form(&plain);
    let at_max = format!(
        "{plain}{}",
        " ".repeat(USER_CODE_INPUT_MAX_LEN - plain.len())
    );
    assert_eq!(at_max.len(), 32);
    assert_accepts(0, &at_max, &display);
    assert_rejects(1, &format!("{at_max} "));
    assert_rejects(2, &format!(" {at_max}"));
    assert_rejects(3, &format!("{plain}{}", "-".repeat(25)));
    assert_rejects(4, &" ".repeat(1 << 20));
    assert_rejects(5, &symbols(1 << 20));
}

// DGRT-18・DGRT-35・SECR-11: 拒否は理由で見分けられず、入力を含まない 404。
#[test]
fn rejections_are_indistinguishable() {
    let inputs = [
        String::new(),
        symbols(7),
        symbols(33),
        format!("{}A", symbols(7)),
    ];
    for (case, input) in inputs.iter().enumerate() {
        let Err(rejected) = normalize(input) else {
            panic!("case {case}");
        };
        assert_eq!(rejected, UserCodeRejected, "case {case}");
        assert_eq!(rejected.status(), 404, "case {case}");
        assert_eq!(format!("{rejected}"), "user code rejected", "case {case}");
        assert_eq!(format!("{rejected:?}"), "UserCodeRejected", "case {case}");
        assert!(rejected.source().is_none(), "case {case}");
    }
}

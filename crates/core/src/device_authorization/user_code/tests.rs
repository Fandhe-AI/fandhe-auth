//! ユーザーコードの文字集合と生成の試験（`DGRT-5`・`DGRT-17`）。生成した全件の記録は含まない。

use ring::rand::{SecureRandom, SystemRandom};

use super::{
    GenerateUserCodeError, USER_CODE_ALPHABET, generate_user_code, is_user_code_char, symbol,
};
use crate::ports::fixed::{FixedRng, ScriptedRng};
use crate::ports::{Rng, RngError};

struct SystemRng(SystemRandom);

impl Rng for SystemRng {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        self.0.fill(buf).map_err(|_| RngError::Unavailable)
    }
}

/// 最初の `ok_fills` 回は `byte` で埋め、以後は `error` を返す。
struct FailAfter {
    fills: std::sync::atomic::AtomicUsize,
    ok_fills: usize,
    byte: u8,
    error: RngError,
}

impl Rng for FailAfter {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        let n = self
            .fills
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if n < self.ok_fills {
            buf.fill(self.byte);
            Ok(())
        } else {
            Err(self.error)
        }
    }
}

/// 全バイトを同じ値で埋め続ける。
struct Constant(u8);

impl Rng for Constant {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        buf.fill(self.0);
        Ok(())
    }
}

/// 集合の添字の列から表示形を組む（固定のコード文字列を持たないため）。
fn display_form(indexes: [usize; 8]) -> String {
    let chars: Vec<char> = indexes
        .iter()
        .map(|&i| char::from(USER_CODE_ALPHABET[i]))
        .collect();
    let (head, tail) = chars.split_at(4);
    format!(
        "{}-{}",
        head.iter().collect::<String>(),
        tail.iter().collect::<String>()
    )
}

fn generated(rng: &dyn Rng) -> String {
    let code = generate_user_code(rng).expect("generate");
    code.as_secret().expose().to_owned()
}

// DGRT-5: 20 文字が同じ回数だけ現れ、端数のバイトは捨てる。
#[test]
fn symbol_maps_bytes_without_modulo_bias() {
    let mut counts = std::collections::BTreeMap::new();
    let mut rejected = 0;
    for b in 0..=u8::MAX {
        match symbol(b) {
            Some(c) => *counts.entry(c).or_insert(0) += 1,
            None => rejected += 1,
        }
    }
    assert_eq!(rejected, 16);
    assert_eq!(counts.len(), USER_CODE_ALPHABET.len());
    assert!(counts.values().all(|&n| n == 12));
}

// DGRT-5: 乱数のバイトに対応する 8 文字が表示形で返る。
#[test]
fn scripted_bytes_give_display_form() {
    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(&[0, 1, 2, 3, 19, 20, 41, 239]);
    let got = generated(&ScriptedRng::new(&bytes));
    assert!(got == display_form([0, 1, 2, 3, 19, 0, 1, 19]));
}

// DGRT-5: 上限以上のバイトは飛ばして次を採る。
#[test]
fn rejected_bytes_are_skipped() {
    let mut bytes = [0u8; 32];
    bytes[..11].copy_from_slice(&[240, 0, 1, 255, 2, 3, 4, 250, 5, 6, 7]);
    let got = generated(&ScriptedRng::new(&bytes));
    assert!(got == display_form([0, 1, 2, 3, 4, 5, 6, 7]));
}

// DGRT-5: 足りないときは埋め直し、続きから採る。
#[test]
fn refills_and_continues_when_bytes_run_short() {
    let mut bytes = [255u8; 64];
    bytes[29..32].copy_from_slice(&[0, 1, 2]);
    bytes[32..37].copy_from_slice(&[3, 4, 5, 6, 7]);
    let got = generated(&ScriptedRng::new(&bytes));
    assert!(got == display_form([0, 1, 2, 3, 4, 5, 6, 7]));
}

// DGRT-5: どの乱数でも形と文字集合が保たれる。
#[test]
fn system_random_codes_always_have_the_display_form() {
    let rng = SystemRng(SystemRandom::new());
    for _ in 0..10_000 {
        let code = generated(&rng);
        let ok = code.chars().count() == 9
            && code.chars().enumerate().all(|(i, c)| {
                if i == 4 {
                    c == '-'
                } else {
                    is_user_code_char(c)
                }
            });
        assert!(ok, "malformed user code");
    }
}

// DPOL-3: 出力は引数の乱数だけで決まる。
#[test]
fn same_seed_gives_same_sequence() {
    let (a, b) = (FixedRng::new(7), FixedRng::new(7));
    for _ in 0..16 {
        assert!(generated(&a) == generated(&b));
    }
}

// HOST-2: 乱数の失敗は、途中まで採れていても値を返さない。
#[test]
fn rng_failure_returns_no_code() {
    for error in [RngError::Unavailable, RngError::Timeout] {
        // 0 回目で失敗、全て棄却した後に失敗、の 2 通り。
        for ok_fills in [0, 1] {
            let rng = FailAfter {
                fills: std::sync::atomic::AtomicUsize::new(0),
                ok_fills,
                byte: u8::MAX,
                error,
            };
            let got = generate_user_code(&rng).map(|_| ());
            assert_eq!(got, Err(GenerateUserCodeError::Random(error)));
        }
    }
    // 4 文字だけ採れた後の失敗。
    let mut bytes = [255u8; 32];
    bytes[..4].copy_from_slice(&[0, 1, 2, 3]);
    let got = generate_user_code(&ScriptedRng::new(&bytes)).map(|_| ());
    assert_eq!(
        got,
        Err(GenerateUserCodeError::Random(RngError::Unavailable))
    );
}

// HOST-2: 採れるバイトが出ない乱数でも止まる。
#[test]
fn always_rejected_bytes_end_with_exhausted() {
    let got = generate_user_code(&Constant(u8::MAX)).map(|_| ());
    assert_eq!(got, Err(GenerateUserCodeError::Exhausted));
}

// SECR-11: Debug にコードの全体も区切りの前後の 4 文字も出ない。
#[test]
fn debug_does_not_show_the_code() {
    let code = generate_user_code(&FixedRng::new(1)).expect("generate");
    let value = code.as_secret().expose();
    for shown in [format!("{code:?}"), format!("{code:#?}")] {
        let leaked = [value, &value[..4], &value[5..]]
            .iter()
            .any(|part| shown.contains(part));
        assert!(!leaked, "user code appears in Debug output");
        assert_eq!(shown, "UserCode(..)");
    }
}

// SECR-11: 誤りの文言は固定で、値を持たない。
#[test]
fn errors_have_fixed_messages() {
    let random = GenerateUserCodeError::Random(RngError::Timeout);
    assert_eq!(
        random.to_string(),
        "user code generation failed: randomness unavailable"
    );
    assert_eq!(format!("{random:?}"), "Random(Timeout)");
    let exhausted: &dyn std::error::Error = &GenerateUserCodeError::Exhausted;
    assert_eq!(
        exhausted.to_string(),
        "user code generation failed: exhausted"
    );
    assert_eq!(format!("{exhausted:?}"), "Exhausted");
}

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

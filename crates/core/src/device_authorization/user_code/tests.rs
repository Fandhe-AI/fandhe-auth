//! ユーザーコードの文字集合と生成の試験（`DGRT-5`・`DGRT-17`）。
//! 全件検査の件数の記録は `docs/records/task-413-user-code.md`。

use std::collections::{BTreeMap, BTreeSet};

use ring::rand::{SecureRandom, SystemRandom};

use super::{
    CODE_LEN, GenerateUserCodeError, USER_CODE_ALPHABET, generate_user_code, is_user_code_char,
    symbol,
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

/// 全件検査の集計。件数だけを持ち、コードの値は持たない（`SECR-11`）。
struct Inspection {
    /// 判定の集合。生成側の定数の誤りも見つけるため、定数を使わずに組む。
    allowed: BTreeSet<char>,
    total: usize,
    /// 集合外の文字を含むコードの数。
    outside: usize,
    /// 4 文字・`-`・4 文字でないコードの数。
    malformed: usize,
}

impl Inspection {
    fn new() -> Self {
        Self {
            allowed: ('A'..='Z').filter(|c| !"AEIOUY".contains(*c)).collect(),
            total: 0,
            outside: 0,
            malformed: 0,
        }
    }

    fn inspect(&mut self, code: &str) {
        let shaped = code.chars().count() == 9 && code.chars().nth(4) == Some('-');
        // 形が正しければ区切りの位置だけを除く。崩れていれば `-` を全て区切りと見なす。
        let outside = code.chars().enumerate().any(|(i, c)| {
            let separator = if shaped { i == 4 } else { c == '-' };
            !separator && !self.allowed.contains(&c)
        });
        self.total += 1;
        self.outside += usize::from(outside);
        self.malformed += usize::from(!shaped);
    }

    /// 件数だけを 1 行で出す。
    fn report(&self, source: &str) {
        println!(
            "user_code_inspection source={source} total={} outside={} malformed={}",
            self.total, self.outside, self.malformed
        );
    }
}

/// 区切りを除く 8 文字。
fn symbols(code: &str) -> impl Iterator<Item = char> + '_ {
    code.chars()
        .enumerate()
        .filter(|&(i, _)| i != 4)
        .map(|(_, c)| c)
}

// DGRT-5・DGRT-17: 生成した全件を、抜き取らずに検査する。
#[test]
fn every_system_random_code_passes_the_inspection() {
    // 仮置きの件数で、要件の値ではない。
    const COUNT: usize = 100_000;
    let rng = SystemRng(SystemRandom::new());
    let mut found = Inspection::new();
    let mut seen: [BTreeSet<char>; 8] = Default::default();
    for _ in 0..COUNT {
        let code = generate_user_code(&rng).expect("generate");
        let value = code.as_secret().expose();
        found.inspect(value);
        for (set, c) in seen.iter_mut().zip(symbols(value)) {
            set.insert(c);
        }
    }
    found.report("system_random");
    assert_eq!(found.total, COUNT);
    assert_eq!(found.outside, 0);
    assert_eq!(found.malformed, 0);
    // 空振りの防止: どの位置にも 20 文字が全て現れる。
    assert!(seen.iter().all(|set| set.len() == 20));
}

// DGRT-5・DGRT-17: 8 つの位置のそれぞれに乱数の 1 バイトの全 256 値を入れて検査する。
#[test]
fn every_byte_at_every_position_passes_the_inspection() {
    let mut found = Inspection::new();
    for position in 0..8 {
        let mut counts = BTreeMap::new();
        for byte in 0..=u8::MAX {
            let mut bytes = [0u8; 32];
            bytes[position] = byte;
            let code = generate_user_code(&ScriptedRng::new(&bytes)).expect("generate");
            let value = code.as_secret().expose();
            found.inspect(value);
            // 240 以上は捨てられ、次のバイトで埋まるため数えない。
            if byte < 240
                && let Some(c) = symbols(value).nth(position)
            {
                *counts.entry(c).or_insert(0) += 1;
            }
        }
        assert!(
            counts.len() == 20 && counts.values().all(|&n| n == 12),
            "biased position {position}"
        );
    }
    found.report("position_by_byte");
    assert_eq!(found.total, 8 * 256);
    assert_eq!(found.outside, 0);
    assert_eq!(found.malformed, 0);
}

// DGRT-5: 検査が崩れた値を数えることの対照。固定のコード文字列を持たず、実行時に組む。
#[test]
fn inspection_counts_broken_codes() {
    let letters: String = Inspection::new().allowed.iter().take(8).collect();
    let (head, tail) = letters.split_at(4);
    let valid = format!("{head}-{tail}");
    let replaced = |c: char| -> String {
        let mut chars: Vec<char> = valid.chars().collect();
        chars[0] = c;
        chars.into_iter().collect()
    };
    // (入力, outside の増分, malformed の増分)
    let cases = [
        (valid.clone(), 0, 0),
        (replaced('A'), 1, 0),
        (replaced('Y'), 1, 0),
        (replaced('b'), 1, 0),
        (replaced('1'), 1, 0),
        (replaced('\u{FF22}'), 1, 0),
        (replaced('-'), 1, 0),
        (letters.clone(), 0, 1),
        (format!("{}-{}{tail}", &head[..3], &head[3..]), 0, 1),
        (valid[..8].to_owned(), 0, 1),
        (format!("{valid}{}", &tail[..1]), 0, 1),
        (String::new(), 0, 1),
        (format!("{valid} "), 1, 1),
        (format!("{head}A{tail}"), 1, 1),
    ];
    for (index, (code, outside, malformed)) in cases.into_iter().enumerate() {
        let mut found = Inspection::new();
        found.inspect(&code);
        assert_eq!(
            (found.total, found.outside, found.malformed),
            (1, outside, malformed),
            "case {index}"
        );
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

/// 本人ごと・有効期間あたりの失敗の上限（`D-2026-12-03-4`）。試験の入力で、実行は組込み先。
const FAILURE_LIMIT: u128 = 5;

/// `symbols` 文字・`len` 桁で作れるコードの総数。
fn code_space(symbols: usize, len: usize) -> u128 {
    let symbols = u128::try_from(symbols).expect("symbols");
    let len = u32::try_from(len).expect("len");
    symbols.checked_pow(len).expect("code space")
}

/// `attempts / space <= 2^-32` を、割り算を使わず判定する（`DGRT-17`）。
fn within_guess_bound(attempts: u128, space: u128) -> bool {
    attempts
        .checked_mul(1 << 32)
        .is_some_and(|scaled| scaled <= space)
}

// DGRT-17: 有効な要求が 1 件のとき、1 人の本人が当てる確率は 2^-32 を超えない。
#[test]
fn guess_probability_for_one_request_is_within_bound() {
    let space = code_space(USER_CODE_ALPHABET.len(), CODE_LEN);
    println!("user_code_guess space={space} attempts={FAILURE_LIMIT}");
    assert_eq!(space, 25_600_000_000);
    assert!(within_guess_bound(FAILURE_LIMIT, space));
}

// DGRT-17: 回数・文字数・桁数のどれか 1 つが崩れると上限を超えることの対照。
#[test]
fn guess_probability_check_rejects_weaker_inputs() {
    // (回数, 文字数, 桁数)
    let cases = [(6, 20, 8), (FAILURE_LIMIT, 19, 8), (FAILURE_LIMIT, 20, 7)];
    for (attempts, symbols, len) in cases {
        assert!(
            !within_guess_bound(attempts, code_space(symbols, len)),
            "attempts={attempts} symbols={symbols} len={len}"
        );
    }
}

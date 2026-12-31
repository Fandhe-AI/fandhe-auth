//! 生成部の試験（TASK-764 1/10。`AMTH-8`・`LIFE-63`・`HOST-2`）。

use std::sync::Mutex;

use ring::rand::{SecureRandom, SystemRandom};

use super::{CodeFormat, CodeFormatError, GenerateCodeError, generate_code};
use crate::auth_config::AuthConfig;
use crate::ports::{Rng, RngError};

/// 台本のバイトを順に返す。尽きたら `Unavailable`。
struct Script(Mutex<Vec<u8>>);

impl Script {
    fn new(bytes: &[u8]) -> Self {
        let mut v = bytes.to_vec();
        v.reverse();
        Self(Mutex::new(v))
    }
}

impl Rng for Script {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        let mut v = self.0.lock().unwrap();
        if v.len() < buf.len() {
            return Err(RngError::Unavailable);
        }
        for b in buf.iter_mut() {
            *b = v.pop().unwrap();
        }
        Ok(())
    }
}

struct Constant(u8);
impl Rng for Constant {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        buf.fill(self.0);
        Ok(())
    }
}

struct Failing(RngError);
impl Rng for Failing {
    fn fill(&self, _: &mut [u8]) -> Result<(), RngError> {
        Err(self.0)
    }
}

struct Os(SystemRandom);
impl Rng for Os {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        self.0.fill(buf).map_err(|_| RngError::Unavailable)
    }
}

fn format(len: u8) -> CodeFormat {
    CodeFormat::from_config(&AuthConfig::new().with_delivered_code_length(len)).unwrap()
}

fn gen_str(f: &CodeFormat, rng: &dyn Rng) -> String {
    generate_code(f, rng).unwrap().expose().to_owned()
}

#[test]
fn amth8_default_config_is_six_digits() {
    let f = CodeFormat::from_config(&AuthConfig::new()).unwrap();
    assert_eq!(f.length, 6);
}

#[test]
fn amth8_rejects_length_below_six() {
    for len in [0u8, 1, 5] {
        let c = AuthConfig::new().with_delivered_code_length(len);
        assert_eq!(CodeFormat::from_config(&c), Err(CodeFormatError::TooShort));
    }
    for len in [6u8, 7, 10] {
        let c = AuthConfig::new().with_delivered_code_length(len);
        assert!(CodeFormat::from_config(&c).is_ok());
    }
}

#[test]
fn amth8_rejects_length_above_ten() {
    for len in [11u8, 12, u8::MAX] {
        let c = AuthConfig::new().with_delivered_code_length(len);
        assert_eq!(CodeFormat::from_config(&c), Err(CodeFormatError::TooLong));
    }
}

#[test]
fn amth8_rejects_non_digit_alphabets() {
    let cases = [
        "",
        "012345678",
        "00123456789",
        "9876543210",
        "0123456789 ",
        " 0123456789",
        "0123456789A",
        "abcdefghij",
        "０１２３４５６７８９",
        "٠١٢٣٤٥٦٧٨٩",
        "०१२३४५६७८९",
    ];
    for a in cases {
        let c = AuthConfig::new().with_delivered_code_alphabet(a);
        assert_eq!(
            CodeFormat::from_config(&c),
            Err(CodeFormatError::UnsupportedAlphabet),
            "{a:?}"
        );
    }
}

#[test]
fn amth8_errors_do_not_echo_config_values() {
    let c = AuthConfig::new().with_delivered_code_alphabet("zzsecretzz");
    let e = CodeFormat::from_config(&c).unwrap_err();
    assert!(!e.to_string().contains("zzsecretzz"));
    let c = AuthConfig::new().with_delivered_code_length(3);
    let e = CodeFormat::from_config(&c).unwrap_err();
    assert!(!e.to_string().contains('3'));
    let c = AuthConfig::new().with_delivered_code_length(u8::MAX);
    let e = CodeFormat::from_config(&c).unwrap_err();
    assert!(!e.to_string().contains("255"));
}

/// 0..=255 を 1 回ずつ流すと、採られる 250 バイトから各数字がちょうど 25 回。
#[test]
fn amth8_rejection_sampling_has_no_modulo_bias() {
    let all: Vec<u8> = (0..=255u8).collect();
    let mut counts = [0usize; 10];
    // 偏りを見るため、設定の上限（10 桁）を通さず長さ 250 の形を直接作る。32 バイト単位で 8 回 = 256 バイトを使う。
    let rng = Script::new(&all);
    let s = gen_str(&CodeFormat { length: 250 }, &rng);
    assert_eq!(s.len(), 250);
    for ch in s.chars() {
        counts[ch.to_digit(10).unwrap() as usize] += 1;
    }
    assert_eq!(counts, [25; 10]);
}

/// 数字の列（0..=9）を文字列にする。期待値を固定の文字列で持たず、実行時に組む。
fn digits(ds: &[u8]) -> String {
    ds.iter().map(|d| char::from(b'0' + d)).collect()
}

#[test]
fn amth8_maps_bytes_and_skips_rejected() {
    let mut bytes = vec![0, 1, 2, 3, 4, 9];
    bytes.resize(32, 255);
    assert_eq!(
        gen_str(&format(6), &Script::new(&bytes)),
        digits(&[0, 1, 2, 3, 4, 9])
    );

    let mut bytes = vec![250, 7, 255, 8, 251, 19, 254, 0, 1, 2];
    bytes.resize(32, 255);
    assert_eq!(
        gen_str(&format(6), &Script::new(&bytes)),
        digits(&[7, 8, 9, 0, 1, 2])
    );
}

/// 長さ・文字集合は確率に依らず常に守られる。
#[test]
fn amth8_length_and_charset_hold_for_random_codes() {
    let rng = Os(SystemRandom::new());
    for len in [6u8, 7, 10] {
        let f = format(len);
        for _ in 0..2000 {
            let s = gen_str(&f, &rng);
            assert_eq!(s.len(), usize::from(len));
            assert!(s.bytes().all(|b| b.is_ascii_digit()));
        }
    }
}

/// 生成は `Rng` の出力だけで決まる（AMTH-8 の重複の確認は 10^6 通りで 0 件を要求しない）。
#[test]
fn amth8_output_is_determined_only_by_rng() {
    let f = format(6);
    assert_eq!(gen_str(&f, &Constant(0)), digits(&[0; 6]));
    assert_eq!(gen_str(&f, &Constant(0)), gen_str(&f, &Constant(0)));
    let seq: Vec<u8> = (0..64u8).collect();
    let rng = Script::new(&seq);
    let a = gen_str(&f, &rng);
    let b = gen_str(&f, &rng);
    assert_ne!(a, b);
}

#[test]
fn host2_rng_failure_yields_no_code() {
    for e in [RngError::Unavailable, RngError::Timeout] {
        let r = generate_code(&format(6), &Failing(e));
        assert_eq!(r.err(), Some(GenerateCodeError::Random(e)));
    }
}

/// 1 回目は成功して 2 回目で失敗しても、途中までの値は返さない。
#[test]
fn host2_failure_after_refill_returns_err() {
    // 32 バイトすべて棄却 → 埋め直しで台本が尽きて失敗。
    let rng = Script::new(&[255u8; 32]);
    let r = generate_code(&format(6), &rng);
    assert_eq!(
        r.err(),
        Some(GenerateCodeError::Random(RngError::Unavailable))
    );
}

#[test]
fn host2_always_rejected_bytes_terminate_with_exhausted() {
    let r = generate_code(&format(6), &Constant(0xFF));
    assert_eq!(r.err(), Some(GenerateCodeError::Exhausted));
}

#[test]
fn secr13_debug_and_errors_do_not_leak_value() {
    let f = format(6);
    let c = generate_code(&f, &Constant(7)).unwrap();
    let shown = digits(&[7; 6]);
    assert_eq!(c.expose(), shown);
    let d = format!("{c:?}");
    assert_eq!(d, "DeliveredCode(..)");
    assert!(!d.contains(&digits(&[7; 3])));
    for e in [
        GenerateCodeError::Random(RngError::Timeout),
        GenerateCodeError::Exhausted,
    ] {
        assert!(!format!("{e} {e:?}").contains(&digits(&[7; 3])));
    }
}

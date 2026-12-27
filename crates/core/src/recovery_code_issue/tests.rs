//! 復旧コードの生成の試験（`LIFE-24`・`SECR-2`・`HOST-2`）。乱数は試験の固定の値。
//! 失敗の表示に値を出さない（`SECR-23`）。

use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};

use fandhe_auth_secret::SecretString;

use super::{
    CODE_CHARS, GeneratedRecoveryCodes, ID_CHARS, IssuedRecoveryCodes, RECOVERY_CODE_COUNT,
    SECRET_BYTES, generate_recovery_codes, parse_recovery_code,
};
use crate::db_contract::{NewRecoveryCode, RecoveryCodeId};
use crate::dpop::base64url;
use crate::ports::fixed::{FixedRng, ScriptedRng};
use crate::ports::{Rng, RngError};

macro_rules! assert_not_impl {
    ($t:ty: $($bound:tt)+) => {
        const _: fn() = || {
            trait AmbiguousIfImpl<A> {
                fn some_item() {}
            }
            impl<T: ?Sized> AmbiguousIfImpl<()> for T {}
            impl<T: ?Sized + $($bound)+> AmbiguousIfImpl<u8> for T {}
            let _ = <$t as AmbiguousIfImpl<_>>::some_item;
        };
    };
}

// SECR-11: 平文の組と生成の結果は、複製・比較・表示の口を持たない。
assert_not_impl!(IssuedRecoveryCodes: Clone);
assert_not_impl!(IssuedRecoveryCodes: PartialEq);
assert_not_impl!(IssuedRecoveryCodes: std::fmt::Display);
assert_not_impl!(GeneratedRecoveryCodes: Clone);
assert_not_impl!(GeneratedRecoveryCodes: PartialEq);
assert_not_impl!(GeneratedRecoveryCodes: std::fmt::Display);

/// 指定の回の呼び出しで、途中まで埋めて失敗する乱数。
struct FailsAt {
    at: usize,
    calls: AtomicUsize,
}

impl Rng for FailsAt {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        let n = self.calls.fetch_add(1, Ordering::SeqCst);
        if n == self.at {
            let half = buf.len() / 2;
            buf[..half].fill(0xA5);
            return Err(RngError::Unavailable);
        }
        buf.fill(u8::try_from(n).map_err(|_| RngError::Unavailable)?);
        Ok(())
    }
}

// LIFE-24・SECR-2: 8 本で、秘密部はちょうど 128 ビット。形は 11 文字・区切り・22 文字。
#[test]
fn eight_codes_with_128_bit_secrets() {
    let generated = generate_recovery_codes(&FixedRng::new(1)).expect("generated");
    let (stored, issued) = generated.into_parts();
    let plaintexts = issued.into_plaintexts();
    assert!(stored.len() == 8 && plaintexts.len() == 8);

    let (mut ids, mut secrets, mut wholes) = (HashSet::new(), HashSet::new(), HashSet::new());
    for (code, whole) in stored.iter().zip(&plaintexts) {
        let whole = whole.expose();
        assert!(whole.len() == 34);
        assert!(whole.matches('.').count() == 1);
        let (id, secret) = whole.split_once('.').expect("separator");
        assert!(id.len() == 11 && secret.len() == 22);
        let id_bytes = base64url::decode(id.as_bytes()).expect("id encoding");
        let secret_bytes = base64url::decode(secret.as_bytes()).expect("secret encoding");
        assert!(id_bytes.len() == 8);
        assert!(secret_bytes.len() * 8 == 128);
        assert!(id_bytes == code.id().as_bytes());
        assert!(secret == code.secret().expose());
        ids.insert(id_bytes);
        secrets.insert(secret_bytes);
        wholes.insert(whole.to_owned());
    }
    assert!(ids.len() == 8 && secrets.len() == 8 && wholes.len() == 8);
}

// SECR-2: 長さと本数は固定の定数で、呼び出しに指定の引数が無い。
#[test]
fn the_length_and_count_are_not_configurable() {
    let _: fn(&dyn Rng) -> Result<GeneratedRecoveryCodes, RngError> = generate_recovery_codes;
    const { assert!(SECRET_BYTES == 16) };
    const { assert!(RECOVERY_CODE_COUNT == 8) };
}

// HOST-2: 識別部と秘密部は別々の乱数の出力から作り、一方から他方を導かない。
#[test]
fn id_and_secret_come_from_separate_random_output() {
    let bytes: Vec<u8> = (0..=u8::MAX).take(8 * (8 + 16)).collect();
    let (stored, _) = generate_recovery_codes(&ScriptedRng::new(&bytes))
        .expect("generated")
        .into_parts();
    for (code, block) in stored.iter().zip(bytes.chunks(8 + 16)) {
        assert!(code.id().as_bytes() == &block[..8]);
        assert!(code.secret().expose() == base64url::encode(&block[8..]));
    }
}

// HOST-2: 最初・途中・最後の 1 本のどこで失敗しても値を作らない。
#[test]
fn a_failing_rng_yields_no_codes() {
    for at in [0, 1, 7, 8, 14, 15] {
        let rng = FailsAt {
            at,
            calls: AtomicUsize::new(0),
        };
        let got = generate_recovery_codes(&rng).err();
        assert!(got == Some(RngError::Unavailable), "call {at}");
    }
}

// SECR-23: `Debug` は値を含まない固定の文字列。
#[test]
fn debug_output_is_fixed() {
    let (_, issued) = generate_recovery_codes(&FixedRng::new(1))
        .expect("generated")
        .into_parts();
    assert!(format!("{issued:?}") == "IssuedRecoveryCodes(..)");
}

fn one_code() -> (NewRecoveryCode, String) {
    let (mut stored, issued) = generate_recovery_codes(&FixedRng::new(1))
        .expect("generated")
        .into_parts();
    let text = issued.into_plaintexts()[0].expose().to_owned();
    (stored.remove(0), text)
}

fn parse(text: &str) -> Option<(RecoveryCodeId, SecretString)> {
    parse_recovery_code(&SecretString::new(text.to_owned()))
}

// LIFE-24: 生成した 8 本は、解析すると保存に回した識別部・秘密部に戻る。
#[test]
fn generated_codes_round_trip_through_the_parser() {
    let (stored, issued) = generate_recovery_codes(&FixedRng::new(2))
        .expect("generated")
        .into_parts();
    let plaintexts = issued.into_plaintexts();
    assert!(plaintexts.len() == 8);
    for (code, plaintext) in stored.iter().zip(&plaintexts) {
        let (id, secret) = parse_recovery_code(plaintext).expect("parsed");
        assert!(&id == code.id());
        assert!(secret.expose() == code.secret().expose());
    }
}

// SECR-23: 形が違う入力は受けない。多バイト文字でも panic しない。
#[test]
fn malformed_codes_are_rejected() {
    let (_, good) = one_code();
    assert!(parse(&good).is_some());
    let (id, secret) = good.split_once('.').expect("separator");
    let bad = [
        String::new(),
        good[..good.len() - 1].to_owned(),
        format!("{good}A"),
        format!("{id}A{secret}"),
        format!("{id}{secret}."),
        format!("{}.{}{secret}", &id[..10], &id[10..]),
        format!("{}..{}", id, &secret[1..]),
        format!("{id}.{}=", &secret[..21]),
        format!("{id}.{}+", &secret[..21]),
        format!("{id}.{}/", &secret[..21]),
        format!("{id}.{} ", &secret[..21]),
        format!(" {id}.{}", &secret[..21]),
        format!("{id}.{}\n", &secret[..21]),
        // 末尾の余りのビットが 0 でない（正準でない）形。
        format!("{}B.{secret}", &id[..10]),
        format!("{id}.{}B", &secret[..21]),
        // 34 バイトの多バイト文字。区切りの位置が文字の途中になる例を含む。
        format!("{}é{}", &good[..10], &good[12..]),
        format!("{}é{}", &good[..11], &good[13..]),
        "é".repeat(17),
    ];
    for (i, text) in bad.iter().enumerate() {
        assert!(parse(text).is_none(), "case {i}");
    }
}

// SECR-23: 正しい 34 文字のコードの前後に空白・改行を足した入力は、除かずに拒否する。
#[test]
fn surrounding_whitespace_is_not_trimmed() {
    let (_, good) = one_code();
    assert!(good.len() == CODE_CHARS && parse(&good).is_some());
    for (i, space) in [" ", "\t", "\n", "\r\n"].iter().enumerate() {
        for text in [
            format!("{space}{good}"),
            format!("{good}{space}"),
            format!("{space}{good}{space}"),
        ] {
            assert!(parse(&text).is_none(), "case {i}");
        }
    }
}

// SECR-2: 大小を畳まない。
#[test]
fn case_is_not_folded() {
    let (stored, good) = one_code();
    // 識別部と秘密部の末尾は正準な形に制約があるので変えない。
    let swapped: String = good
        .char_indices()
        .map(|(i, c)| {
            if i == ID_CHARS - 1 || i == CODE_CHARS - 1 {
                c
            } else if c.is_ascii_lowercase() {
                c.to_ascii_uppercase()
            } else {
                c.to_ascii_lowercase()
            }
        })
        .collect();
    let swapped_secret = &swapped[ID_CHARS + 1..];
    assert!(swapped_secret != stored.secret().expose());
    let (_, secret) = parse(&swapped).expect("parsed");
    assert!(secret.expose() == swapped_secret);
    assert!(secret.expose() != stored.secret().expose());
}

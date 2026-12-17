//! 形式の試験。完全な鍵の形の固定の文字列は書かず、実行時に作った値を変えて不正な入力にする。

use super::*;
use crate::ports::fixed::FixedRng;
use std::collections::HashSet;
use std::sync::Mutex;

/// SHA-256 の代わりの試験用の口。受けた入力を記録する（暗号ではない）。
struct Recording(Mutex<Vec<SecretString>>);

impl Recording {
    fn new() -> Self {
        Self(Mutex::new(vec![]))
    }
    fn calls(&self) -> usize {
        self.0.lock().unwrap().len()
    }
}

impl Sha256Port for Recording {
    fn digest(&self, input: &[u8]) -> [u8; 32] {
        // 入力は乱数部を含むので `SecretString` で持つ（SECR-10）。
        self.0.lock().unwrap().push(SecretString::new(
            String::from_utf8_lossy(input).into_owned(),
        ));
        // 入力の全バイトが出力の全バイトへ効く決定的な写像（暗号ではない）。
        let mut acc: u32 = 17;
        for (i, b) in input.iter().enumerate() {
            acc = acc * 31 % 1_000_003 + u32::from(*b) * (i as u32 % 97 + 1);
        }
        let mut out = [0u8; 32];
        for (i, o) in out.iter_mut().enumerate() {
            acc = acc * 131 % 1_000_003 + i as u32;
            *o = (acc % 251) as u8;
        }
        out
    }
}

struct FailingRng(RngError);

impl Rng for FailingRng {
    fn fill(&self, _: &mut [u8]) -> Result<(), RngError> {
        Err(self.0)
    }
}

struct LenRng(Mutex<Vec<usize>>);

impl Rng for LenRng {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        self.0.lock().unwrap().push(buf.len());
        FixedRng::new(7).fill(buf)
    }
}

fn prefix() -> ApiKeyPrefix {
    ApiKeyPrefix::new("tstkey").unwrap()
}

fn make(seed: u64, sha: &Recording) -> String {
    let v = ApiKeyValue::generate(&prefix(), &FixedRng::new(seed), sha).unwrap();
    v.value.expose().to_owned()
}

#[test]
fn amth15_generate_then_parse_roundtrip() {
    let sha = Recording::new();
    let s = make(1, &sha);
    let p = prefix();
    let b = s.as_bytes();
    assert!(s.is_ascii());
    assert_eq!(
        s.len(),
        p.as_str().len() + 1 + RANDOM_CHARS + 1 + CHECKSUM_CHARS
    );
    assert!(s.starts_with(p.as_str()));
    assert_eq!(b[p.as_str().len()], b'_');
    assert_eq!(b[p.as_str().len() + 1 + RANDOM_CHARS], b'_');
    let parsed = ApiKeyValue::parse(&s, &p, &sha).unwrap();
    // SECR-23: 失敗時に値を出さないよう、比較の結果だけを渡す。
    assert!(parsed.value.expose() == s);
}

#[test]
fn amth15_roundtrip_for_all_final_byte_high_nibbles() {
    // 最終バイトの上位 4 ビットを全 16 通り変える。往復が通り、末尾の文字は A・Q・g・w のどれかになる。
    struct LastRng(u8);
    impl Rng for LastRng {
        fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
            FixedRng::new(9).fill(buf)?;
            let n = buf.len();
            buf[n - 1] = self.0;
            Ok(())
        }
    }
    let sha = Recording::new();
    let p = prefix();
    for hi in 0u8..16 {
        for lo in [0u8, 0x0f] {
            let v = ApiKeyValue::generate(&p, &LastRng(hi << 4 | lo), &sha).unwrap();
            let s = v.value.expose().to_owned();
            let tail = s.as_bytes()[p.as_str().len() + RANDOM_CHARS];
            assert!(b"AQgw".contains(&tail));
            assert!(ApiKeyValue::parse(&s, &p, &sha).is_ok());
        }
    }
}

#[test]
fn amth15_parse_rejects_noncanonical_tail() {
    let sha = Recording::new();
    let p = prefix();
    let s = make(11, &sha);
    let idx = p.as_str().len() + RANDOM_CHARS;
    let mut b = s.into_bytes();
    b[idx] = b'B';
    let bad = String::from_utf8(b).unwrap();
    assert!(matches!(
        ApiKeyValue::parse(&bad, &p, &sha),
        Err(ApiKeyFormatError::Shape)
    ));
}

#[test]
fn amth15_random_part_is_at_least_128_bits() {
    let sha = Recording::new();
    let rng = LenRng(Mutex::new(vec![]));
    let v = ApiKeyValue::generate(&prefix(), &rng, &sha).unwrap();
    assert_eq!(*rng.0.lock().unwrap(), vec![16]);
    let s = v.value.expose();
    let p = prefix().as_str().len();
    let random = &s.as_bytes()[p + 1..p + 1 + RANDOM_CHARS];
    assert!(base64url::decode(random).unwrap().len() * 8 >= 128);
}

#[test]
fn amth15_no_duplicates_over_many() {
    let sha = Recording::new();
    let rng = FixedRng::new(100);
    let mut seen = HashSet::new();
    for _ in 0..1000 {
        let v = ApiKeyValue::generate(&prefix(), &rng, &sha).unwrap();
        assert!(seen.insert(v.value.expose().to_owned()));
    }
}

#[test]
fn host2_rng_failure_returns_error_without_value() {
    for e in [RngError::Unavailable, RngError::Timeout] {
        let sha = Recording::new();
        let r = ApiKeyValue::generate(&prefix(), &FailingRng(e), &sha);
        assert_eq!(r.err(), Some(e));
        assert_eq!(sha.calls(), 0);
    }
}

#[test]
fn amth15_checksum_input_is_prefix_and_random_part() {
    let sha = Recording::new();
    let s = make(3, &sha);
    let seen = sha.0.lock().unwrap();
    assert_eq!(seen.len(), 1);
    let cut = s.len() - 1 - CHECKSUM_CHARS;
    assert!(seen[0].expose().as_bytes() == &s.as_bytes()[..cut]);
    let d = Recording::new().digest(seen[0].expose().as_bytes());
    assert!(s[cut + 1..] == base64url::encode(&d[..4]));
    assert_eq!(s.len() - cut - 1, 6);
}

#[test]
fn amth15_parse_rejects_shape_errors_before_digest() {
    let gen_sha = Recording::new();
    let good = make(5, &gen_sha);
    let p = prefix();
    let pl = p.as_str().len();
    let mut bad: Vec<String> = vec![String::new()];
    bad.push(good.replacen(p.as_str(), "othr", 1));
    bad.push(format!("{good}x"));
    bad.push(good[..good.len() - 1].to_owned());
    bad.push(format!("{}é", &good[..good.len() - 1]));
    bad.push(format!("{}-{}", &good[..pl], &good[pl + 1..]));
    let sep2 = pl + 1 + RANDOM_CHARS;
    bad.push(format!("{}-{}", &good[..sep2], &good[sep2 + 1..]));
    for c in ['+', '/', '=', ' '] {
        bad.push(format!("{}{c}{}", &good[..pl + 2], &good[pl + 3..]));
        bad.push(format!("{}{c}", &good[..good.len() - 1]));
    }
    // 余りのビットが 0 でない乱数部（最後の文字を 'B' にする）。
    bad.push(format!("{}B{}", &good[..sep2 - 1], &good[sep2..]));
    for s in &bad {
        let sha = Recording::new();
        assert_eq!(
            ApiKeyValue::parse(s, &p, &sha).err(),
            Some(ApiKeyFormatError::Shape)
        );
        assert_eq!(sha.calls(), 0);
    }
}

#[test]
fn amth15_parse_rejects_checksum_mismatch() {
    let sha = Recording::new();
    let good = make(9, &sha);
    let flip = |c: char| if c == 'A' { 'B' } else { 'A' };
    let i = good.len() - CHECKSUM_CHARS;
    let a = format!(
        "{}{}{}",
        &good[..i],
        flip(good.as_bytes()[i] as char),
        &good[i + 1..]
    );
    // 乱数部の先頭を 1 文字変える（古いチェックサムのまま）。
    let j = prefix().as_str().len() + 1;
    let b = format!(
        "{}{}{}",
        &good[..j],
        flip(good.as_bytes()[j] as char),
        &good[j + 1..]
    );
    for s in [a, b] {
        assert_eq!(
            ApiKeyValue::parse(&s, &prefix(), &sha).err(),
            Some(ApiKeyFormatError::Checksum)
        );
    }
}

#[test]
fn amth15_prefix_validation() {
    for bad in ["", "Abc", "a_b", "a-b", "1ab", "aé", "a b"] {
        assert!(ApiKeyPrefix::new(bad).is_none(), "{bad}");
    }
    assert!(ApiKeyPrefix::new("tstkey").is_some());
    assert!(ApiKeyPrefix::new("a1").is_some());
}

#[test]
fn secr23_debug_and_errors_do_not_carry_value() {
    let sha = Recording::new();
    let s = make(11, &sha);
    let v = ApiKeyValue::parse(&s, &prefix(), &sha).unwrap();
    let dbg = format!("{v:?}");
    let pl = prefix().as_str().len();
    assert!(!dbg.contains(&s[pl + 1..pl + 1 + RANDOM_CHARS]));
    assert!(!dbg.contains(&s[s.len() - CHECKSUM_CHARS..]));
    assert!(!dbg.contains(&s));
    for e in [ApiKeyFormatError::Shape, ApiKeyFormatError::Checksum] {
        let t = format!("{e:?}{e}");
        assert!(!t.contains(&s[pl + 1..pl + 6]));
    }
}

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

assert_not_impl!(ApiKeyValue: From<SecretString>);
assert_not_impl!(ApiKeyValue: From<String>);
assert_not_impl!(ApiKeyValue: From<&'static str>);
assert_not_impl!(ApiKeyValue: core::str::FromStr);
assert_not_impl!(ApiKeyValue: PartialEq);
assert_not_impl!(ApiKeyValue: Clone);
assert_not_impl!(ApiKeyValue: fmt::Display);
assert_not_impl!(ApiKeyValue: core::ops::Deref);
assert_not_impl!(ApiKeyValue: AsRef<str>);
assert_not_impl!(SecretString: From<ApiKeyValue>);

#[test]
fn amth15_type_is_not_interchangeable() {
    // 実体は上の静的な否定の検査（実装が足されると試験のビルドが失敗する）。
}

/// `idx` 番目の文字を別の英小文字へ変える（形は保つ）。
fn swap_char(s: &str, idx: usize) -> String {
    let mut v: Vec<u8> = s.bytes().collect();
    v[idx] = if v[idx] == b'b' { b'c' } else { b'b' };
    String::from_utf8(v).unwrap()
}

#[test]
fn amth18_checksum_mismatch_never_reaches_lookup() {
    let sha = Recording::new();
    let p = prefix();
    let plen = p.as_str().len();
    let mut bad = vec![];
    for seed in 1..=250u64 {
        let ok = make(seed, &sha);
        // チェックサムを変えたもの。
        bad.push(swap_char(&ok, ok.len() - CHECKSUM_CHARS));
        // 乱数部を 1 文字変えたもの（古いチェックサムのまま。末尾の正準の文字は触らない）。
        bad.push(swap_char(&ok, plen + 1));
        // 形の誤り 2 件。
        bad.push(ok[..ok.len() - 1].to_owned());
        bad.push(ok.replacen('_', "-", 1));
    }
    assert_eq!(bad.len(), 1000);
    let mut hits = 0usize;
    for raw in &bad {
        let r = check_before_lookup(raw, &p, &sha, |_| hits += 1);
        assert!(r.is_err());
    }
    assert_eq!(hits, 0);
    // 対照: 正しい値では数え方が効く。
    let mut hits = 0usize;
    for seed in [1u64, 2] {
        let ok = make(seed, &sha);
        check_before_lookup(&ok, &p, &sha, |_| hits += 1).unwrap();
    }
    assert_eq!(hits, 2);
}

#[test]
fn amth18_digest_order_on_rejection() {
    let gen_sha = Recording::new();
    let ok = make(3, &gen_sha);
    let p = prefix();
    let sha = Recording::new();
    let shape = ok[..ok.len() - 1].to_owned();
    assert_eq!(
        check_before_lookup(&shape, &p, &sha, |_| ()),
        Err(ApiKeyFormatError::Shape)
    );
    assert_eq!(sha.calls(), 0);
    let sum = swap_char(&ok, ok.len() - CHECKSUM_CHARS);
    assert_eq!(
        check_before_lookup(&sum, &p, &sha, |_| ()),
        Err(ApiKeyFormatError::Checksum)
    );
    assert_eq!(sha.calls(), 1);
}

#[test]
fn amth18_lookup_receives_only_verified_value() {
    let sha = Recording::new();
    let ok = make(4, &sha);
    let mut calls = 0usize;
    let r = check_before_lookup(&ok, &prefix(), &sha, |v| {
        calls += 1;
        v.value.expose() == ok
    });
    assert_eq!(r, Ok(true));
    assert_eq!(calls, 1);
}

#[test]
fn amth21_has_valid_checksum_matches_parse() {
    let sha = Recording::new();
    let p = prefix();
    let ok = make(5, &sha);
    let cases = [
        ok.clone(),
        swap_char(&ok, ok.len() - CHECKSUM_CHARS),
        ok[..ok.len() - 1].to_owned(),
    ];
    for c in &cases {
        assert_eq!(
            has_valid_checksum(c, &p, &sha),
            ApiKeyValue::parse(c, &p, &sha).is_ok()
        );
    }
    assert!(has_valid_checksum(&ok, &p, &sha));
    assert!(!has_valid_checksum(&cases[1], &p, &sha));
    assert!(!has_valid_checksum(&cases[2], &p, &sha));
}

/// パターンが表す形（長さ・文字集合・末尾の 4 種）に合うかの単純な照合。正規表現エンジンは使わない。
fn matches_pattern_shape(s: &str, p: &ApiKeyPrefix) -> bool {
    let b = s.as_bytes();
    let sep2 = p.as_str().len() + 1 + RANDOM_CHARS;
    let cs = |x: &[u8]| {
        x.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
    };
    b.len() == sep2 + 1 + CHECKSUM_CHARS
        && s.starts_with(p.as_str())
        && b[p.as_str().len()] == b'_'
        && cs(&b[p.as_str().len() + 1..sep2])
        && matches!(b[sep2 - 1], b'A' | b'Q' | b'g' | b'w')
        && b[sep2] == b'_'
        && cs(&b[sep2 + 1..])
}

#[test]
fn amth21_scan_pattern_shape() {
    let p = prefix();
    let pat = scan_pattern(&p);
    assert!(pat.starts_with("tstkey_"));
    assert!(pat.contains(&format!("{{{}}}", RANDOM_CHARS - 1)));
    assert!(pat.contains(&format!("{{{CHECKSUM_CHARS}}}")));
    assert!(pat.contains("[AQgw]"));
    assert!(!pat.contains("(?"));
    let sha = Recording::new();
    for seed in 0..1000u64 {
        assert!(matches_pattern_shape(&make(seed, &sha), &p));
    }
}

#[test]
fn secr23_scan_helpers_do_not_carry_value() {
    let sha = Recording::new();
    let ok = make(6, &sha);
    let p = prefix();
    let pat = scan_pattern(&p);
    let plen = p.as_str().len();
    assert!(!pat.contains(&ok[plen + 1..plen + 1 + RANDOM_CHARS]));
    assert!(!pat.contains(&ok[ok.len() - CHECKSUM_CHARS..]));
    let e = check_before_lookup(&swap_char(&ok, ok.len() - CHECKSUM_CHARS), &p, &sha, |_| ())
        .unwrap_err();
    let shown = format!("{e} {e:?}");
    assert!(!shown.contains(&ok[plen + 1..plen + 1 + RANDOM_CHARS]));
}

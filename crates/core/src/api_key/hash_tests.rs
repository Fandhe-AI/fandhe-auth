//! 保存の形の試験（`AMTH-17`）。完全な鍵の形の固定の文字列は書かず、失敗時にも値・ハッシュを出さない。

use super::format_tests::Recording;
use super::*;
use crate::ports::fixed::FixedRng;
use std::collections::HashSet;

fn prefix() -> ApiKeyPrefix {
    ApiKeyPrefix::new("tstkey").unwrap()
}

fn recorded(sha: &Recording) -> Vec<SecretString> {
    sha.0.lock().unwrap().drain(..).collect()
}

#[test]
fn amth17_hash_input_is_the_whole_value_once() {
    let sha = Recording::new();
    let mut k = issue(&prefix(), &FixedRng::new(1), &sha).unwrap();
    let plain = k.take_plaintext().unwrap();
    let inputs = recorded(&sha);
    assert_eq!(inputs.len(), 2);
    let sum_input = inputs[0].expose();
    let store_input = inputs[1].expose();
    assert!(
        store_input == plain.expose(),
        "stored hash input differs from plaintext"
    );
    assert!(
        sum_input != store_input,
        "checksum input equals stored input"
    );
    assert!(store_input.starts_with(sum_input));
}

#[test]
fn amth17_issued_hash_equals_presented_hash() {
    let sha = Recording::new();
    let mut k = issue(&prefix(), &FixedRng::new(2), &sha).unwrap();
    let plain = k.take_plaintext().unwrap();
    let mut seen = None;
    check_before_lookup(plain.expose(), &prefix(), &sha, |h| {
        seen = Some(*h.as_bytes());
    })
    .unwrap();
    assert!(
        seen.unwrap() == *k.hash().as_bytes(),
        "presented hash differs from issued hash"
    );
}

#[test]
fn amth17_hash_stable_across_take() {
    let sha = Recording::new();
    let mut k = issue(&prefix(), &FixedRng::new(3), &sha).unwrap();
    let before = *k.hash().as_bytes();
    let _ = k.take_plaintext();
    assert!(before == *k.hash().as_bytes(), "hash changed after take");
}

#[test]
fn amth17_distinct_keys_distinct_hashes() {
    let sha = Recording::new();
    let set: HashSet<[u8; 32]> = (1u64..=20)
        .map(|s| {
            *issue(&prefix(), &FixedRng::new(s), &sha)
                .unwrap()
                .hash()
                .as_bytes()
        })
        .collect();
    assert_eq!(set.len(), 20);
}

#[test]
fn amth17_only_hash_is_storable() {
    assert_eq!(core::mem::size_of::<ApiKeyHash>(), 32);
    let sha = Recording::new();
    let mut k = issue(&prefix(), &FixedRng::new(4), &sha).unwrap();
    let plain = k.take_plaintext().unwrap();
    let p = prefix();
    let random = &plain.expose()[p.as_str().len() + 1..p.as_str().len() + 1 + RANDOM_CHARS];
    let decoded = base64url::decode(random.as_bytes()).unwrap_or_default();
    let h = k.hash().as_bytes();
    let has = |needle: &[u8]| !needle.is_empty() && h.windows(needle.len()).any(|w| w == needle);
    assert!(!has(plain.expose().as_bytes()));
    assert!(!has(random.as_bytes()));
    assert!(!has(&decoded));
}

#[test]
fn amth17_rejected_input_yields_no_hash() {
    let gen_sha = Recording::new();
    let mut k = issue(&prefix(), &FixedRng::new(5), &gen_sha).unwrap();
    let ok = k.take_plaintext().unwrap().expose().to_owned();
    let sha = Recording::new();
    let mut hits = 0usize;
    let shape = ok[..ok.len() - 1].to_owned();
    assert!(check_before_lookup(&shape, &prefix(), &sha, |_| hits += 1).is_err());
    assert_eq!(sha.calls(), 0);
    let mut bad = ok.clone().into_bytes();
    let last = bad.len() - 1;
    bad[last] = if bad[last] == b'A' { b'B' } else { b'A' };
    let bad = String::from_utf8(bad).unwrap();
    assert!(check_before_lookup(&bad, &prefix(), &sha, |_| hits += 1).is_err());
    assert_eq!(sha.calls(), 1);
    assert_eq!(hits, 0);
}

#[test]
fn amth17_debug_is_fixed() {
    let sha = Recording::new();
    let mut k = issue(&prefix(), &FixedRng::new(6), &sha).unwrap();
    let before = format!("{k:?}{k:#?}");
    let h = k.hash();
    assert_eq!(format!("{h:?}"), "ApiKeyHash(..)");
    assert_eq!(format!("{h:#?}"), "ApiKeyHash(..)");
    let _ = k.take_plaintext();
    assert_eq!(before, format!("{k:?}{k:#?}"));
}

assert_not_impl!(ApiKeyHash: Clone);
assert_not_impl!(ApiKeyHash: Copy);
assert_not_impl!(ApiKeyHash: PartialEq);
assert_not_impl!(ApiKeyHash: Default);
assert_not_impl!(ApiKeyHash: fmt::Display);
assert_not_impl!(ApiKeyHash: From<[u8; 32]>);
assert_not_impl!(ApiKeyHash: From<ApiKeyValue>);
assert_not_impl!(ApiKeyHash: From<SecretString>);

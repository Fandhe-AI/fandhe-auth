//! 発行の戻り値の試験（`AMTH-16`）。完全な鍵の形の固定の文字列は書かず、失敗時にも値を出さない。

use super::format_tests::{FailingRng, Recording};
use super::*;
use crate::ports::fixed::FixedRng;

fn prefix() -> ApiKeyPrefix {
    ApiKeyPrefix::new("tstkey").unwrap()
}

#[test]
fn amth16_plaintext_is_taken_only_once() {
    let sha = Recording::new();
    let mut k = issue(&prefix(), &FixedRng::new(1), &sha).unwrap();
    let first = k.take_plaintext().expect("first take yields the value");
    assert!(ApiKeyValue::parse(first.expose(), &prefix(), &sha).is_ok());
    assert!(k.take_plaintext().is_none());
    assert!(k.take_plaintext().is_none());
}

#[test]
fn amth16_holder_keeps_nothing_after_take() {
    let sha = Recording::new();
    let mut k = issue(&prefix(), &FixedRng::new(2), &sha).unwrap();
    assert!(k.value.is_some());
    let _ = k.take_plaintext();
    assert!(k.value.is_none());
}

#[test]
fn amth16_debug_is_fixed_before_and_after_take() {
    #[derive(Debug)]
    struct Wrap(IssuedApiKey);
    let sha = Recording::new();
    let mut k = issue(&prefix(), &FixedRng::new(3), &sha).unwrap();
    let before = format!("{k:?}{k:#?}");
    let plain = k.take_plaintext().unwrap();
    let after = format!("{k:?}{k:#?}");
    assert_eq!(before, after);
    let body = plain.expose();
    let pl = prefix().as_str().len();
    assert!(!before.contains(&body[pl + 1..pl + 8]));
    let w = Wrap(issue(&prefix(), &FixedRng::new(4), &sha).unwrap());
    let shown = format!("{w:?}");
    assert!(shown.contains("<redacted>"));
    assert!(w.0.value.is_some());
}

#[test]
fn amth16_rng_failure_issues_nothing() {
    let sha = Recording::new();
    let r = issue(&prefix(), &FailingRng(RngError::Unavailable), &sha);
    assert!(r.is_err());
    assert_eq!(sha.calls(), 0);
}

#[test]
fn amth16_each_issue_yields_its_own_plaintext() {
    let sha = Recording::new();
    let a = issue(&prefix(), &FixedRng::new(10), &sha)
        .unwrap()
        .take_plaintext()
        .unwrap();
    let b = issue(&prefix(), &FixedRng::new(11), &sha)
        .unwrap()
        .take_plaintext()
        .unwrap();
    assert!(a.expose() != b.expose(), "plaintexts must differ");
}

assert_not_impl!(IssuedApiKey: Clone);
assert_not_impl!(IssuedApiKey: Copy);
assert_not_impl!(IssuedApiKey: PartialEq);
assert_not_impl!(IssuedApiKey: Default);
assert_not_impl!(IssuedApiKey: fmt::Display);
assert_not_impl!(IssuedApiKey: core::ops::Deref);
assert_not_impl!(IssuedApiKey: AsRef<str>);
assert_not_impl!(IssuedApiKey: From<ApiKeyValue>);
assert_not_impl!(IssuedApiKey: From<SecretString>);
assert_not_impl!(IssuedApiKey: From<String>);
assert_not_impl!(SecretString: From<IssuedApiKey>);
assert_not_impl!(ApiKeyValue: Copy);

const _: fn(&mut IssuedApiKey) -> Option<SecretString> = IssuedApiKey::take_plaintext;

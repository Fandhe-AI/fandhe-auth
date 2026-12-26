//! `state` の Cookie の名前と値の試験（`OCL-49`・`CSRF-49`）。全て偽の口〔モック〕で、ブラウザは通さない。
//! 通っても満たしたことにならない（`ACPT-7`・`CG-2`）。失敗の表示に値を出さない。

use std::collections::HashSet;
use std::hash::{DefaultHasher, Hasher};
use std::sync::atomic::{AtomicUsize, Ordering};

use super::super::request_values::{RequestState, base64url};
use super::*;

/// 任意の長さを受ける偽の SHA-256。暗号の強さは持たない。
struct FakeSha;

impl Sha256Port for FakeSha {
    fn digest(&self, input: &[u8]) -> [u8; 32] {
        let mut out = [0; 32];
        for (lane, chunk) in (0u8..).zip(out.chunks_mut(8)) {
            let mut hasher = DefaultHasher::new();
            hasher.write_u8(lane);
            hasher.write(input);
            chunk.copy_from_slice(&hasher.finish().to_be_bytes());
        }
        out
    }
}

/// 呼び出しごとに違う値を返す偽の乱数。
#[derive(Default)]
struct CountingRandom(AtomicUsize);

impl RandomSource for CountingRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RandomFailed> {
        let n = self.0.fetch_add(1, Ordering::SeqCst) + 1;
        buf.fill(0xfb);
        buf[..8].copy_from_slice(&(n as u64).to_be_bytes());
        Ok(())
    }
}

struct FailingRandom;

impl RandomSource for FailingRandom {
    fn fill(&self, _: &mut [u8]) -> Result<(), RandomFailed> {
        Err(RandomFailed)
    }
}

fn secret(value: impl Into<String>) -> SecretString {
    SecretString::new(value.into())
}

/// 接頭辞の後ろが 12 文字の base64url で、全体が Cookie の名前に使える文字だけか。
fn well_formed(name: &str) -> bool {
    name.strip_prefix("__Host-fandhe-state-")
        .is_some_and(|tag| {
            tag.len() == 12
                && tag
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

#[test]
fn ocl49_name_is_prefix_and_short_tag() {
    let name = StateCookieName::derive(&secret("a".repeat(32)), &FakeSha);
    assert!(well_formed(name.as_str()));
}

#[test]
fn ocl49_name_is_deterministic_and_distinct_per_state() {
    let derive = |i: usize| {
        let state = secret(format!("state-{i}"));
        StateCookieName::derive(&state, &FakeSha)
            .as_str()
            .to_owned()
    };
    let names: HashSet<String> = (0..100).map(derive).collect();
    assert_eq!(names.len(), 100);
    assert!((0..100).all(|i| names.contains(&derive(i))));
}

#[test]
fn ocl49_started_state_and_presented_value_give_the_same_name() {
    let state = RequestState::generate(&CountingRandom::default()).unwrap();
    let presented = secret(state.expose());
    assert!(
        state.cookie_name(&FakeSha).as_str()
            == StateCookieName::derive(&presented, &FakeSha).as_str()
    );
}

#[test]
fn csrf49_state_is_in_neither_name_nor_value() {
    let random = CountingRandom::default();
    let state = RequestState::generate(&random).unwrap();
    let name = state.cookie_name(&FakeSha);
    let value = BrowserBindingValue::generate(&random).unwrap();
    // 名前は `state` のダイジェストの先頭 9 バイトだけから導く（`state` の一部を名前に出さない）。
    let digest = FakeSha.digest(state.expose().as_bytes());
    let expected = format!("__Host-fandhe-state-{}", base64url(&digest[..9]));
    assert!(name.as_str() == expected);
    assert!(!value.0.expose().contains(state.expose()));
}

#[test]
fn name_shape_does_not_depend_on_the_presented_value() {
    let long = "x".repeat(100_000);
    for input in [
        "",
        ";",
        "=",
        "a; b=c",
        "\r\n",
        "\u{3042}",
        "\0",
        long.as_str(),
    ] {
        let name = StateCookieName::derive(&secret(input), &FakeSha);
        assert!(well_formed(name.as_str()), "input len={}", input.len());
    }
}

#[test]
fn csrf49_value_is_fresh_lower_hex_from_one_draw() {
    let random = CountingRandom::default();
    let mut seen = HashSet::new();
    for n in 1..=100 {
        let value = BrowserBindingValue::generate(&random).unwrap();
        let value = value.0.expose();
        assert_eq!(random.0.load(Ordering::SeqCst), n);
        assert_eq!(value.len(), 32);
        assert!(
            value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        assert!(seen.insert(value.to_owned()));
    }
}

#[test]
fn no_value_when_random_fails() {
    assert!(BrowserBindingValue::generate(&FailingRandom).is_err());
}

#[test]
fn secr11_debug_shows_no_inner_value() {
    let name = StateCookieName::derive(&secret("s"), &FakeSha);
    assert_eq!(format!("{name:?}"), "StateCookieName(<redacted>)");
    let value = BrowserBindingValue::generate(&CountingRandom::default()).unwrap();
    assert_eq!(format!("{value:?}"), "BrowserBindingValue(<redacted>)");
}

// CSRF-49・DPOL-32: 受ける範囲は 1〜600 秒で、既定は 600 秒。
#[test]
fn csrf49_max_age_accepts_only_one_to_six_hundred_seconds() {
    for secs in [0, 601, u32::MAX] {
        assert_eq!(StateCookieMaxAge::new(secs), None, "{secs}");
    }
    for secs in [1, 600] {
        assert_eq!(StateCookieMaxAge::new(secs), Some(StateCookieMaxAge(secs)));
    }
    assert_eq!(StateCookieMaxAge::default(), StateCookieMaxAge(600));
}

// OCL-49: 期限は開始の時刻に有効時間を足した値で、表せなければ作らない。
#[test]
fn ocl49_expires_at_adds_the_max_age_and_rejects_overflow() {
    let age = StateCookieMaxAge::new(30).unwrap();
    assert_eq!(age.expires_at(1_000), Some(1_030));
    assert_eq!(StateCookieMaxAge::default().expires_at(1_000), Some(1_600));
    assert_eq!(age.expires_at(i64::MAX - 30), Some(i64::MAX));
    assert_eq!(age.expires_at(i64::MAX - 29), None);
}

// CSRF-49: 発行値の属性は固定で、`Domain` を持たず、有効時間の既定は 10 分。
#[test]
fn csrf49_issued_value_has_exact_attributes() {
    let name = StateCookieName::derive(&secret("s"), &FakeSha);
    let value = BrowserBindingValue::generate(&CountingRandom::default()).unwrap();
    let header =
        StateSetCookieValue::issue(&name, &value, StateCookieMaxAge::default()).into_secret();
    let expected = format!(
        "{}={}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=600",
        name.as_str(),
        value.0.expose()
    );
    assert!(header.expose() == expected, "header differs");
    assert!(!header.expose().contains("Domain"));
}

// CSRF-49: 消去値は発行と同じ名前と属性で、値が空、`Max-Age=0`。
#[test]
fn csrf49_clear_value_is_empty_with_max_age_zero() {
    let name = StateCookieName::derive(&secret("s"), &FakeSha);
    let header = StateSetCookieValue::clear(&name).into_secret();
    let expected = format!(
        "{}=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0",
        name.as_str()
    );
    assert!(header.expose() == expected, "header differs");
}

#[test]
fn secr11_debug_shows_no_cookie_value() {
    let name = StateCookieName::derive(&secret("s"), &FakeSha);
    let value = BrowserBindingValue::generate(&CountingRandom::default()).unwrap();
    for header in [
        StateSetCookieValue::issue(&name, &value, StateCookieMaxAge::default()),
        StateSetCookieValue::clear(&name),
    ] {
        assert_eq!(format!("{header:?}"), "StateSetCookieValue(<redacted>)");
        assert_eq!(format!("{header:#?}"), "StateSetCookieValue(<redacted>)");
    }
}

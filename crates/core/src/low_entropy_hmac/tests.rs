//! `low_entropy_hmac` の単体試験（`SECR-34`・`SECR-11`）。値と鍵は実行時に作り、固定の秘密値を書かない。

use std::sync::Mutex;

use fandhe_auth_secret::SecretString;
use ring::hmac;

use super::{
    LowEntropyHmac, LowEntropyHmacError, LowEntropyKind, LowEntropyMacPort, LowEntropyMacPortFailed,
};
use crate::ports::Rng;
use crate::ports::fixed::FixedRng;

struct RingMac(hmac::Key);

impl RingMac {
    fn from_seed(seed: u64) -> (Self, [u8; 32]) {
        let rng = FixedRng::new(seed);
        let mut k = [0u8; 32];
        rng.fill(&mut k).expect("fixed rng does not fail");
        (Self(hmac::Key::new(hmac::HMAC_SHA256, &k)), k)
    }
}

impl LowEntropyMacPort for RingMac {
    fn mac_sha256(&self, parts: &[&[u8]]) -> Result<[u8; 32], LowEntropyMacPortFailed> {
        let mut ctx = hmac::Context::with_key(&self.0);
        for p in parts {
            ctx.update(p);
        }
        let t = ctx.sign();
        let mut out = [0u8; 32];
        out.copy_from_slice(t.as_ref());
        Ok(out)
    }
}

/// 呼び出しの回数と、入力が期待と一致したかだけを記録する口（入力の本体は残さない。`SECR-23`）。
struct RecordingMac {
    inner: RingMac,
    expected: Option<(&'static [u8], SecretString)>,
    calls: Mutex<Vec<bool>>,
}

impl RecordingMac {
    fn new(inner: RingMac, expected: Option<(&'static [u8], SecretString)>) -> Self {
        Self {
            inner,
            expected,
            calls: Mutex::new(Vec::new()),
        }
    }
}

impl LowEntropyMacPort for RecordingMac {
    fn mac_sha256(&self, parts: &[&[u8]]) -> Result<[u8; 32], LowEntropyMacPortFailed> {
        let matched = self.expected.as_ref().is_some_and(|(purpose, v)| {
            let want = expected_input(purpose, v.expose().as_bytes());
            parts.iter().flat_map(|p| p.iter()).eq(want.iter())
        });
        self.calls.lock().expect("lock").push(matched);
        self.inner.mac_sha256(parts)
    }
}

struct FailingMac;

impl LowEntropyMacPort for FailingMac {
    fn mac_sha256(&self, _parts: &[&[u8]]) -> Result<[u8; 32], LowEntropyMacPortFailed> {
        Err(LowEntropyMacPortFailed)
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

assert_not_impl!(LowEntropyHmac: core::fmt::Display);
assert_not_impl!(LowEntropyHmac: Clone);
assert_not_impl!(LowEntropyHmac: PartialEq);
assert_not_impl!(LowEntropyHmac: core::hash::Hash);
// SECR-10・SECR-29: 鍵を持つ試験用の口は、値が出る trait を実装しない。
assert_not_impl!(RingMac: core::fmt::Debug);
assert_not_impl!(RingMac: core::fmt::Display);
assert_not_impl!(RingMac: Clone);
assert_not_impl!(RecordingMac: core::fmt::Debug);
assert_not_impl!(RecordingMac: core::fmt::Display);
assert_not_impl!(RecordingMac: Clone);

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn secret(s: &str) -> SecretString {
    SecretString::new(s.to_owned())
}

fn eight_digits(rng: &FixedRng) -> String {
    let mut b = [0u8; 8];
    rng.fill(&mut b).expect("fixed rng does not fail");
    b.iter().map(|x| char::from(b'0' + x % 10)).collect()
}

fn user_code_like(rng: &FixedRng) -> String {
    use crate::device_authorization::user_code::USER_CODE_ALPHABET as A;
    let mut b = [0u8; 8];
    rng.fill(&mut b).expect("fixed rng does not fail");
    let s: String = b
        .iter()
        .map(|x| char::from(A[usize::from(*x) % A.len()]))
        .collect();
    format!("{}-{}", &s[..4], &s[4..])
}

fn expected_input(purpose: &[u8], value: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    for p in [purpose, value] {
        v.extend_from_slice(&u32::try_from(p.len()).expect("small").to_be_bytes());
        v.extend_from_slice(p);
    }
    v
}

#[test]
fn digest_is_real_hmac_over_length_prefixed_input() {
    let (port, key) = RingMac::from_seed(1);
    let text = eight_digits(&FixedRng::new(101));
    let v = secret(&text);
    let h = LowEntropyHmac::of(LowEntropyKind::Confirmation, &v, &port).expect("ok");
    let input = expected_input(super::CONFIRMATION_PURPOSE, text.as_bytes());
    let want = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &key), &input);
    assert!(
        h.as_bytes().as_slice() == want.as_ref(),
        "must equal HMAC-SHA-256"
    );
    assert!(
        h.kind() == LowEntropyKind::Confirmation,
        "kind must be kept"
    );
}

#[test]
fn digest_is_not_keyless_sha256() {
    let (port, _) = RingMac::from_seed(2);
    let text = user_code_like(&FixedRng::new(102));
    let h = LowEntropyHmac::of(LowEntropyKind::UserCode, &secret(&text), &port).expect("ok");
    for input in [
        text.as_bytes().to_vec(),
        expected_input(super::USER_CODE_PURPOSE, text.as_bytes()),
    ] {
        let d = ring::digest::digest(&ring::digest::SHA256, &input);
        assert!(h.as_bytes().as_slice() != d.as_ref(), "must be keyed");
    }
}

#[test]
fn different_keys_give_different_digests() {
    let (a, _) = RingMac::from_seed(3);
    let (b, _) = RingMac::from_seed(4);
    let v = secret(&eight_digits(&FixedRng::new(103)));
    let x = LowEntropyHmac::of(LowEntropyKind::UserCode, &v, &a).expect("ok");
    let y = LowEntropyHmac::of(LowEntropyKind::UserCode, &v, &b).expect("ok");
    assert!(!x.same_as(&y), "key must change the digest");
}

#[test]
fn kinds_are_separated_and_deterministic() {
    let (port, _) = RingMac::from_seed(5);
    let v = secret(&eight_digits(&FixedRng::new(104)));
    let u1 = LowEntropyHmac::of(LowEntropyKind::UserCode, &v, &port).expect("ok");
    let u2 = LowEntropyHmac::of(LowEntropyKind::UserCode, &v, &port).expect("ok");
    let c = LowEntropyHmac::of(LowEntropyKind::Confirmation, &v, &port).expect("ok");
    assert!(
        u1.same_as(&u2),
        "same key, value, kind must be deterministic"
    );
    assert!(u1.as_bytes() != c.as_bytes(), "kind must change the digest");
    assert!(!u1.same_as(&c), "different kind must not match");
}

#[test]
fn port_is_called_once_with_whole_input() {
    let (inner, _) = RingMac::from_seed(6);
    let text = user_code_like(&FixedRng::new(105));
    let port = RecordingMac::new(inner, Some((super::USER_CODE_PURPOSE, secret(&text))));
    let _ = LowEntropyHmac::of(LowEntropyKind::UserCode, &secret(&text), &port).expect("ok");
    let calls = port.calls.lock().expect("lock");
    assert!(calls.len() == 1, "port must be called exactly once");
    assert!(calls[0], "input must be length-prefixed purpose and value");
}

#[test]
fn empty_value_is_rejected_without_calling_port() {
    let (inner, _) = RingMac::from_seed(7);
    let port = RecordingMac::new(inner, None);
    let r = LowEntropyHmac::of(LowEntropyKind::UserCode, &secret(""), &port);
    assert!(
        matches!(r, Err(LowEntropyHmacError::InvalidInput)),
        "empty is invalid"
    );
    assert!(
        port.calls.lock().expect("lock").is_empty(),
        "port must not be called"
    );
}

#[test]
fn port_failure_is_unavailable_with_no_fallback() {
    let r = LowEntropyHmac::of(
        LowEntropyKind::Confirmation,
        &secret(&eight_digits(&FixedRng::new(106))),
        &FailingMac,
    );
    assert!(
        matches!(r, Err(LowEntropyHmacError::Unavailable)),
        "fail closed"
    );
    assert!(
        format!("{:?}", LowEntropyMacPortFailed) == "LowEntropyMacPortFailed",
        "failure debug is fixed"
    );
}

#[test]
fn debug_output_is_fixed_and_leaks_nothing() {
    let (port, key) = RingMac::from_seed(8);
    let text = eight_digits(&FixedRng::new(107));
    let v = secret(&text);
    let h = LowEntropyHmac::of(LowEntropyKind::Confirmation, &v, &port).expect("ok");
    let digest_hex = hex(h.as_bytes());
    #[derive(Debug)]
    #[allow(dead_code, reason = "only the Debug output is inspected")]
    struct Holder(LowEntropyHmac);
    let holder = Holder(h);
    for out in [format!("{:?}", holder.0), format!("{:#?}", holder.0)] {
        assert!(out == "LowEntropyHmac(..)", "debug must be fixed");
    }
    let nested = format!("{holder:?}");
    assert!(
        nested == "Holder(LowEntropyHmac(..))",
        "nested debug must stay fixed"
    );
    assert!(
        !nested.contains(&digest_hex) && !nested.contains(&hex(&key)) && !nested.contains(&text),
        "no digest, key, or value in debug"
    );
}

#[test]
fn stored_form_holds_no_plaintext_for_low_entropy_values() {
    let (port, key) = RingMac::from_seed(9);
    let rng = FixedRng::new(10);
    let mut seen = std::collections::HashSet::new();
    for i in 0..1000 {
        let (kind, text) = if i % 2 == 0 {
            (LowEntropyKind::Confirmation, eight_digits(&rng))
        } else {
            (LowEntropyKind::UserCode, user_code_like(&rng))
        };
        let h = LowEntropyHmac::of(kind, &secret(&text), &port).expect("ok");
        let d = h.as_bytes();
        assert!(d.len() == 32, "stored form is 32 bytes");
        assert!(!contains(d, text.as_bytes()), "value must not appear");
        assert!(
            !hex(d).contains(&hex(text.as_bytes())),
            "hex of value must not appear"
        );
        assert!(!contains(d, &key), "key must not appear");
        assert!(!hex(d).contains(&hex(&key)), "hex of key must not appear");
        seen.insert((kind == LowEntropyKind::UserCode, text, *d));
    }
    let digests: std::collections::HashSet<_> = seen.iter().map(|(_, _, d)| *d).collect();
    assert!(
        digests.len() == seen.len(),
        "distinct inputs give distinct digests"
    );
}

#[test]
fn matches_stored_and_same_as() {
    let (port, _) = RingMac::from_seed(11);
    let v = secret(&eight_digits(&FixedRng::new(108)));
    let a = LowEntropyHmac::of(LowEntropyKind::UserCode, &v, &port).expect("ok");
    let b = LowEntropyHmac::of(LowEntropyKind::UserCode, &v, &port).expect("ok");
    let other = LowEntropyHmac::of(LowEntropyKind::Confirmation, &v, &port).expect("ok");
    let mut flipped = *a.as_bytes();
    flipped[31] ^= 1;
    assert!(a.matches_stored(b.as_bytes()), "same value matches");
    assert!(
        !a.matches_stored(&flipped),
        "one bit difference must not match"
    );
    assert!(a.same_as(&b), "same kind and value");
    assert!(!a.same_as(&other), "different kind must not match");
}

#[test]
fn kinds_are_only_low_entropy_values() {
    // 網羅の match: 列挙子を足すと更新を強いる。高エントロピーの種類（HighEntropyKind）とは別の型。
    for k in [
        LowEntropyKind::UserCode,
        LowEntropyKind::Confirmation,
        LowEntropyKind::DeliveredLoginCode,
        LowEntropyKind::RecoveryConfirmationCode,
    ] {
        // 後ろの 2 つは storage-forms の分母（8）の外で、行番号を持たない。
        let _row = match k {
            LowEntropyKind::UserCode => Some(7),
            LowEntropyKind::Confirmation => Some(8),
            LowEntropyKind::DeliveredLoginCode | LowEntropyKind::RecoveryConfirmationCode => None,
        };
    }
}

// SECR-34・LIFE-16: 確認コードの保存と照会（#691）。
mod confirmation_store;

// DGRT-18: 表記の揺れた入力でのユーザーコードの照会（#1298）。
mod user_code_lookup;

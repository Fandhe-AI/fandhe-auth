//! 保存の形の試験（TASK-764 2/10。`AMTH-9`・`AUDB-76`・`SECR-34`・`SECR-11`）。値と鍵は実行時に作り、固定の秘密値を書かない。

use std::sync::Mutex;

use fandhe_auth_secret::SecretString;
use ring::hmac;

use super::{
    CodeFormat, DeliveredCode, DeliveredCodePurpose, StoreCodeError, StoredCodeDigest,
    generate_code,
};
use crate::auth_config::AuthConfig;
use crate::low_entropy_hmac::{
    LowEntropyHmac, LowEntropyKind, LowEntropyMacPort, LowEntropyMacPortFailed,
};
use crate::ports::Rng;
use crate::ports::fixed::FixedRng;

struct RingMac(hmac::Key);

impl RingMac {
    fn from_seed(seed: u64) -> Self {
        let rng = FixedRng::new(seed);
        let mut k = [0u8; 32];
        rng.fill(&mut k).expect("fixed rng does not fail");
        Self(hmac::Key::new(hmac::HMAC_SHA256, &k))
    }
}

impl LowEntropyMacPort for RingMac {
    fn mac_sha256(&self, parts: &[&[u8]]) -> Result<[u8; 32], LowEntropyMacPortFailed> {
        let mut ctx = hmac::Context::with_key(&self.0);
        for p in parts {
            ctx.update(p);
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(ctx.sign().as_ref());
        Ok(out)
    }
}

/// 呼び出しの回数と、入力が期待と一致したかだけを記録する（入力の本体は残さない）。
struct RecordingMac {
    inner: RingMac,
    purpose: &'static [u8],
    expected: SecretString,
    calls: Mutex<Vec<bool>>,
}

impl LowEntropyMacPort for RecordingMac {
    fn mac_sha256(&self, parts: &[&[u8]]) -> Result<[u8; 32], LowEntropyMacPortFailed> {
        let mut want = Vec::new();
        for p in [self.purpose, self.expected.expose().as_bytes()] {
            want.extend_from_slice(&u32::try_from(p.len()).expect("small").to_be_bytes());
            want.extend_from_slice(p);
        }
        let matched = parts.iter().flat_map(|p| p.iter()).eq(want.iter());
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

assert_not_impl!(StoredCodeDigest: Clone);
assert_not_impl!(StoredCodeDigest: PartialEq);
assert_not_impl!(StoredCodeDigest: core::hash::Hash);
assert_not_impl!(StoredCodeDigest: core::fmt::Display);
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

fn code(seed: u64) -> DeliveredCode {
    let f = CodeFormat::from_config(&AuthConfig::new()).expect("default format");
    generate_code(&f, &FixedRng::new(seed)).expect("generate")
}

fn digest(
    c: &DeliveredCode,
    p: DeliveredCodePurpose,
    port: &dyn LowEntropyMacPort,
) -> StoredCodeDigest {
    c.digest_for_storage(p, port).expect("store")
}

#[test]
fn digest_is_deterministic_and_matches_low_entropy_hmac() {
    let port = RingMac::from_seed(1);
    let c = code(100);
    let d = digest(&c, DeliveredCodePurpose::Login, &port);
    let again =
        LowEntropyHmac::of(LowEntropyKind::DeliveredLoginCode, &c.value, &port).expect("ok");
    assert!(again.matches_stored(d.as_bytes()), "must be deterministic");
    assert!(d.purpose() == DeliveredCodePurpose::Login, "purpose kept");
}

#[test]
fn purposes_are_separated() {
    let port = RingMac::from_seed(2);
    let c = code(101);
    let login = digest(&c, DeliveredCodePurpose::Login, &port);
    let rec = digest(&c, DeliveredCodePurpose::RecoveryConfirmation, &port);
    assert!(
        login.as_bytes() != rec.as_bytes(),
        "purpose must change digest"
    );
    for k in [LowEntropyKind::UserCode, LowEntropyKind::Confirmation] {
        let other = LowEntropyHmac::of(k, &c.value, &port).expect("ok");
        assert!(
            !other.matches_stored(login.as_bytes()),
            "other kind must not match"
        );
        assert!(
            !other.matches_stored(rec.as_bytes()),
            "other kind must not match"
        );
    }
}

#[test]
fn digest_is_keyed() {
    let c = code(102);
    let a = digest(&c, DeliveredCodePurpose::Login, &RingMac::from_seed(3));
    let b = digest(&c, DeliveredCodePurpose::Login, &RingMac::from_seed(4));
    assert!(a.as_bytes() != b.as_bytes(), "key must change digest");
    let plain = ring::digest::digest(&ring::digest::SHA256, c.expose().as_bytes());
    assert!(
        a.as_bytes().as_slice() != plain.as_ref(),
        "must not be keyless SHA-256"
    );
}

#[test]
fn port_is_called_once_with_length_prefixed_input() {
    let c = code(103);
    let purpose: &'static [u8] = b"fandhe-auth/low-entropy/recovery-confirmation-code/v1";
    let port = RecordingMac {
        inner: RingMac::from_seed(5),
        purpose,
        expected: SecretString::new(c.expose().to_owned()),
        calls: Mutex::new(Vec::new()),
    };
    let _ = digest(&c, DeliveredCodePurpose::RecoveryConfirmation, &port);
    let calls = port.calls.lock().expect("lock");
    assert!(calls.len() == 1, "port must be called exactly once");
    assert!(calls[0], "input must be length-prefixed purpose and value");
}

#[test]
fn stored_form_holds_no_plaintext() {
    let port = RingMac::from_seed(6);
    let f = CodeFormat::from_config(&AuthConfig::new()).expect("format");
    for i in 0..1000u64 {
        let c = generate_code(&f, &FixedRng::new(10_000 + i)).expect("generate");
        let p = if i % 2 == 0 {
            DeliveredCodePurpose::Login
        } else {
            DeliveredCodePurpose::RecoveryConfirmation
        };
        let d = digest(&c, p, &port);
        let text = c.expose();
        let dh = hex(d.as_bytes());
        assert!(
            !contains(d.as_bytes(), text.as_bytes()),
            "value must not appear"
        );
        assert!(
            !dh.contains(&hex(text.as_bytes())),
            "hex of value must not appear"
        );
        let out = format!("{d:?}");
        assert!(out == "StoredCodeDigest(..)", "debug must be fixed");
        assert!(
            !out.contains(&dh) && !out.contains(text),
            "debug must not leak"
        );
    }
}

#[test]
fn port_failure_is_unavailable_without_fallback() {
    let r = code(104).digest_for_storage(DeliveredCodePurpose::Login, &FailingMac);
    assert!(matches!(r, Err(StoreCodeError::Unavailable)), "fail closed");
    assert!(format!("{:?}", StoreCodeError::Unavailable) == "StoreCodeError::Unavailable");
    assert!(StoreCodeError::InvalidInput.to_string() == "code storage failed: invalid input");
}

#[test]
fn purpose_maps_one_to_one() {
    let mut kinds = Vec::new();
    for p in [
        DeliveredCodePurpose::Login,
        DeliveredCodePurpose::RecoveryConfirmation,
    ] {
        kinds.push(match p {
            DeliveredCodePurpose::Login => (p.kind(), LowEntropyKind::DeliveredLoginCode),
            DeliveredCodePurpose::RecoveryConfirmation => {
                (p.kind(), LowEntropyKind::RecoveryConfirmationCode)
            }
        });
    }
    assert!(kinds.iter().all(|(a, b)| a == b), "mapping must match");
    assert!(kinds[0].0 != kinds[1].0, "mapping must be injective");
}

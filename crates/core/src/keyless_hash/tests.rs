//! `keyless_hash` の単体試験（`SECR-1`・`SECR-34`・`SECR-11`）。値は実行時に作り、固定の秘密値を書かない。

use std::cell::RefCell;

use fandhe_auth_secret::SecretString;

use super::{HighEntropyKind, KeylessSha256Hash};
use crate::dpop::base64url;
use crate::dpop::thumbprint::Sha256Port;
use crate::ports::Rng;
use crate::ports::fixed::FixedRng;

struct RingSha;

impl Sha256Port for RingSha {
    fn digest(&self, input: &[u8]) -> [u8; 32] {
        let d = ring::digest::digest(&ring::digest::SHA256, input);
        let mut out = [0u8; 32];
        out.copy_from_slice(d.as_ref());
        out
    }
}

/// 呼び出しの入力を記録する口。
struct RecordingSha(RefCell<Vec<Vec<u8>>>);

impl Sha256Port for RecordingSha {
    fn digest(&self, input: &[u8]) -> [u8; 32] {
        self.0.borrow_mut().push(input.to_vec());
        RingSha.digest(input)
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

assert_not_impl!(KeylessSha256Hash: core::fmt::Display);
assert_not_impl!(KeylessSha256Hash: Clone);
assert_not_impl!(KeylessSha256Hash: PartialEq);
assert_not_impl!(KeylessSha256Hash: core::hash::Hash);

fn random_bytes(rng: &FixedRng) -> [u8; 16] {
    let mut b = [0u8; 16];
    rng.fill(&mut b).expect("fixed rng does not fail");
    b
}

fn make_value(rng: &FixedRng) -> (SecretString, [u8; 16]) {
    let raw = random_bytes(rng);
    (SecretString::new(base64url::encode(&raw)), raw)
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn digest_is_sha256_of_whole_value() {
    let rng = FixedRng::new(1);
    let (v, _) = make_value(&rng);
    let h = KeylessSha256Hash::of(HighEntropyKind::Refresh, &v, &RingSha).expect("non-empty");
    let want = RingSha.digest(v.expose().as_bytes());
    assert!(
        *h.as_bytes() == want,
        "digest must equal SHA-256 of the whole value"
    );
    assert!(h.kind() == HighEntropyKind::Refresh, "kind must be kept");
}

#[test]
fn port_is_called_once_with_whole_value() {
    let rng = FixedRng::new(2);
    let (v, _) = make_value(&rng);
    let port = RecordingSha(RefCell::new(Vec::new()));
    let _ = KeylessSha256Hash::of(HighEntropyKind::Invitation, &v, &port).expect("non-empty");
    let calls = port.0.borrow();
    assert!(calls.len() == 1, "port must be called exactly once");
    assert!(
        calls[0].as_slice() == v.expose().as_bytes(),
        "port input must be the whole value"
    );
}

#[test]
fn empty_value_is_rejected_without_calling_port() {
    let port = RecordingSha(RefCell::new(Vec::new()));
    let r = KeylessSha256Hash::of(
        HighEntropyKind::Authorization,
        &SecretString::new(String::new()),
        &port,
    );
    assert!(r.is_none(), "empty value must not be hashed");
    assert!(port.0.borrow().is_empty(), "port must not be called");
}

#[test]
fn debug_output_is_fixed_and_leaks_nothing() {
    let rng = FixedRng::new(3);
    let (v, raw) = make_value(&rng);
    let h = KeylessSha256Hash::of(HighEntropyKind::Refresh, &v, &RingSha).expect("non-empty");
    #[derive(Debug)]
    #[allow(dead_code, reason = "only the Debug output is inspected")]
    struct Holder(KeylessSha256Hash);
    let digest_hex = hex(h.as_bytes());
    let digest_b64 = base64url::encode(h.as_bytes());
    let holder = Holder(h);
    for out in [format!("{:?}", holder.0), format!("{:#?}", holder.0)] {
        assert!(
            out == "KeylessSha256Hash(..)",
            "debug must be the fixed string"
        );
    }
    let nested = format!("{holder:?}");
    assert!(
        nested == "Holder(KeylessSha256Hash(..))",
        "nested debug must stay fixed"
    );
    for s in [format!("{:?}", holder.0), nested] {
        assert!(
            !s.contains(&digest_hex) && !s.contains(&digest_b64),
            "no digest in debug"
        );
        assert!(
            !s.contains(v.expose()) && !s.contains(&hex(&raw)),
            "no value in debug"
        );
    }
}

#[test]
fn stored_form_holds_no_plaintext_or_reversible_form() {
    let rng = FixedRng::new(4);
    let mut seen = std::collections::HashSet::new();
    for _ in 0..1000 {
        let (v, raw) = make_value(&rng);
        let h = KeylessSha256Hash::of(HighEntropyKind::Refresh, &v, &RingSha).expect("non-empty");
        let d = h.as_bytes();
        assert!(d.len() == 32, "stored form is 32 bytes");
        assert!(!contains(d, raw.as_slice()), "raw bytes must not appear");
        assert!(
            !contains(d, v.expose().as_bytes()),
            "base64url value must not appear"
        );
        assert!(!contains(d, &raw[..4]), "raw prefix must not appear");
        assert!(!hex(d).contains(&hex(&raw)), "hex form must not appear");
        assert!(seen.insert(*d), "digests must be distinct");
    }
    assert!(seen.len() == 1000, "1000 values give 1000 digests");
}

#[test]
fn matches_stored_and_same_as() {
    let rng = FixedRng::new(5);
    let (v, _) = make_value(&rng);
    let a = KeylessSha256Hash::of(HighEntropyKind::Refresh, &v, &RingSha).expect("non-empty");
    let b = KeylessSha256Hash::of(HighEntropyKind::Refresh, &v, &RingSha).expect("non-empty");
    let other_kind =
        KeylessSha256Hash::of(HighEntropyKind::Invitation, &v, &RingSha).expect("non-empty");
    let mut flipped = *a.as_bytes();
    flipped[31] ^= 1;
    assert!(a.matches_stored(b.as_bytes()), "same value matches");
    assert!(
        !a.matches_stored(&flipped),
        "one bit difference must not match"
    );
    assert!(a.same_as(&b), "same kind and value");
    assert!(!a.same_as(&other_kind), "different kind must not match");
}

#[test]
fn kinds_are_only_high_entropy_values() {
    // 網羅の match: 列挙子を足すと更新を強いる。低エントロピーの種類は無い。
    for k in [
        HighEntropyKind::Session,
        HighEntropyKind::Refresh,
        HighEntropyKind::Authorization,
        HighEntropyKind::Invitation,
        HighEntropyKind::RecoveryCodeSecret,
    ] {
        let _row = match k {
            HighEntropyKind::Session => 1,
            HighEntropyKind::Refresh => 2,
            HighEntropyKind::Authorization => 3,
            HighEntropyKind::Invitation => 5,
            HighEntropyKind::RecoveryCodeSecret => 6,
        };
    }
}

#[test]
fn recovery_code_secret_digest_is_sha256_of_secret_part_only() {
    use crate::db_contract::{PresentedRecoveryCode, PrincipalId, RecoveryCodeId};
    let rng = FixedRng::new(6);
    let (v, _) = make_value(&rng);
    let id_bytes = random_bytes(&rng);
    let principal_bytes = random_bytes(&rng);
    let code = PresentedRecoveryCode::new(
        PrincipalId::new(principal_bytes.to_vec()).expect("principal"),
        RecoveryCodeId::new(id_bytes.to_vec()).expect("id"),
        v,
    )
    .expect("code");
    let h = KeylessSha256Hash::of(HighEntropyKind::RecoveryCodeSecret, code.secret(), &RingSha)
        .expect("non-empty");
    let want = RingSha.digest(code.secret().expose().as_bytes());
    assert!(
        *h.as_bytes() == want,
        "digest must be SHA-256 of secret part only"
    );
    let mut joined = id_bytes.to_vec();
    joined.extend_from_slice(code.secret().expose().as_bytes());
    assert!(
        *h.as_bytes() != RingSha.digest(&joined),
        "id part must not be mixed in"
    );
    let mut with_principal = principal_bytes.to_vec();
    with_principal.extend_from_slice(code.secret().expose().as_bytes());
    assert!(
        *h.as_bytes() != RingSha.digest(&with_principal),
        "principal must not be mixed in"
    );
    let refresh = KeylessSha256Hash::of(HighEntropyKind::Refresh, code.secret(), &RingSha)
        .expect("non-empty");
    assert!(!h.same_as(&refresh), "different kind must not match");
}

#[test]
fn recovery_code_secret_stored_form_holds_no_plaintext() {
    let rng = FixedRng::new(7);
    let mut seen = std::collections::HashSet::new();
    for _ in 0..1000 {
        let (v, raw) = make_value(&rng);
        let h = KeylessSha256Hash::of(HighEntropyKind::RecoveryCodeSecret, &v, &RingSha)
            .expect("non-empty");
        let d = h.as_bytes();
        assert!(d.len() == 32, "stored form is 32 bytes");
        assert!(!contains(d, raw.as_slice()), "raw bytes must not appear");
        assert!(
            !contains(d, v.expose().as_bytes()),
            "encoded value must not appear"
        );
        assert!(!hex(d).contains(&hex(&raw)), "hex form must not appear");
        assert!(seen.insert(*d), "digests must be distinct");
    }
    assert!(seen.len() == 1000, "1000 values give 1000 digests");
}

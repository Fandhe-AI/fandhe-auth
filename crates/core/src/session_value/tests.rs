//! `session_value` の単体試験（`SESS-2`・`SECR-1`・`SECR-34`・`HOST-2`）。値は実行時に作り、固定の秘密値を書かない。

use std::cell::RefCell;

use ring::rand::{SecureRandom, SystemRandom};

use super::{
    IssuedSessionValue, SESSION_VALUE_CHARS, SESSION_VALUE_RANDOM_BYTES, issue_session_value,
    session_value_hash,
};
use crate::db_contract::SessionValueHash;
use crate::dpop::base64url;
use crate::dpop::thumbprint::Sha256Port;
use crate::ports::fixed::FixedRng;
use crate::ports::{Rng, RngError};
use fandhe_auth_secret::SecretString;

struct RingSha;

impl Sha256Port for RingSha {
    fn digest(&self, input: &[u8]) -> [u8; 32] {
        let d = ring::digest::digest(&ring::digest::SHA256, input);
        let mut out = [0u8; 32];
        out.copy_from_slice(d.as_ref());
        out
    }
}

/// 呼び出しの入力を記録する口。入力はセッション平文なので `SecretString` で持つ（SECR-30・SECR-33）。
struct RecordingSha(RefCell<Vec<SecretString>>);

impl RecordingSha {
    fn new() -> Self {
        Self(RefCell::new(Vec::new()))
    }
}

impl Sha256Port for RecordingSha {
    fn digest(&self, input: &[u8]) -> [u8; 32] {
        self.0.borrow_mut().push(SecretString::new(
            String::from_utf8_lossy(input).into_owned(),
        ));
        RingSha.digest(input)
    }
}

struct FailingRng;

impl Rng for FailingRng {
    fn fill(&self, _buf: &mut [u8]) -> Result<(), RngError> {
        Err(RngError::Unavailable)
    }
}

/// 本物の乱数（試験専用の `ring`）。
struct RealRng(SystemRandom);

impl Rng for RealRng {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        self.0.fill(buf).map_err(|_| RngError::Unavailable)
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

assert_not_impl!(IssuedSessionValue: core::fmt::Display);
assert_not_impl!(IssuedSessionValue: Clone);
assert_not_impl!(IssuedSessionValue: PartialEq);
assert_not_impl!(IssuedSessionValue: core::hash::Hash);

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn hashes_whole_plaintext_once() {
    let sha = RecordingSha::new();
    let mut issued = issue_session_value(&FixedRng::new(1), &sha).expect("rng ok");
    let plain = issued.take_plaintext().expect("first take");
    let calls = sha.0.borrow();
    assert!(calls.len() == 1, "sha must be called exactly once");
    assert!(
        calls[0].expose() == plain.expose(),
        "input must be the whole plaintext"
    );
    assert!(
        issued.hash().expose() == RingSha.digest(plain.expose().as_bytes()),
        "stored form is SHA-256 of the whole value"
    );
}

#[test]
fn presented_value_hashes_to_the_same_form() {
    let mut issued = issue_session_value(&FixedRng::new(2), &RingSha).expect("rng ok");
    let plain = issued.take_plaintext().expect("first take");
    let again = session_value_hash(&plain, &RingSha).expect("non-empty");
    assert!(again.expose() == issued.hash().expose(), "same form");
}

#[test]
fn plaintext_is_not_in_stored_form_or_debug() {
    let rng = FixedRng::new(3);
    let mut raw = [0u8; SESSION_VALUE_RANDOM_BYTES];
    // 同じ初期値の別の口で、発行と同じ生のバイト列を得る。
    FixedRng::new(3).fill(&mut raw).expect("fixed rng");
    let mut issued = issue_session_value(&rng, &RingSha).expect("rng ok");
    let debug_before = format!("{issued:?}");
    let plain = issued.take_plaintext().expect("first take");
    let h = issued.hash().expose();
    assert!(!contains(&h, &raw), "raw bytes must not be in the hash");
    assert!(
        !contains(&h, plain.expose().as_bytes()),
        "plaintext must not be in the hash"
    );
    assert!(
        !contains(hex(&h).as_bytes(), hex(&raw).as_bytes()),
        "hex of raw bytes must not be in the hash"
    );
    for dbg in [
        debug_before,
        format!("{issued:?}"),
        format!("{:?}", issued.hash()),
    ] {
        assert!(!dbg.contains(plain.expose()), "debug must not show value");
        assert!(!dbg.contains(&hex(&h)), "debug must not show the hash");
    }
}

#[test]
fn plaintext_is_taken_only_once() {
    let mut issued = issue_session_value(&FixedRng::new(4), &RingSha).expect("rng ok");
    assert!(issued.take_plaintext().is_some(), "first take");
    assert!(issued.take_plaintext().is_none(), "second take is None");
    let _h: SessionValueHash = issued.into_hash();
}

#[test]
fn length_and_alphabet() {
    let mut issued = issue_session_value(&FixedRng::new(5), &RingSha).expect("rng ok");
    let plain = issued.take_plaintext().expect("first take");
    let s = plain.expose();
    assert!(s.len() == SESSION_VALUE_CHARS, "43 chars without padding");
    assert!(
        s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'),
        "base64url alphabet only"
    );
    let decoded = base64url::decode(s.as_bytes()).expect("decodes");
    assert!(decoded.len() == SESSION_VALUE_RANDOM_BYTES, "32 bytes");
}

#[test]
fn rng_failure_makes_nothing_and_skips_sha() {
    let sha = RecordingSha::new();
    let r = issue_session_value(&FailingRng, &sha);
    assert!(r.is_err(), "rng failure must be returned");
    assert!(sha.0.borrow().is_empty(), "sha must not be called");
}

#[test]
fn no_collisions_in_1000_real_issues() {
    // ダンプ走査（#765・#766）の代わりではない。
    let rng = RealRng(SystemRandom::new());
    // 平文は生の文字列の集合に写さず、`SecretString` のまま明示的に比べる（SECR-10・SECR-30・SECR-33）。
    let mut plains: Vec<SecretString> = Vec::new();
    let mut hashes = std::collections::HashSet::new();
    for _ in 0..1000 {
        let mut i = issue_session_value(&rng, &RingSha).expect("rng ok");
        let p = i.take_plaintext().expect("first take");
        assert!(
            plains.iter().all(|q| q.expose() != p.expose()),
            "plaintext unique"
        );
        plains.push(p);
        assert!(hashes.insert(i.hash().expose()), "hash unique");
    }
}

#[test]
fn empty_value_has_no_hash() {
    assert!(session_value_hash(&SecretString::new(String::new()), &RingSha).is_none());
}

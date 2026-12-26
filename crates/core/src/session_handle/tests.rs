//! `session_handle` の単体試験（`SESS-29`・`SESS-37`・`HOST-2`）。値は実行時に作り、失敗時に値を出さない。

use std::collections::HashSet;
use std::sync::Mutex;

use ring::rand::{SecureRandom, SystemRandom};

use super::{SESSION_HANDLE_RANDOM_BYTES, SessionHandle};
use crate::dpop::base64url;
use crate::dpop::thumbprint::Sha256Port;
use crate::ports::fixed::ScriptedRng;
use crate::ports::{Rng, RngError};
use crate::session_value::issue_session_value;

struct RingSha;

impl Sha256Port for RingSha {
    fn digest(&self, input: &[u8]) -> [u8; 32] {
        let d = ring::digest::digest(&ring::digest::SHA256, input);
        let mut out = [0u8; 32];
        out.copy_from_slice(d.as_ref());
        out
    }
}

/// 本物の乱数（試験専用の `ring`）。
struct RealRng(SystemRandom);

impl Rng for RealRng {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        self.0.fill(buf).map_err(|_| RngError::Unavailable)
    }
}

/// 要求された長さだけを記録する口。
#[derive(Default)]
struct LengthRng(Mutex<Vec<usize>>);

impl Rng for LengthRng {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        self.0.lock().expect("lock").push(buf.len());
        buf.fill(0);
        Ok(())
    }
}

/// 途中まで埋めてから失敗する口。
struct FailingRng(RngError);

impl Rng for FailingRng {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        if let Some(first) = buf.first_mut() {
            *first = 1;
        }
        Err(self.0)
    }
}

/// `start` から 1 ずつ増えるバイト列。
fn pattern(start: u8, len: usize) -> Vec<u8> {
    (0..=u8::MAX)
        .cycle()
        .skip(usize::from(start))
        .take(len)
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn sess37_handle_is_the_encoded_rng_output() {
    let bytes = pattern(7, SESSION_HANDLE_RANDOM_BYTES);
    let handle = SessionHandle::generate(&ScriptedRng::new(&bytes)).expect("rng ok");
    let text = handle.secret().expose();
    assert!(text == base64url::encode(&bytes), "encoded rng output");
    assert!(text.len() == 22, "22 chars without padding");
    assert!(
        text.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'),
        "base64url alphabet only"
    );
}

#[test]
fn sess37_requests_16_bytes_once() {
    let rng = LengthRng::default();
    SessionHandle::generate(&rng).expect("rng ok");
    assert_eq!(*rng.0.lock().expect("lock"), [16]);
}

#[test]
fn host2_rng_failure_makes_no_handle() {
    for kind in [RngError::Unavailable, RngError::Timeout] {
        let got = SessionHandle::generate(&FailingRng(kind));
        assert!(got.is_err_and(|e| e == kind), "error is returned as is");
    }
    let short = ScriptedRng::new(&pattern(0, SESSION_HANDLE_RANDOM_BYTES - 1));
    assert!(
        SessionHandle::generate(&short).is_err_and(|e| e == RngError::Unavailable),
        "short source makes nothing"
    );
}

#[test]
fn sess37_handles_differ_per_generation() {
    let distinct = |rng: &dyn Rng| {
        (0..1000)
            .map(|_| {
                let h = SessionHandle::generate(rng).expect("rng ok");
                h.secret().expose().to_owned()
            })
            .collect::<HashSet<_>>()
            .len()
    };
    assert_eq!(distinct(&RealRng(SystemRandom::new())), 1000);
    // 陰性対照: 定数を返す口では 1 件になる。
    assert_eq!(distinct(&LengthRng::default()), 1);
}

#[test]
fn sess29_handle_does_not_follow_the_session_value() {
    let handle_bytes = pattern(1, SESSION_HANDLE_RANDOM_BYTES);
    let make = |value_start: u8, handle_bytes: &[u8]| {
        let mut issued =
            issue_session_value(&ScriptedRng::new(&pattern(value_start, 32)), &RingSha)
                .expect("rng ok");
        let plain = issued.take_plaintext().expect("first take");
        let handle = SessionHandle::generate(&ScriptedRng::new(handle_bytes)).expect("rng ok");
        (plain, issued.into_hash(), handle)
    };

    let (plain_a, hash_a, handle_a) = make(64, &handle_bytes);
    let (plain_b, hash_b, handle_b) = make(128, &handle_bytes);
    assert!(plain_a.expose() != plain_b.expose(), "value changed");
    assert!(hash_a.expose() != hash_b.expose(), "hash changed");
    assert!(
        handle_a.secret().expose() == handle_b.secret().expose(),
        "handle must not follow the value"
    );

    let (plain_c, hash_c, handle_c) = make(64, &pattern(2, SESSION_HANDLE_RANDOM_BYTES));
    assert!(plain_a.expose() == plain_c.expose(), "value unchanged");
    assert!(hash_a.expose() == hash_c.expose(), "hash unchanged");
    assert!(
        handle_a.secret().expose() != handle_c.secret().expose(),
        "handle follows its own rng"
    );
}

#[test]
fn sess29_handle_shares_nothing_with_value_or_hash() {
    let rng = RealRng(SystemRandom::new());
    let mut issued = issue_session_value(&rng, &RingSha).expect("rng ok");
    let plain = issued.take_plaintext().expect("first take");
    let handle = SessionHandle::generate(&rng).expect("rng ok");
    let handle_raw = base64url::decode(handle.secret().expose().as_bytes()).expect("decodes");
    let value_raw = base64url::decode(plain.expose().as_bytes()).expect("decodes");
    let hash = issued.hash().expose();

    let handle_forms = [
        handle.secret().expose().as_bytes().to_vec(),
        hex(&handle_raw).into_bytes(),
        handle_raw,
    ];
    let value_forms = [
        plain.expose().as_bytes().to_vec(),
        hex(&value_raw).into_bytes(),
        value_raw,
        base64url::encode(&hash).into_bytes(),
        hex(&hash).into_bytes(),
        hash.to_vec(),
    ];
    for h in &handle_forms {
        for v in &value_forms {
            assert!(!contains(v, h), "handle must not be part of value or hash");
            assert!(!contains(h, v), "value or hash must not be in the handle");
        }
    }
}

#[test]
fn debug_is_a_fixed_string() {
    let handle = SessionHandle::generate(&RealRng(SystemRandom::new())).expect("rng ok");
    assert!(format!("{handle:?}") == "SessionHandle(..)", "debug");
    assert!(format!("{handle:#?}") == "SessionHandle(..)", "alt debug");
}

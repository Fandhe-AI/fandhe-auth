//! PKCE の値の生成の試験（TASK-730 2/8）。
//! 根拠: PLG-6（S256 のみ）・HOST-2（乱数は `Rng` から。失敗なら作らない）・DPOL-47（SHA-256 は試験でも計算しない）・SECR-11。
//! 代替の `Rng`・`Sha256Port` は試験ファイルの中だけに置く（DPOL-28〜32）。

use super::pkce::{
    CODE_VERIFIER_ENTROPY_BYTES, ChallengeMethod, code_challenge, generate_code_verifier,
};
use crate::dpop::thumbprint::Sha256Port;
use crate::ports::{Rng, RngError};
use fandhe_auth_secret::SecretString;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

/// 全部同じ値で埋める代替。長さを記録する。
struct Const(u8, Mutex<Vec<usize>>);

impl Rng for Const {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        self.1.lock().unwrap().push(buf.len());
        buf.fill(self.0);
        Ok(())
    }
}

/// 一部を書いてから失敗する代替。
struct Failing(RngError, AtomicUsize);

impl Rng for Failing {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        self.1.fetch_add(1, Ordering::Relaxed);
        if let Some(first) = buf.first_mut() {
            *first = 0xAB;
        }
        Err(self.0)
    }
}

/// 入力を記録し、決まった 32 バイトを返す代替の口。
struct Recording(Mutex<Vec<SecretString>>, [u8; 32]);

impl Sha256Port for Recording {
    fn digest(&self, input: &[u8]) -> [u8; 32] {
        // SECR-10: 入力は verifier そのもの（ASCII）なので、秘密値の型で保持する。
        self.0.lock().unwrap().push(SecretString::new(
            String::from_utf8_lossy(input).into_owned(),
        ));
        self.1
    }
}

#[test]
fn plg6_verifier_length_and_charset() {
    let rng = Const(0x5a, Mutex::new(vec![]));
    let v = generate_code_verifier(&rng).unwrap();
    let s = v.expose();
    assert_eq!(s.len(), 2 * CODE_VERIFIER_ENTROPY_BYTES);
    assert!((43..=128).contains(&s.len()));
    assert!(
        s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
}

#[test]
fn host2_verifier_comes_from_rng() {
    let a1 = generate_code_verifier(&Const(1, Mutex::new(vec![]))).unwrap();
    let a2 = generate_code_verifier(&Const(1, Mutex::new(vec![]))).unwrap();
    let b = generate_code_verifier(&Const(2, Mutex::new(vec![]))).unwrap();
    assert_eq!(a1.expose(), a2.expose());
    assert_ne!(a1.expose(), b.expose());
    let rng = Const(3, Mutex::new(vec![]));
    generate_code_verifier(&rng).unwrap();
    assert_eq!(*rng.1.lock().unwrap(), vec![CODE_VERIFIER_ENTROPY_BYTES]);
}

#[test]
fn host2_rng_failure_creates_nothing() {
    for e in [RngError::Unavailable, RngError::Timeout] {
        let rng = Failing(e, AtomicUsize::new(0));
        assert!(generate_code_verifier(&rng).is_err());
        assert_eq!(rng.1.load(Ordering::Relaxed), 1);
    }
}

#[test]
fn plg6_method_is_s256_only() {
    assert_eq!(ChallengeMethod::S256.as_str(), "S256");
    // ワイルドカードなしの網羅。列挙子が増えるとここが壊れる。
    match ChallengeMethod::S256 {
        ChallengeMethod::S256 => {}
    }
    let v = generate_code_verifier(&Const(4, Mutex::new(vec![]))).unwrap();
    let port = Recording(Mutex::new(vec![]), [9u8; 32]);
    assert_eq!(code_challenge(&v, &port).method(), ChallengeMethod::S256);
}

#[test]
fn plg6_challenge_is_base64url_of_port_digest() {
    let v = generate_code_verifier(&Const(7, Mutex::new(vec![]))).unwrap();
    let port = Recording(Mutex::new(vec![]), [0xfb; 32]);
    let c = code_challenge(&v, &port);
    let seen = port.0.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].expose(), v.expose());
    let s = c.as_str();
    assert_eq!(s.len(), 43);
    assert!(!s.contains(['=', '+', '/']));
    // 0xfb の繰り返しは 6 ビットごとに 62 と 63 を含み、URL safe の文字で出る。
    assert!(s.starts_with("-_v7-_v7"));
}

#[test]
fn secr11_verifier_debug_redacted() {
    let v = generate_code_verifier(&Const(0x11, Mutex::new(vec![]))).unwrap();
    for out in [format!("{v:?}"), format!("{v:#?}")] {
        assert_eq!(out, "CodeVerifier(<redacted>)");
        assert!(!out.contains(v.expose()));
    }
}

/// 固定の 32 バイトを返すだけの代替の口。開始の試験が SHA-256 を計算せずに済ませる（DPOL-47）。
pub(super) struct NullDigest;

impl Sha256Port for NullDigest {
    fn digest(&self, _: &[u8]) -> [u8; 32] {
        [0x42; 32]
    }
}

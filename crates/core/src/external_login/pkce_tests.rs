//! PKCE の値の生成の試験（TASK-730 2/8）。
//! 根拠: PLG-6（S256 のみ）・HOST-2（乱数は `Rng` から。失敗なら作らない）・DPOL-47（SHA-256 は試験でも計算しない）・SECR-11。
//! 代替の `Rng`・`Sha256Port` は試験ファイルの中だけに置く（DPOL-28〜32）。

use super::FlowId;
use super::pkce::{
    CODE_VERIFIER_ENTROPY_BYTES, ChallengeMethod, CodeVerifierCipherPort, SealedCodeVerifier,
    VerifierCipherFailed, code_challenge, generate_code_verifier,
};
use crate::dpop::thumbprint::Sha256Port;
use crate::ports::{Rng, RngError};
use fandhe_auth_secret::SecretString;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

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

/// 試験用の暗号化の口。暗号は実装せず、値ごとに番号を割り当てて番号を暗号文にする（DPOL-47）。
/// 暗号文に平文を含めない。`Debug` は実装しない。
pub(super) struct MapCipher {
    rows: Mutex<Vec<(FlowId, SecretString)>>,
    pub(super) fail_seal: AtomicBool,
    pub(super) fail_open: AtomicBool,
    pub(super) seal_calls: AtomicUsize,
    pub(super) open_calls: AtomicUsize,
    /// 設定すると `open` が平文の代わりにこの値を返す（口が別の値を返す変異）。
    pub(super) tamper_open: Mutex<Option<SecretString>>,
}

impl MapCipher {
    pub(super) fn new() -> Self {
        Self {
            rows: Mutex::default(),
            fail_seal: AtomicBool::new(false),
            fail_open: AtomicBool::new(false),
            seal_calls: AtomicUsize::new(0),
            open_calls: AtomicUsize::new(0),
            tamper_open: Mutex::default(),
        }
    }

    /// 流れの ID を指定して復号する（別の流れでの復号の試験用）。
    pub(super) fn open_for_test(
        &self,
        flow: &FlowId,
        sealed: &SealedCodeVerifier,
    ) -> Result<SecretString, VerifierCipherFailed> {
        self.open(flow, sealed)
    }

    /// `seal` に渡された平文を番号順に返す（試験の照合用）。
    pub(super) fn sealed_plaintexts(&self) -> Vec<SecretString> {
        let rows = self.rows.lock().unwrap();
        rows.iter()
            .map(|(_, v)| SecretString::new(v.expose().to_string()))
            .collect()
    }
}

impl CodeVerifierCipherPort for MapCipher {
    fn seal(
        &self,
        flow: &FlowId,
        verifier: &SecretString,
    ) -> Result<SealedCodeVerifier, VerifierCipherFailed> {
        self.seal_calls.fetch_add(1, Ordering::Relaxed);
        if self.fail_seal.load(Ordering::Relaxed) {
            return Err(VerifierCipherFailed);
        }
        let mut rows = self.rows.lock().unwrap();
        rows.push((
            flow.clone(),
            SecretString::new(verifier.expose().to_string()),
        ));
        SealedCodeVerifier::new(SecretString::new(format!("sealed{}", rows.len() - 1)))
            .ok_or(VerifierCipherFailed)
    }

    fn open(
        &self,
        flow: &FlowId,
        sealed: &SealedCodeVerifier,
    ) -> Result<SecretString, VerifierCipherFailed> {
        self.open_calls.fetch_add(1, Ordering::Relaxed);
        if self.fail_open.load(Ordering::Relaxed) {
            return Err(VerifierCipherFailed);
        }
        if let Some(t) = self.tamper_open.lock().unwrap().as_ref() {
            return Ok(SecretString::new(t.expose().to_string()));
        }
        let idx: usize = sealed
            .expose()
            .strip_prefix("sealed")
            .and_then(|n| n.parse().ok())
            .ok_or(VerifierCipherFailed)?;
        let rows = self.rows.lock().unwrap();
        let (f, v) = rows.get(idx).ok_or(VerifierCipherFailed)?;
        if f.as_str() != flow.as_str() {
            return Err(VerifierCipherFailed);
        }
        Ok(SecretString::new(v.expose().to_string()))
    }
}

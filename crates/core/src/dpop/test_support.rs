//! DPoP 試験の共有の補助（base64url の符号化・JWT と proof の組み立て）。生成は決定的で、依存を足さない。

use std::collections::HashSet;
use std::future::Future;
use std::pin::pin;
use std::sync::Mutex;
use std::task::{Context, Waker};

use super::DpopError;
use super::compact::check_compact_jwt;
use super::d6_tests::{jwk_with, q};
use super::iat::IatWindow;
use super::limits::{DpopLimits, JtiRetention, ProofLengthLimits};
use super::replay::{RecordOutcome, ReplayKey, ReplayStore, ReplayStoreError};
use super::signature::{
    Es256VerifyPort, SignatureRejected, SignedProof, UNCOMPRESSED_POINT_LEN, verify_proof_signature,
};
use super::thumbprint::Sha256Port;

pub(super) const MAX: usize = 4096;
pub(super) const MAX_JTI: usize = 128;

/// D11 の試験の窓。PoC-9 の値で要件の値ではない（宣言した初期値は `limits`・AGCR-26）。
pub(super) const WP: u32 = 60;
pub(super) const WF: u32 = 5;

pub(super) const fn window() -> IatWindow {
    IatWindow::new(WP, WF)
}

/// 保持を窓の受理幅ちょうどにした検査済みの組（試験用。宣言した初期値は `DpopLimits::initial`）。
pub(super) fn limits() -> DpopLimits {
    let w = window();
    DpopLimits::new(
        w,
        JtiRetention::from_millis(w.acceptance_span_ms()),
        ProofLengthLimits::new(MAX, MAX_JTI),
    )
    .expect("retention >= window")
}

pub(super) const ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub(super) fn enc(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = chunk.iter().fold(0u32, |a, b| (a << 8) | u32::from(*b)) << (8 * (3 - chunk.len()));
        for k in 0..=chunk.len() {
            out.push(char::from(ALPHABET[((n >> (18 - 6 * k)) & 63) as usize]));
        }
    }
    out
}

pub(super) fn jwt(h: &[u8], p: &[u8], s: &[u8]) -> String {
    format!("{}.{}.{}", enc(h), enc(p), enc(s))
}

pub(super) type Members = Vec<(String, String)>;

pub(super) fn put(m: &mut Members, k: &str, v: &str) {
    match m.iter_mut().find(|e| e.0 == k) {
        Some(e) => e.1 = v.to_string(),
        None => m.push((k.to_string(), v.to_string())),
    }
}

pub(super) fn json(m: &Members, i: usize) -> String {
    let sp = if i.is_multiple_of(2) { "" } else { " " };
    let mut parts: Vec<String> = m.iter().map(|(k, v)| format!("\"{k}\":{sp}{v}")).collect();
    if !parts.is_empty() {
        let n = i % parts.len();
        parts.rotate_left(n);
    }
    format!("{{{sp}{}{sp}}}", parts.join(&format!(",{sp}")))
}

pub(super) fn bytes(i: usize, tag: usize, len: usize) -> Vec<u8> {
    (0..len)
        .map(|k| ((i * 7 + k * 13 + tag * 31) % 251) as u8)
        .collect()
}

pub(super) fn jwk_of(i: usize, xlen: usize, ylen: usize, extra: &str) -> String {
    let x = q(&enc(&bytes(i, 0, xlen)));
    let y = q(&enc(&bytes(i, 1, ylen)));
    jwk_with(i, &q("EC"), &q("P-256"), &x, &y, extra)
}

/// 1 か所ずつ差し替えられる proof。`i` で `jti`・座標・署名・並び・空白が変わる。
#[derive(Clone)]
pub(super) struct Proof {
    pub(super) i: usize,
    pub(super) header: Members,
    pub(super) payload: Members,
    pub(super) sig: Vec<u8>,
    pub(super) pad: usize,
}

impl Proof {
    pub(super) fn h(mut self, k: &str, v: &str) -> Self {
        put(&mut self.header, k, v);
        self
    }
    pub(super) fn h_del(mut self, k: &str) -> Self {
        self.header.retain(|e| e.0 != k);
        self
    }
    pub(super) fn p(mut self, k: &str, v: &str) -> Self {
        put(&mut self.payload, k, v);
        self
    }
    pub(super) fn p_del(mut self, k: &str) -> Self {
        self.payload.retain(|e| e.0 != k);
        self
    }
    pub(super) fn sig(mut self, sig: Vec<u8>) -> Self {
        self.sig = sig;
        self
    }
    pub(super) fn segments(&self) -> [String; 3] {
        let payload = format!("{}{}", json(&self.payload, self.i), " ".repeat(self.pad));
        [
            enc(json(&self.header, self.i).as_bytes()),
            enc(payload.as_bytes()),
            enc(&self.sig),
        ]
    }
    pub(super) fn render(&self) -> String {
        self.segments().join(".")
    }
    /// 全体が `target` 文字以上になる最小の余白で描く。
    pub(super) fn render_at_least(mut self, target: usize) -> String {
        self.pad = (target.saturating_sub(self.render().len())) * 3 / 4;
        while self.pad > 0 && self.render().len() >= target {
            self.pad -= 1;
        }
        while self.render().len() < target {
            self.pad += 1;
        }
        self.render()
    }
}

pub(super) fn base(i: usize) -> Proof {
    let header = vec![
        ("typ".to_string(), q("dpop+jwt")),
        ("alg".to_string(), q("ES256")),
        ("jwk".to_string(), jwk_of(i, 32, 32, "")),
    ];
    let payload = vec![
        ("jti".to_string(), q(&format!("id-{i}"))),
        ("htm".to_string(), q("POST")),
        ("htu".to_string(), q("https://example.test/t")),
        ("iat".to_string(), (1_700_000_000 + i).to_string()),
    ];
    let sig = (0..64).map(|k| ((i * 31 + k * 7) % 256) as u8).collect();
    Proof {
        i,
        header,
        payload,
        sig,
        pad: 0,
    }
}

pub(super) struct Exact {
    pub(super) key: [u8; UNCOMPRESSED_POINT_LEN],
    pub(super) input: Vec<u8>,
    pub(super) sig: Vec<u8>,
}

impl Es256VerifyPort for Exact {
    fn verify_es256(
        &self,
        public_key: &[u8; UNCOMPRESSED_POINT_LEN],
        signing_input: &[u8],
        signature: &[u8; 64],
    ) -> Result<(), SignatureRejected> {
        if *public_key == self.key && signing_input == self.input && signature[..] == self.sig[..] {
            Ok(())
        } else {
            Err(SignatureRejected)
        }
    }
}

/// `jwk` を差し替えない proof を D7 まで通す。
pub(super) fn run_d7(p: &Proof) -> Result<SignedProof, DpopError> {
    let v = p.render();
    let mut key = [0u8; UNCOMPRESSED_POINT_LEN];
    key[0] = 0x04;
    key[1..33].copy_from_slice(&bytes(p.i, 0, 32));
    key[33..].copy_from_slice(&bytes(p.i, 1, 32));
    let dot = v.rfind('.').expect("dot");
    let port = Exact {
        key,
        input: v.as_bytes()[..dot].to_vec(),
        sig: p.sig.clone(),
    };
    let proof = check_compact_jwt(v.as_bytes(), MAX).expect("D2");
    verify_proof_signature(&proof, MAX_JTI, &port)
}

pub(super) fn signed(p: &Proof) -> SignedProof {
    run_d7(p).expect("D7")
}

/// SHA-256 の代わりの試験用の口。受けた入力を記録する（暗号ではない）。
pub(super) struct Recording(pub(super) Mutex<Vec<Vec<u8>>>);

impl Sha256Port for Recording {
    fn digest(&self, input: &[u8]) -> [u8; 32] {
        let mut seen = self.0.lock().unwrap();
        seen.push(input.to_vec());
        let mut out = [0u8; 32];
        for (i, b) in input.iter().enumerate() {
            out[i % 32] ^= b ^ (i as u8);
        }
        out[31] ^= input.len() as u8;
        out
    }
}

pub(super) fn rec() -> Recording {
    Recording(Mutex::new(vec![]))
}

pub(super) fn run<T>(f: impl Future<Output = T>) -> T {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let std::task::Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

/// 形の確認用の代替の口で、AUDB-71 の契約テストの代わりではない（AUDB-6）。
#[derive(Default)]
pub(super) struct MemStore(Mutex<HashSet<([u8; 32], [u8; 32])>>);

impl ReplayStore for MemStore {
    async fn record_once(
        &self,
        key: &ReplayKey,
        _now_ms: i64,
    ) -> Result<RecordOutcome, ReplayStoreError> {
        let k = (*key.thumbprint_bytes(), *key.jti_sha256());
        Ok(if self.0.lock().unwrap().insert(k) {
            RecordOutcome::Recorded
        } else {
            RecordOutcome::AlreadyUsed
        })
    }
}

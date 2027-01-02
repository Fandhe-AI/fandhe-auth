//! 試験専用の代替の保管。鍵は実行時に作り、固定値を置かない。`Debug` は実装しない。

use std::cell::{Cell, RefCell};
use std::future::Future;
use std::pin::pin;
use std::rc::Rc;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use super::generate::*;
use super::lifecycle::SigningKeyRing;
use super::store::*;
use crate::dpop::thumbprint::Sha256Port;
use crate::jws_issue::issued_tokens::AwsLcRs256;
use crate::jws_issue::test_support::RingEs256;
use crate::rs256_sign::{Rs256SignPort, Rs256SignPortFailed};
use crate::signing_alg::SigningAlg;

/// 公開指数 65537。[`AwsLcRs256`] は、この指数の鍵でなければ modulus を返さない。
const EXPONENT: [u8; 3] = [0x01, 0x00, 0x01];

/// `ring` の SHA-256。
pub(crate) struct RingSha;

impl Sha256Port for RingSha {
    fn digest(&self, input: &[u8]) -> [u8; 32] {
        let mut out = [0; 32];
        out.copy_from_slice(ring::digest::digest(&ring::digest::SHA256, input).as_ref());
        out
    }
}

/// 署名の呼び出しを数える RS256 の口。
pub(crate) struct CountingRs256 {
    inner: AwsLcRs256,
    pub(crate) calls: Cell<usize>,
}

impl Rs256SignPort for CountingRs256 {
    fn public_modulus(&self) -> Result<Vec<u8>, Rs256SignPortFailed> {
        self.inner.public_modulus()
    }

    fn sign_rs256(&self, input: &[u8]) -> Result<Vec<u8>, Rs256SignPortFailed> {
        self.calls.set(self.calls.get() + 1);
        self.inner.sign_rs256(input)
    }
}

/// 参照と鍵の対を持つ代替の保管。生成の口の呼び出しを方式ごとに数える。
#[derive(Default)]
pub(crate) struct TestKeyVault {
    es: RefCell<Vec<(String, Rc<RingEs256>)>>,
    rs: RefCell<Vec<(String, Rc<CountingRs256>)>>,
    pub(crate) es_generations: Cell<usize>,
    pub(crate) rs_generations: Cell<usize>,
    /// 立てると生成が失敗する。
    pub(crate) fail: Cell<bool>,
}

impl TestKeyVault {
    pub(crate) fn es_signer(&self, key_ref: &SigningKeyRef) -> Option<Rc<RingEs256>> {
        let keys = self.es.borrow();
        let found = keys.iter().find(|(r, _)| r == key_ref.as_str());
        found.map(|(_, key)| Rc::clone(key))
    }

    pub(crate) fn rs_signer(&self, key_ref: &SigningKeyRef) -> Option<Rc<CountingRs256>> {
        let keys = self.rs.borrow();
        let found = keys.iter().find(|(r, _)| r == key_ref.as_str());
        found.map(|(_, key)| Rc::clone(key))
    }

    fn next_ref(&self) -> String {
        format!(
            "vault-ref-{}",
            self.es.borrow().len() + self.rs.borrow().len()
        )
    }
}

impl SigningKeyGeneratePort for TestKeyVault {
    fn generate_es256(&self) -> Result<GeneratedEs256Parts, SigningKeyGeneratePortFailed> {
        self.es_generations.set(self.es_generations.get() + 1);
        if self.fail.get() {
            return Err(SigningKeyGeneratePortFailed);
        }
        let key = Rc::new(RingEs256::new());
        let point = key
            .public()
            .try_into()
            .map_err(|_| SigningKeyGeneratePortFailed)?;
        let reference = self.next_ref();
        self.es.borrow_mut().push((reference.clone(), key));
        let key_ref = SigningKeyRef::new(reference).ok_or(SigningKeyGeneratePortFailed)?;
        Ok(GeneratedEs256Parts { point, key_ref })
    }

    fn generate_rs256(&self) -> Result<GeneratedRs256Parts, SigningKeyGeneratePortFailed> {
        self.rs_generations.set(self.rs_generations.get() + 1);
        if self.fail.get() {
            return Err(SigningKeyGeneratePortFailed);
        }
        let key = Rc::new(CountingRs256 {
            inner: AwsLcRs256::new(),
            calls: Cell::new(0),
        });
        let modulus = key
            .public_modulus()
            .map_err(|_| SigningKeyGeneratePortFailed)?;
        let reference = self.next_ref();
        self.rs.borrow_mut().push((reference.clone(), key));
        let key_ref = SigningKeyRef::new(reference).ok_or(SigningKeyGeneratePortFailed)?;
        Ok(GeneratedRs256Parts {
            modulus,
            exponent: EXPONENT.to_vec(),
            key_ref,
        })
    }
}

/// 公開の成分だけを連番で返す口。署名はしないので、秘密の材料は作らない。
#[derive(Default)]
pub(crate) struct SerialPort(Cell<u8>);

impl SerialPort {
    fn next(&self) -> (u8, SigningKeyRef) {
        let n = self.0.get() + 1;
        self.0.set(n);
        let key_ref = SigningKeyRef::new(format!("serial-{n}")).expect("ref");
        (n, key_ref)
    }
}

impl SigningKeyGeneratePort for SerialPort {
    fn generate_es256(&self) -> Result<GeneratedEs256Parts, SigningKeyGeneratePortFailed> {
        let (n, key_ref) = self.next();
        let mut point = [n; 65];
        point[0] = 0x04;
        Ok(GeneratedEs256Parts { point, key_ref })
    }

    fn generate_rs256(&self) -> Result<GeneratedRs256Parts, SigningKeyGeneratePortFailed> {
        let (n, key_ref) = self.next();
        // 3072 bit・奇数。
        let mut modulus = vec![0xff; 384];
        modulus[1] = n;
        Ok(GeneratedRs256Parts {
            modulus,
            exponent: EXPONENT.to_vec(),
            key_ref,
        })
    }
}

/// メモリ上の保存の口。`fail` を立てると `load`・`save` が失敗する。
#[derive(Default)]
pub(crate) struct MemoryRingPort {
    pub(crate) records: Mutex<Vec<SigningKeyRecord>>,
    pub(crate) fail: bool,
}

impl MemoryRingPort {
    /// 保存値を `records` にした、失敗しない口。
    pub(crate) fn stored(records: Vec<SigningKeyRecord>) -> Self {
        Self {
            records: Mutex::new(records),
            fail: false,
        }
    }
}

/// `algs` の方式ごとに、4 つの状態の鍵を 1 本ずつ持つ集まり。返す鍵は状態順（退役・猶予中・有効・待機）。
pub(crate) fn all_phases(
    algs: &[SigningAlg],
) -> (SigningKeyRing, Vec<[GeneratedSigningKey; 4]>, SerialPort) {
    let port = SerialPort::default();
    let mut ring = SigningKeyRing::default();
    let mut sets = Vec::new();
    for &alg in algs {
        let keys: [GeneratedSigningKey; 4] =
            std::array::from_fn(|_| generate_signing_key(alg, &port, &RingSha).expect("generate"));
        for (i, key) in keys.iter().take(3).enumerate() {
            let at = 100 * (1 + i64::try_from(i).expect("index"));
            ring = ring
                .publish(key, at)
                .and_then(|r| r.switch(key.registration().kid(), at + 10))
                .expect("rotate");
        }
        ring = ring
            .retire(keys[0].registration().kid(), 400)
            .and_then(|r| r.publish(&keys[3], 410))
            .expect("retire and publish");
        sets.push(keys);
    }
    (ring, sets, port)
}

fn by_kid(records: &[SigningKeyRecord]) -> Vec<&SigningKeyRecord> {
    let mut sorted: Vec<_> = records.iter().collect();
    sorted.sort_by(|a, b| a.kid.as_str().cmp(b.kid.as_str()));
    sorted
}

impl SigningKeyRingPort for MemoryRingPort {
    async fn load(&self) -> Result<Vec<SigningKeyRecord>, SigningKeyRingPortFailed> {
        if self.fail {
            return Err(SigningKeyRingPortFailed);
        }
        Ok(self.records.lock().expect("lock").clone())
    }

    async fn save(
        &self,
        before: &[SigningKeyRecord],
        after: &[SigningKeyRecord],
    ) -> Result<(), SigningKeySaveError> {
        if self.fail {
            return Err(SigningKeySaveError::Failed);
        }
        let mut current = self.records.lock().expect("lock");
        if by_kid(&current) != by_kid(before) {
            return Err(SigningKeySaveError::Conflict);
        }
        *current = after.to_vec();
        Ok(())
    }
}

/// 待たない Future を 1 回で解く。
pub(crate) fn block_on<F: Future>(future: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    match pin!(future).poll(&mut cx) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("pending"),
    }
}

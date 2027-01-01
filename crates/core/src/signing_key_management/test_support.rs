//! 試験専用の代替の保管。鍵は実行時に作り、固定値を置かない。`Debug` は実装しない。

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use super::generate::*;
use crate::dpop::thumbprint::Sha256Port;
use crate::jws_issue::issued_tokens::AwsLcRs256;
use crate::jws_issue::test_support::RingEs256;
use crate::rs256_sign::{Rs256SignPort, Rs256SignPortFailed};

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

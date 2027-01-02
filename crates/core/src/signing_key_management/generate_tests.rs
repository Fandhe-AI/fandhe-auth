//! 生成の指示: 方式どおりの口を呼び、公開鍵・参照・`kid` がそろった鍵を返すか、何も返さない。

use std::cell::Cell;

use super::generate::*;
use super::kid::derive_kid;
use super::public_key::PublicKeyView;
use super::test_support::{RingSha, TestKeyVault};
use crate::rs256_sign::Rs256SignPort;
use crate::signing_alg::SigningAlg;

fn generate(alg: SigningAlg, vault: &TestKeyVault) -> GeneratedSigningKey {
    generate_signing_key(alg, vault, &RingSha).expect("generate")
}

fn assert_consistent(key: &GeneratedSigningKey, alg: SigningAlg) {
    assert_eq!(key.registration().alg(), alg);
    assert_eq!(key.public_key().alg(), alg);
    let derived = derive_kid(key.public_key(), &RingSha).expect("kid");
    assert!(*key.registration().kid() == derived, "kid");
}

#[test]
fn es256_generation_uses_only_the_es256_port_and_keeps_its_output() {
    let vault = TestKeyVault::default();
    let key = generate(SigningAlg::Es256, &vault);
    assert_eq!(
        (vault.es_generations.get(), vault.rs_generations.get()),
        (1, 0)
    );
    assert_consistent(&key, SigningAlg::Es256);
    let signer = vault.es_signer(key.key_ref()).expect("ref");
    let PublicKeyView::Es256 { point } = key.public_key().view() else {
        panic!("alg");
    };
    assert!(signer.public() == point.as_slice(), "public key");
}

#[test]
fn rs256_generation_uses_only_the_rs256_port_and_keeps_its_output() {
    let vault = TestKeyVault::default();
    let key = generate(SigningAlg::Rs256, &vault);
    assert_eq!(
        (vault.es_generations.get(), vault.rs_generations.get()),
        (0, 1)
    );
    assert_consistent(&key, SigningAlg::Rs256);
    let signer = vault.rs_signer(key.key_ref()).expect("ref");
    let PublicKeyView::Rs256 { modulus, exponent } = key.public_key().view() else {
        panic!("alg");
    };
    assert!(signer.public_modulus().expect("n") == modulus, "modulus");
    assert!(exponent == [0x01, 0x00, 0x01], "exponent");
}

#[test]
fn each_generation_gives_a_new_kid_and_reference() {
    let vault = TestKeyVault::default();
    let (a, b) = (
        generate(SigningAlg::Es256, &vault),
        generate(SigningAlg::Es256, &vault),
    );
    assert!(a.registration().kid() != b.registration().kid(), "kid");
    assert!(a.key_ref().as_str() != b.key_ref().as_str(), "ref");
}

/// 固定の出力を返す口。`None` は口の失敗。
#[derive(Default)]
struct Stub {
    point: Option<[u8; 65]>,
    rsa: Option<(Vec<u8>, Vec<u8>)>,
    calls: Cell<usize>,
}

impl SigningKeyGeneratePort for Stub {
    fn generate_es256(&self) -> Result<GeneratedEs256Parts, SigningKeyGeneratePortFailed> {
        self.calls.set(self.calls.get() + 1);
        let point = self.point.ok_or(SigningKeyGeneratePortFailed)?;
        let key_ref = SigningKeyRef::new("stub".into()).ok_or(SigningKeyGeneratePortFailed)?;
        Ok(GeneratedEs256Parts { point, key_ref })
    }

    fn generate_rs256(&self) -> Result<GeneratedRs256Parts, SigningKeyGeneratePortFailed> {
        self.calls.set(self.calls.get() + 1);
        let (modulus, exponent) = self.rsa.clone().ok_or(SigningKeyGeneratePortFailed)?;
        let key_ref = SigningKeyRef::new("stub".into()).ok_or(SigningKeyGeneratePortFailed)?;
        Ok(GeneratedRs256Parts {
            modulus,
            exponent,
            key_ref,
        })
    }
}

#[test]
fn port_failure_or_malformed_output_gives_no_key() {
    let mut short = vec![0xff; 384];
    short[0] = 0x7f; // 3071 bit
    let ports = [
        (SigningAlg::Es256, Stub::default()),
        (SigningAlg::Rs256, Stub::default()),
        (
            SigningAlg::Es256,
            Stub {
                point: Some([0x02; 65]),
                ..Stub::default()
            },
        ),
        (
            SigningAlg::Rs256,
            Stub {
                rsa: Some((short, vec![0x01, 0x00, 0x01])),
                ..Stub::default()
            },
        ),
        (
            SigningAlg::Rs256,
            Stub {
                rsa: Some((vec![0xff; 384], Vec::new())),
                ..Stub::default()
            },
        ),
    ];
    for (alg, port) in &ports {
        let result = generate_signing_key(*alg, port, &RingSha);
        assert_eq!(result.err(), Some(SigningKeyGenerateFailed), "{alg:?}");
        assert_eq!(port.calls.get(), 1, "no retry: {alg:?}");
    }
}

#[test]
fn secr23_debug_does_not_show_key_kid_or_reference() {
    let vault = TestKeyVault::default();
    let key = generate(SigningAlg::Es256, &vault);
    assert_eq!(format!("{key:?}"), "GeneratedSigningKey(..)");
    assert_eq!(format!("{:?}", key.key_ref()), "SigningKeyRef(..)");
    assert_eq!(
        format!("{:?}", key.registration().kid()),
        "SigningKeyId(..)"
    );
    assert_eq!(
        format!("{SigningKeyGenerateFailed:?} {SigningKeyGeneratePortFailed:?}"),
        "SigningKeyGenerateFailed SigningKeyGeneratePortFailed"
    );
    assert!(
        SigningKeyRef::new(String::new()).is_none(),
        "empty reference"
    );
}

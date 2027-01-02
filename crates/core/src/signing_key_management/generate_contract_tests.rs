//! 生成の口の契約テスト（`SIGN-41`・`SIGN-4`）。実装によらず、口の振る舞いだけを見る〔モック〕。
//!
//! - 見る: 呼ぶたびに新しい鍵・参照は方式をまたいで一意・壊れた口は `Ok` を返さない。
//! - 型と試験では見ない: 保存してから `Ok` を返すこと、KEK で包むこと、秘密の材料の消去、乱数の質。
//! - 失敗は固定のラベルだけ（`SECR-23`）。

use std::cell::Cell;

use super::generate::*;
use super::test_support::{RingSha, TestKeyVault};
use crate::signing_alg::SigningAlg;

const ALGS: [SigningAlg; 2] = [SigningAlg::Es256, SigningAlg::Rs256];

/// `break_port` は、`port` の保管先を使えなくする。
fn check_generate_port(
    port: &dyn SigningKeyGeneratePort,
    break_port: &dyn Fn(),
) -> Result<(), &'static str> {
    let mut keys = Vec::new();
    for alg in ALGS.into_iter().flat_map(|alg| [alg, alg]) {
        keys.push(generate_signing_key(alg, port, &RingSha).map_err(|_| "generation failed")?);
    }
    for (i, a) in keys.iter().enumerate() {
        for b in &keys[i + 1..] {
            if a.public_key() == b.public_key() {
                return Err("public key reused");
            }
            if a.key_ref() == b.key_ref() {
                return Err("reference reused");
            }
        }
    }
    break_port();
    // core の形の検査を通さず、口の戻り値を直接見る。
    if port.generate_es256().is_ok() || port.generate_rs256().is_ok() {
        return Err("ok after failure");
    }
    Ok(())
}

/// 契約の破り方。
#[derive(Clone, Copy, PartialEq)]
enum Flaw {
    None,
    SameKey(SigningAlg),
    ReferencePerAlg,
    ReferenceAcrossAlgs,
    OkAfterFailure(SigningAlg),
    /// 壊れた後に、core が拒む形の値で `Ok` を返す。
    GarbageAfterFailure,
}

/// 合成の値を返す口。署名はしない。
struct FlawedPort {
    flaw: Flaw,
    counts: [Cell<u8>; 2],
    broken: Cell<bool>,
}

impl FlawedPort {
    fn new(flaw: Flaw) -> Self {
        Self {
            flaw,
            counts: Default::default(),
            broken: Cell::new(false),
        }
    }

    fn returns_garbage(&self) -> bool {
        self.broken.get() && self.flaw == Flaw::GarbageAfterFailure
    }

    /// 鍵の中身を区別する値と参照。
    fn next(&self, alg: SigningAlg) -> Result<(u8, SigningKeyRef), SigningKeyGeneratePortFailed> {
        if self.broken.get()
            && self.flaw != Flaw::OkAfterFailure(alg)
            && self.flaw != Flaw::GarbageAfterFailure
        {
            return Err(SigningKeyGeneratePortFailed);
        }
        let i = usize::from(alg == SigningAlg::Rs256);
        let n = self.counts[i].get() + 1;
        self.counts[i].set(n);
        let reference = match self.flaw {
            Flaw::ReferencePerAlg => format!("ref-{i}"),
            Flaw::ReferenceAcrossAlgs => format!("ref-{n}"),
            _ => format!("ref-{i}-{n}"),
        };
        let seed = if self.flaw == Flaw::SameKey(alg) {
            1
        } else {
            n
        };
        Ok((
            seed,
            SigningKeyRef::new(reference).ok_or(SigningKeyGeneratePortFailed)?,
        ))
    }
}

impl SigningKeyGeneratePort for FlawedPort {
    fn generate_es256(&self) -> Result<GeneratedEs256Parts, SigningKeyGeneratePortFailed> {
        let (seed, key_ref) = self.next(SigningAlg::Es256)?;
        let mut point = [seed; 65];
        point[0] = if self.returns_garbage() { 0 } else { 0x04 };
        Ok(GeneratedEs256Parts { point, key_ref })
    }

    fn generate_rs256(&self) -> Result<GeneratedRs256Parts, SigningKeyGeneratePortFailed> {
        let (seed, key_ref) = self.next(SigningAlg::Rs256)?;
        let mut modulus = vec![0xff; 384];
        modulus[0] = if self.returns_garbage() { 0 } else { 0xff };
        modulus[1] = seed;
        Ok(GeneratedRs256Parts {
            modulus,
            exponent: vec![0x01, 0x00, 0x01],
            key_ref,
        })
    }
}

fn check_flawed(flaw: Flaw) -> Result<(), &'static str> {
    let port = FlawedPort::new(flaw);
    check_generate_port(&port, &|| port.broken.set(true))
}

#[test]
fn test_key_vault_meets_the_generate_port_contract() {
    let vault = TestKeyVault::default();
    let result = check_generate_port(&vault, &|| vault.fail.set(true));
    assert_eq!(result, Ok(()));
}

#[test]
fn conforming_synthetic_port_meets_the_generate_port_contract() {
    assert_eq!(check_flawed(Flaw::None), Ok(()));
}

#[test]
fn contract_detects_each_broken_port() {
    let cases = [
        (Flaw::SameKey(SigningAlg::Es256), "public key reused"),
        (Flaw::SameKey(SigningAlg::Rs256), "public key reused"),
        (Flaw::ReferencePerAlg, "reference reused"),
        (Flaw::ReferenceAcrossAlgs, "reference reused"),
        (Flaw::OkAfterFailure(SigningAlg::Es256), "ok after failure"),
        (Flaw::OkAfterFailure(SigningAlg::Rs256), "ok after failure"),
        (Flaw::GarbageAfterFailure, "ok after failure"),
    ];
    for (flaw, label) in cases {
        assert_eq!(check_flawed(flaw), Err(label));
    }
}

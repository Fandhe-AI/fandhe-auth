//! TASK-600 1/6: 署名鍵の登録・切替・有効な鍵の一覧が crate の外から実装・呼び出せる（AUDB-24）。
//!
//! 〔モック〕。契約の形が使えることの確認だけで、AUDB-24 の充足の根拠にならない。
//! 同時・変異は #797・#798、退役 kid の契約テストは #795。

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::future::Future;
use std::pin::pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::db_contract::{
    NewSigningKey, Rejection, SigningKeyId, SigningKeyStore, StoreError,
};
use fandhe_auth_core::signing_alg::SigningAlg;

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    match f.as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("future must complete immediately"),
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    Standby,
    Active,
    Retired(i64),
}

#[derive(Default)]
struct Mem(Mutex<HashMap<String, (SigningAlg, State)>>);

const DUP: Result<(), StoreError> = Err(StoreError::Rejected(Rejection::AlreadyRegistered));

impl SigningKeyStore for Mem {
    fn register_signing_key(
        &self,
        key: &NewSigningKey,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut rows = self.0.lock().unwrap();
        let k = key.kid().as_str().to_owned();
        std::future::ready(match rows.entry(k) {
            Entry::Occupied(_) => DUP,
            Entry::Vacant(e) => {
                e.insert((key.alg(), State::Standby));
                Ok(())
            }
        })
    }

    fn switch_active_signing_key(
        &self,
        key: &NewSigningKey,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut rows = self.0.lock().unwrap();
        let k = key.kid().as_str().to_owned();
        std::future::ready(if rows.contains_key(&k) {
            DUP
        } else {
            for (alg, st) in rows.values_mut() {
                if *alg == key.alg() && *st == State::Active {
                    *st = State::Retired(now_ms);
                }
            }
            rows.insert(k, (key.alg(), State::Active));
            Ok(())
        })
    }

    fn active_signing_keys(
        &self,
        alg: SigningAlg,
    ) -> impl Future<Output = Result<Vec<SigningKeyId>, StoreError>> + Send {
        let rows = self.0.lock().unwrap();
        let v = rows
            .iter()
            .filter(|(_, (a, s))| *a == alg && *s == State::Active)
            .map(|(k, _)| SigningKeyId::new(k.clone()).unwrap())
            .collect();
        std::future::ready(Ok(v))
    }
}

fn key(kid: &str, alg: SigningAlg) -> NewSigningKey {
    NewSigningKey::new(SigningKeyId::new(kid.to_owned()).unwrap(), alg)
}

fn active(m: &Mem, alg: SigningAlg) -> Vec<String> {
    block_on(m.active_signing_keys(alg))
        .unwrap()
        .iter()
        .map(|k| k.as_str().to_owned())
        .collect()
}

#[test]
fn empty_kid_is_rejected_and_value_kept() {
    assert!(SigningKeyId::new(String::new()).is_none());
    assert_eq!(SigningKeyId::new("k1".into()).unwrap().as_str(), "k1");
}

#[test]
fn debug_does_not_show_kid() {
    let k = key("kid-visible-check", SigningAlg::Es256);
    assert!(!format!("{k:?}").contains("kid-visible-check"));
    assert!(!format!("{:?}", k.kid()).contains("kid-visible-check"));
}

#[test]
fn second_registration_of_same_kid_is_rejected() {
    let m = Mem::default();
    assert_eq!(
        block_on(m.register_signing_key(&key("a", SigningAlg::Es256))),
        Ok(())
    );
    assert_eq!(
        block_on(m.register_signing_key(&key("a", SigningAlg::Rs256))),
        DUP
    );
    assert_eq!(
        m.0.lock().unwrap()["a"],
        (SigningAlg::Es256, State::Standby)
    );
}

#[test]
fn first_switch_activates_and_second_retires_previous_keeping_row() {
    let m = Mem::default();
    assert_eq!(
        block_on(m.switch_active_signing_key(&key("a", SigningAlg::Es256), 10)),
        Ok(())
    );
    assert_eq!(active(&m, SigningAlg::Es256), ["a"]);
    assert_eq!(
        block_on(m.switch_active_signing_key(&key("b", SigningAlg::Es256), 20)),
        Ok(())
    );
    assert_eq!(active(&m, SigningAlg::Es256), ["b"]);
    assert_eq!(m.0.lock().unwrap()["a"].1, State::Retired(20));
}

#[test]
fn retired_and_standby_kids_cannot_be_registered_or_switched_to() {
    let m = Mem::default();
    block_on(m.switch_active_signing_key(&key("a", SigningAlg::Es256), 10)).unwrap();
    block_on(m.switch_active_signing_key(&key("b", SigningAlg::Es256), 20)).unwrap();
    block_on(m.register_signing_key(&key("s", SigningAlg::Es256))).unwrap();
    assert_eq!(
        block_on(m.register_signing_key(&key("a", SigningAlg::Es256))),
        DUP
    );
    assert_eq!(
        block_on(m.switch_active_signing_key(&key("a", SigningAlg::Es256), 30)),
        DUP
    );
    assert_eq!(
        block_on(m.switch_active_signing_key(&key("s", SigningAlg::Es256), 30)),
        DUP
    );
    assert_eq!(active(&m, SigningAlg::Es256), ["b"]);
}

#[test]
fn algorithms_switch_independently() {
    let m = Mem::default();
    block_on(m.switch_active_signing_key(&key("e1", SigningAlg::Es256), 10)).unwrap();
    block_on(m.switch_active_signing_key(&key("r1", SigningAlg::Rs256), 11)).unwrap();
    block_on(m.switch_active_signing_key(&key("e2", SigningAlg::Es256), 12)).unwrap();
    assert_eq!(active(&m, SigningAlg::Es256), ["e2"]);
    assert_eq!(active(&m, SigningAlg::Rs256), ["r1"]);
}

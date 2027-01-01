//! 状態遷移（`SIGN-29`）: 順序どおりだけを受け、拒否と受理のどちらでも元の集まりは変わらない。

use std::cell::Cell;

use super::generate::*;
use super::lifecycle::*;
use super::test_support::RingSha;
use crate::db_contract::SigningKeyId;
use crate::signing_alg::SigningAlg;

use SigningKeyPhase::{Active, Retired, Standby, Superseded};

/// 公開の成分だけを連番で返す口。署名はしないので、秘密の材料は作らない。
#[derive(Default)]
struct SerialPort(Cell<u8>);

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
            exponent: vec![0x01, 0x00, 0x01],
            key_ref,
        })
    }
}

fn generate(alg: SigningAlg, port: &SerialPort) -> GeneratedSigningKey {
    generate_signing_key(alg, port, &RingSha).expect("generate")
}

fn kid(key: &GeneratedSigningKey) -> &SigningKeyId {
    key.registration().kid()
}

fn state(ring: &SigningKeyRing, key: &GeneratedSigningKey) -> Option<(SigningKeyPhase, i64)> {
    ring.entry(kid(key)).map(|e| (e.phase(), e.since_ms()))
}

fn active_is(ring: &SigningKeyRing, alg: SigningAlg, key: &GeneratedSigningKey) -> bool {
    ring.active(alg) == Some(key.registration())
}

/// `key` を `at_ms` に公開し、`at_ms + 10` に切り替える。
fn rotate(ring: &SigningKeyRing, key: &GeneratedSigningKey, at_ms: i64) -> SigningKeyRing {
    ring.publish(key, at_ms)
        .and_then(|r| r.switch(kid(key), at_ms + 10))
        .expect("rotate")
}

#[test]
fn sign29_publish_switch_retire_in_order() {
    let port = SerialPort::default();
    for alg in SigningAlg::ALL {
        let (k1, k2) = (generate(alg, &port), generate(alg, &port));
        let empty = SigningKeyRing::default();
        assert_eq!(empty.active(alg), None, "{alg:?}");

        let ring = empty.publish(&k1, 100).expect("publish k1");
        assert_eq!(state(&ring, &k1), Some((Standby, 100)), "{alg:?}");
        assert_eq!(ring.active(alg), None, "{alg:?}");
        let ring = ring.switch(kid(&k1), 110).expect("switch k1");
        assert_eq!(state(&ring, &k1), Some((Active, 110)), "{alg:?}");
        assert!(active_is(&ring, alg, &k1), "{alg:?}");

        let ring = ring.publish(&k2, 120).expect("publish k2");
        assert_eq!(state(&ring, &k1), Some((Active, 110)), "{alg:?}");
        assert_eq!(state(&ring, &k2), Some((Standby, 120)), "{alg:?}");
        assert!(active_is(&ring, alg, &k1), "{alg:?}");

        let ring = ring.switch(kid(&k2), 130).expect("switch k2");
        assert_eq!(state(&ring, &k1), Some((Superseded, 130)), "{alg:?}");
        assert_eq!(state(&ring, &k2), Some((Active, 130)), "{alg:?}");
        assert!(active_is(&ring, alg, &k2), "{alg:?}");

        let ring = ring.retire(kid(&k1), 140).expect("retire k1");
        assert_eq!(state(&ring, &k1), Some((Retired, 140)), "{alg:?}");
        assert_eq!(state(&ring, &k2), Some((Active, 130)), "{alg:?}");
        assert!(active_is(&ring, alg, &k2), "{alg:?}");
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Op {
    Publish,
    Switch,
    Retire,
}

#[test]
fn sign29_only_three_state_operation_pairs_are_accepted() {
    use Op::{Publish, Retire, Switch};
    // (元の状態, 操作, 受理するか)。`None` は未登録。
    let table = [
        (None, Publish, true),
        (None, Switch, false),
        (None, Retire, false),
        (Some(Standby), Publish, false),
        (Some(Standby), Switch, true),
        (Some(Standby), Retire, false),
        (Some(Active), Publish, false),
        (Some(Active), Switch, false),
        (Some(Active), Retire, false),
        (Some(Superseded), Publish, false),
        (Some(Superseded), Switch, false),
        (Some(Superseded), Retire, true),
        (Some(Retired), Publish, false),
        (Some(Retired), Switch, false),
        (Some(Retired), Retire, false),
    ];
    let port = SerialPort::default();
    for alg in SigningAlg::ALL {
        let (key, successor) = (generate(alg, &port), generate(alg, &port));
        let empty = SigningKeyRing::default();
        let standby = empty.publish(&key, 100).expect("publish");
        let active = standby.switch(kid(&key), 110).expect("switch");
        let superseded = rotate(&active, &successor, 120);
        let retired = superseded.retire(kid(&key), 140).expect("retire");
        for (from, op, accepted) in table {
            let ring = match from {
                None => &empty,
                Some(Standby) => &standby,
                Some(Active) => &active,
                Some(Superseded) => &superseded,
                Some(Retired) => &retired,
            };
            assert_eq!(state(ring, &key).map(|s| s.0), from, "setup {alg:?}");
            let before = ring.clone();
            let result = match op {
                Publish => ring.publish(&key, 1_000),
                Switch => ring.switch(kid(&key), 1_000),
                Retire => ring.retire(kid(&key), 1_000),
            };
            match result {
                Ok(next) => {
                    assert!(accepted, "{alg:?} {from:?} {op:?}");
                    assert!(next != before, "{alg:?} {from:?} {op:?}");
                }
                Err(e) => {
                    assert!(!accepted, "{alg:?} {from:?} {op:?}");
                    assert_eq!(e, SigningKeyTransitionRejected);
                }
            }
            assert!(*ring == before, "unchanged {alg:?} {from:?} {op:?}");
        }
    }
}

#[test]
fn sign32_rotating_one_alg_leaves_the_other_unchanged() {
    let port = SerialPort::default();
    let es = [
        generate(SigningAlg::Es256, &port),
        generate(SigningAlg::Es256, &port),
    ];
    let rs = generate(SigningAlg::Rs256, &port);
    let ring = rotate(&SigningKeyRing::default(), &es[0], 100);
    let ring = rotate(&ring, &rs, 200);
    let rs_before = ring.entry(kid(&rs)).cloned();

    let ring = rotate(&ring, &es[1], 300);
    assert_eq!(ring.entry(kid(&rs)).cloned(), rs_before);
    let ring = ring.retire(kid(&es[0]), 400).expect("retire");
    assert_eq!(ring.entry(kid(&rs)).cloned(), rs_before);
    assert!(active_is(&ring, SigningAlg::Rs256, &rs));
}

#[test]
fn sign23_one_active_key_and_retired_kid_is_never_reused() {
    let port = SerialPort::default();
    for alg in SigningAlg::ALL {
        let keys: Vec<_> = (0..4).map(|_| generate(alg, &port)).collect();
        let mut ring = rotate(&SigningKeyRing::default(), &keys[0], 100);
        for (i, pair) in keys.windows(2).enumerate() {
            let at = 200 + 100 * i64::try_from(i).expect("index");
            ring = rotate(&ring, &pair[1], at);
            assert!(active_is(&ring, alg, &pair[1]), "{alg:?}");
            assert_eq!(state(&ring, &pair[0]).map(|s| s.0), Some(Superseded));
            let active = keys
                .iter()
                .filter(|k| state(&ring, k).is_some_and(|s| s.0 == Active));
            assert_eq!(active.count(), 1, "{alg:?}");
        }
        let ring = ring.retire(kid(&keys[0]), 1_000).expect("retire");
        assert_eq!(state(&ring, &keys[0]).map(|s| s.0), Some(Retired));
        for k in &keys[1..3] {
            assert_eq!(state(&ring, k).map(|s| s.0), Some(Superseded), "{alg:?}");
        }
        let rejected = Err(SigningKeyTransitionRejected);
        assert_eq!(ring.publish(&keys[0], 2_000), rejected, "{alg:?}");
        assert_eq!(ring.switch(kid(&keys[0]), 2_000), rejected, "{alg:?}");
    }
}

#[test]
fn transition_time_must_be_after_the_current_state_began() {
    let port = SerialPort::default();
    for alg in SigningAlg::ALL {
        let (k1, k2) = (generate(alg, &port), generate(alg, &port));
        let rejected = Err(SigningKeyTransitionRejected);

        let standby = SigningKeyRing::default()
            .publish(&k1, 100)
            .expect("publish");
        assert_eq!(standby.switch(kid(&k1), 99), rejected, "{alg:?}");
        assert_eq!(standby.switch(kid(&k1), 100), rejected, "{alg:?}");
        assert!(standby.switch(kid(&k1), 101).is_ok(), "{alg:?}");

        // 対象の公開より後でも、有効な鍵の起点以前なら切り替えない。
        let ring = SigningKeyRing::default()
            .publish(&k2, 50)
            .and_then(|r| r.publish(&k1, 100))
            .and_then(|r| r.switch(kid(&k1), 200))
            .expect("k1 active");
        assert_eq!(ring.switch(kid(&k2), 199), rejected, "{alg:?}");
        assert_eq!(ring.switch(kid(&k2), 200), rejected, "{alg:?}");

        let ring = ring.switch(kid(&k2), 201).expect("switch");
        assert_eq!(ring.retire(kid(&k1), 200), rejected, "{alg:?}");
        assert_eq!(ring.retire(kid(&k1), 201), rejected, "{alg:?}");
        assert!(ring.retire(kid(&k1), 202).is_ok(), "{alg:?}");
    }
}

#[test]
fn transition_time_at_i64_bounds_does_not_overflow() {
    let port = SerialPort::default();
    let key = generate(SigningAlg::Es256, &port);
    let rejected = Err(SigningKeyTransitionRejected);
    let at = |ms| {
        SigningKeyRing::default()
            .publish(&key, ms)
            .expect("publish")
    };
    assert_eq!(at(i64::MIN).switch(kid(&key), i64::MIN), rejected);
    assert!(at(i64::MIN).switch(kid(&key), i64::MAX).is_ok());
    assert_eq!(at(i64::MAX).switch(kid(&key), i64::MIN), rejected);
    assert_eq!(at(i64::MAX).switch(kid(&key), i64::MAX), rejected);
}

#[test]
fn secr23_debug_does_not_show_kid() {
    let port = SerialPort::default();
    let key = generate(SigningAlg::Es256, &port);
    let ring = rotate(&SigningKeyRing::default(), &key, 100);
    let shown = format!(
        "{ring:?} {:?} {:?} {SigningKeyTransitionRejected:?}",
        ring.entry(kid(&key)),
        ring.active(SigningAlg::Es256),
    );
    assert!(!shown.contains(kid(&key).as_str()));
    assert_eq!(
        format!("{SigningKeyTransitionRejected:?}"),
        "SigningKeyTransitionRejected"
    );
}

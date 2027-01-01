//! 保存と読み戻し: 往復で状態が保たれ、検査に外れた保存値と古い前提の保存は拒む。

use std::future::Future;
use std::sync::Mutex;

use super::generate::*;
use super::lifecycle::*;
use super::store::*;
use super::test_support::{MemoryRingPort, RingSha, SerialPort, block_on};
use crate::db_contract::SigningKeyId;
use crate::signing_alg::SigningAlg;

use SigningKeyPhase::{Active, Retired, Standby, Superseded};

fn generate(alg: SigningAlg, port: &SerialPort) -> GeneratedSigningKey {
    generate_signing_key(alg, port, &RingSha).expect("generate")
}

fn kid(key: &GeneratedSigningKey) -> &SigningKeyId {
    key.registration().kid()
}

/// 方式ごとに、4 つの状態の鍵を 1 本ずつ持つ集まり。返す鍵は状態順（退役・猶予中・有効・待機）。
fn all_phases() -> (SigningKeyRing, Vec<[GeneratedSigningKey; 4]>, SerialPort) {
    let port = SerialPort::default();
    let mut ring = SigningKeyRing::default();
    let mut sets = Vec::new();
    for alg in SigningAlg::ALL {
        let keys: [GeneratedSigningKey; 4] = std::array::from_fn(|_| generate(alg, &port));
        for (i, key) in keys.iter().take(3).enumerate() {
            let at = 100 * (1 + i64::try_from(i).expect("index"));
            ring = ring
                .publish(key, at)
                .and_then(|r| r.switch(kid(key), at + 10))
                .expect("rotate");
        }
        ring = ring
            .retire(kid(&keys[0]), 400)
            .and_then(|r| r.publish(&keys[3], 410))
            .expect("retire and publish");
        sets.push(keys);
    }
    (ring, sets, port)
}

fn stored(records: Vec<SigningKeyRecord>) -> MemoryRingPort {
    MemoryRingPort {
        records: Mutex::new(records),
        fail: false,
    }
}

fn load(port: &MemoryRingPort) -> Result<SigningKeyRing, SigningKeyLoadError> {
    block_on(load_ring(port, &RingSha))
}

fn read_back(ring: &SigningKeyRing) -> SigningKeyRing {
    let port = MemoryRingPort::default();
    block_on(save_ring(&port, &SigningKeyRing::default(), ring)).expect("save");
    load(&port).expect("load")
}

fn records_of(ring: &SigningKeyRing) -> Vec<SigningKeyRecord> {
    let port = MemoryRingPort::default();
    block_on(save_ring(&port, &SigningKeyRing::default(), ring)).expect("save");
    port.records.into_inner().expect("records")
}

#[test]
fn sign21_round_trip_keeps_every_phase() {
    let (ring, sets, _) = all_phases();
    let reloaded = read_back(&ring);
    assert!(reloaded == ring);
    for keys in &sets {
        let got: Vec<_> = keys
            .iter()
            .map(|k| {
                let e = reloaded.entry(kid(k)).expect("entry");
                assert!(e.public_key() == k.public_key() && e.key_ref() == k.key_ref());
                (e.phase(), e.since_ms())
            })
            .collect();
        let want = [
            (Retired, 400),
            (Superseded, 310),
            (Active, 310),
            (Standby, 410),
        ];
        assert_eq!(got, want);
    }
    let empty = SigningKeyRing::default();
    assert!(read_back(&empty) == empty);
}

#[test]
fn sign23_retired_kid_is_not_reused_after_read_back() {
    let (ring, sets, _) = all_phases();
    let reloaded = read_back(&ring);
    for keys in &sets {
        let rejected = Err(SigningKeyTransitionRejected);
        assert_eq!(reloaded.publish(&keys[0], 1_000), rejected);
        assert_eq!(reloaded.switch(kid(&keys[0]), 1_000), rejected);
    }
}

#[test]
fn transition_time_is_still_checked_after_read_back() {
    let (ring, sets, _) = all_phases();
    let reloaded = read_back(&ring);
    let rejected = Err(SigningKeyTransitionRejected);
    for [_, superseded, _, standby] in &sets {
        for at in [409, 410] {
            assert_eq!(reloaded.switch(kid(standby), at), rejected);
        }
        assert!(reloaded.switch(kid(standby), 411).is_ok());
        for at in [309, 310] {
            assert_eq!(reloaded.retire(kid(superseded), at), rejected);
        }
        assert!(reloaded.retire(kid(superseded), 311).is_ok());
    }
}

/// `alg` の鍵を 1 本持ち、`phase` にした保存値。
fn record(alg: SigningAlg, port: &SerialPort, phase: SigningKeyPhase) -> SigningKeyRecord {
    let ring = SigningKeyRing::default()
        .publish(&generate(alg, port), 100)
        .expect("publish");
    let mut record = records_of(&ring).remove(0);
    record.phase = phase;
    record
}

#[test]
fn restore_rejects_broken_records() {
    let port = SerialPort::default();
    let rejected = Err(SigningKeyLoadError::Rejected);
    for alg in SigningAlg::ALL {
        let good = record(alg, &port, Standby);
        let other = record(alg, &port, Standby);
        assert!(load(&stored(vec![good.clone(), other.clone()])).is_ok());

        // 別の鍵の kid。
        let mut wrong = good.clone();
        wrong.kid = other.kid.clone();
        assert_eq!(load(&stored(vec![wrong])), rejected, "{alg:?}");

        // 接頭辞が別の方式の kid。
        let (from, to) = match alg {
            SigningAlg::Es256 => ("es256-", "rs256-"),
            SigningAlg::Rs256 => ("rs256-", "es256-"),
        };
        let mut wrong = good.clone();
        let renamed = good.kid.as_str().replacen(from, to, 1);
        wrong.kid = SigningKeyId::new(renamed).expect("kid");
        assert!(wrong.kid != good.kid);
        assert_eq!(load(&stored(vec![wrong])), rejected, "{alg:?}");

        // kid の重複（同じ状態どうし・退役と待機）。
        let mut retired = good.clone();
        retired.phase = Retired;
        for pair in [
            vec![good.clone(), good.clone()],
            vec![retired.clone(), good.clone()],
        ] {
            assert_eq!(load(&stored(pair)), rejected, "{alg:?}");
        }

        let two_active = vec![record(alg, &port, Active), record(alg, &port, Active)];
        assert_eq!(load(&stored(two_active)), rejected, "{alg:?}");
    }
    // 対照: 方式が違う有効な鍵は 2 本でも通る。
    let one_each = SigningAlg::ALL.map(|alg| record(alg, &port, Active));
    assert!(load(&stored(one_each.into())).is_ok());
}

#[test]
fn audb24_concurrent_switch_keeps_the_first_write() {
    let serial = SerialPort::default();
    for alg in SigningAlg::ALL {
        let [k0, k1, k2] = std::array::from_fn(|_| generate(alg, &serial));
        let base = SigningKeyRing::default()
            .publish(&k0, 100)
            .and_then(|r| r.switch(kid(&k0), 110))
            .and_then(|r| r.publish(&k1, 120))
            .and_then(|r| r.publish(&k2, 120))
            .expect("base");
        let port = MemoryRingPort::default();
        block_on(save_ring(&port, &SigningKeyRing::default(), &base)).expect("save base");
        let first = base.switch(kid(&k1), 200).expect("first");
        let second = base.switch(kid(&k2), 200).expect("second");

        block_on(save_ring(&port, &base, &first)).expect("save first");
        assert_eq!(
            block_on(save_ring(&port, &base, &second)),
            Err(SigningKeySaveError::Conflict),
            "{alg:?}"
        );
        let now = load(&port).expect("load");
        assert!(now == first, "{alg:?}");
        assert_eq!(now.active(alg), Some(k1.registration()), "{alg:?}");
        let active = now.entries().iter().filter(|e| e.phase() == Active);
        assert_eq!(active.count(), 1, "{alg:?}");
    }
}

#[test]
fn port_failure_and_rejected_value_are_distinguished() {
    let port = MemoryRingPort {
        fail: true,
        ..MemoryRingPort::default()
    };
    assert_eq!(load(&port), Err(SigningKeyLoadError::Unavailable));
    let empty = SigningKeyRing::default();
    assert_eq!(
        block_on(save_ring(&port, &empty, &empty)),
        Err(SigningKeySaveError::Failed)
    );
}

fn is_send<F: Future + Send>(_: &F) {}

#[test]
fn load_and_save_futures_are_send() {
    let port = MemoryRingPort::default();
    let ring = SigningKeyRing::default();
    is_send(&load_ring(&port, &RingSha));
    is_send(&save_ring(&port, &ring, &ring));
}

#[test]
fn secr23_debug_does_not_show_key_values() {
    let port = SerialPort::default();
    for alg in SigningAlg::ALL {
        let record = record(alg, &port, Standby);
        let ring = load(&stored(vec![record.clone()])).expect("load");
        let shown = format!(
            "{record:?} {ring:?} {SigningKeyRingPortFailed:?} {:?}",
            SigningKeyLoadError::Rejected
        );
        assert!(!shown.contains(record.kid.as_str()));
        assert!(!shown.contains(record.key_ref.as_str()));
        assert!(shown.contains("SigningPublicKey(..)"));
    }
}

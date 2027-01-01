//! 保存と読み戻し: 往復で状態が保たれ、検査に外れた保存値と古い前提の保存は拒む。

use std::future::Future;

use super::generate::*;
use super::lifecycle::*;
use super::store::*;
use super::test_support::{MemoryRingPort, RingSha, SerialPort, all_phases, block_on};
use crate::db_contract::SigningKeyId;
use crate::signing_alg::SigningAlg;

use SigningKeyPhase::{Active, Retired, Standby, Superseded};

fn generate(alg: SigningAlg, port: &SerialPort) -> GeneratedSigningKey {
    generate_signing_key(alg, port, &RingSha).expect("generate")
}

fn kid(key: &GeneratedSigningKey) -> &SigningKeyId {
    key.registration().kid()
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
    let (ring, sets, _) = all_phases(&SigningAlg::ALL);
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
    let (ring, sets, _) = all_phases(&SigningAlg::ALL);
    let reloaded = read_back(&ring);
    for keys in &sets {
        let rejected = Err(SigningKeyTransitionRejected);
        assert_eq!(reloaded.publish(&keys[0], 1_000), rejected);
        assert_eq!(reloaded.switch(kid(&keys[0]), 1_000), rejected);
    }
}

#[test]
fn transition_time_is_still_checked_after_read_back() {
    let (ring, sets, _) = all_phases(&SigningAlg::ALL);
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
        assert!(load(&MemoryRingPort::stored(vec![good.clone(), other.clone()])).is_ok());

        // 別の鍵の kid。
        let mut wrong = good.clone();
        wrong.kid = other.kid.clone();
        assert_eq!(
            load(&MemoryRingPort::stored(vec![wrong])),
            rejected,
            "{alg:?}"
        );

        // 接頭辞が別の方式の kid。
        let (from, to) = match alg {
            SigningAlg::Es256 => ("es256-", "rs256-"),
            SigningAlg::Rs256 => ("rs256-", "es256-"),
        };
        let mut wrong = good.clone();
        let renamed = good.kid.as_str().replacen(from, to, 1);
        wrong.kid = SigningKeyId::new(renamed).expect("kid");
        assert!(wrong.kid != good.kid);
        assert_eq!(
            load(&MemoryRingPort::stored(vec![wrong])),
            rejected,
            "{alg:?}"
        );

        // kid の重複（同じ状態どうし・退役と待機）。参照は分けて、kid の検査だけに掛ける。
        let mut twin = good.clone();
        twin.key_ref = other.key_ref.clone();
        let mut retired = twin.clone();
        retired.phase = Retired;
        for pair in [vec![good.clone(), twin], vec![retired, good.clone()]] {
            assert_eq!(load(&MemoryRingPort::stored(pair)), rejected, "{alg:?}");
        }

        // kid は違い、鍵の参照だけが同じ（退役を含む）。
        for phase in [Standby, Retired] {
            let mut shared = other.clone();
            shared.key_ref = good.key_ref.clone();
            shared.phase = phase;
            assert_eq!(
                load(&MemoryRingPort::stored(vec![good.clone(), shared])),
                rejected,
                "{alg:?}"
            );
        }

        let two_active = vec![record(alg, &port, Active), record(alg, &port, Active)];
        assert_eq!(
            load(&MemoryRingPort::stored(two_active)),
            rejected,
            "{alg:?}"
        );
    }
    // 対照: 方式が違う有効な鍵は 2 本でも通る。
    let one_each = SigningAlg::ALL.map(|alg| record(alg, &port, Active));
    assert!(load(&MemoryRingPort::stored(one_each.into())).is_ok());
}

#[test]
fn audb24_save_from_a_stale_ring_is_a_conflict() {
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
        // before だけを読み直して古い after を使い回すと、状態の巻き戻しになるので拒む。
        assert_eq!(
            block_on(save_ring(&port, &first, &second)),
            Err(SigningKeySaveError::Rejected),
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
fn sign23_save_rejects_dropped_rows_and_backward_changes() {
    for alg in SigningAlg::ALL {
        let (ring, sets, serial) = all_phases(&[alg]);
        let [retired, _, _, standby] = &sets[0];
        let records = records_of(&ring);
        let port = MemoryRingPort::stored(records.clone());
        let without = |key: &GeneratedSigningKey| {
            let mut rest = records.clone();
            rest.retain(|r| &r.kid != kid(key));
            load(&MemoryRingPort::stored(rest)).expect("load")
        };
        // 行は全て残し、退役した鍵だけを戻す。有効へ戻す形は、今の有効な鍵を猶予中にして読み込めるようにする。
        let revived = [Standby, Active, Superseded].map(|phase| {
            let mut revived = records.clone();
            for record in &mut revived {
                if &record.kid == kid(retired) {
                    record.phase = phase;
                } else if phase == Active && record.phase == Active {
                    record.phase = Superseded;
                }
            }
            load(&MemoryRingPort::stored(revived)).expect("load")
        });
        // 同じ kid のまま鍵の参照を差し替える。
        let mut swapped = records.clone();
        for record in &mut swapped {
            if &record.kid == kid(standby) {
                record.key_ref = SigningKeyRef::new("other-ref".into()).expect("ref");
            }
        }
        let swapped = load(&MemoryRingPort::stored(swapped)).expect("load");
        let broken = [
            SigningKeyRing::default(),
            without(retired),
            without(standby),
            swapped,
        ];
        for after in broken.into_iter().chain(revived) {
            assert_eq!(
                block_on(save_ring(&port, &ring, &after)),
                Err(SigningKeySaveError::Rejected),
                "{alg:?}"
            );
            assert!(load(&port).expect("load") == ring, "{alg:?}");
        }
        // 対照: 行を残して足すだけの保存は通る。
        let added = ring.publish(&generate(alg, &serial), 500).expect("publish");
        assert_eq!(block_on(save_ring(&port, &ring, &added)), Ok(()), "{alg:?}");
    }
}

#[test]
fn port_failure_is_reported() {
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
        let ring = load(&MemoryRingPort::stored(vec![record.clone()])).expect("load");
        let shown = format!(
            "{record:?} {ring:?} {SigningKeyRingPortFailed:?} {:?}",
            SigningKeyLoadError::Rejected
        );
        assert!(!shown.contains(record.kid.as_str()));
        assert!(!shown.contains(record.key_ref.as_str()));
        assert!(shown.contains("SigningPublicKey(..)"));
    }
}

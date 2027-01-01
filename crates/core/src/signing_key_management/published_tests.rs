//! 公開鍵の集合: 退役していない鍵だけを載せ、保存値の並びに依らない。

use std::sync::Mutex;

use super::generate::*;
use super::lifecycle::*;
use super::published::PublishedKeySet;
use super::store::*;
use super::test_support::{MemoryRingPort, RingSha, SerialPort, block_on};
use crate::signing_alg::SigningAlg;

/// 退役・猶予中・有効・待機の順の鍵と、その集まり。
fn all_phases(alg: SigningAlg) -> (SigningKeyRing, [GeneratedSigningKey; 4]) {
    let port = SerialPort::default();
    let keys: [GeneratedSigningKey; 4] =
        std::array::from_fn(|_| generate_signing_key(alg, &port, &RingSha).expect("generate"));
    let mut ring = SigningKeyRing::default();
    for (i, key) in keys.iter().take(3).enumerate() {
        let at = 100 * (1 + i64::try_from(i).expect("index"));
        ring = ring
            .publish(key, at)
            .and_then(|r| r.switch(key.registration().kid(), at + 10))
            .expect("rotate");
    }
    let ring = ring
        .retire(keys[0].registration().kid(), 400)
        .and_then(|r| r.publish(&keys[3], 410))
        .expect("retire and publish");
    (ring, keys)
}

fn load(port: &MemoryRingPort) -> SigningKeyRing {
    block_on(load_ring(port, &RingSha)).expect("load")
}

fn listed(set: &PublishedKeySet, key: &GeneratedSigningKey) -> bool {
    set.keys().iter().any(|p| {
        p.kid() == key.registration().kid()
            && p.alg() == key.registration().alg()
            && p.public_key() == key.public_key()
    })
}

#[test]
fn sign29_retired_keys_are_not_published_even_after_read_back() {
    for alg in SigningAlg::ALL {
        let (ring, keys) = all_phases(alg);
        let port = MemoryRingPort::default();
        block_on(save_ring(&port, &SigningKeyRing::default(), &ring)).expect("save");
        for set in [&ring, &load(&port)].map(PublishedKeySet::from_ring) {
            let got = keys.each_ref().map(|k| listed(&set, k));
            assert_eq!(got, [false, true, true, true], "{alg:?}");
            assert_eq!(set.keys().len(), 3, "{alg:?}");
        }
    }
}

#[test]
fn published_set_does_not_depend_on_stored_order() {
    for alg in SigningAlg::ALL {
        let (ring, _) = all_phases(alg);
        let port = MemoryRingPort::default();
        block_on(save_ring(&port, &SigningKeyRing::default(), &ring)).expect("save");
        let mut reversed = port.records.into_inner().expect("records");
        reversed.reverse();
        let reversed = load(&MemoryRingPort {
            records: Mutex::new(reversed),
            fail: false,
        });
        assert!(reversed != ring, "{alg:?}");
        assert_eq!(
            PublishedKeySet::from_ring(&reversed),
            PublishedKeySet::from_ring(&ring),
            "{alg:?}"
        );
    }
}

#[test]
fn secr23_published_set_debug_does_not_show_refs() {
    for alg in SigningAlg::ALL {
        let (ring, keys) = all_phases(alg);
        let shown = format!("{:?}", PublishedKeySet::from_ring(&ring));
        for key in &keys {
            assert!(!shown.contains(key.key_ref().as_str()), "{alg:?}");
            assert!(
                !shown.contains(key.registration().kid().as_str()),
                "{alg:?}"
            );
        }
    }
}

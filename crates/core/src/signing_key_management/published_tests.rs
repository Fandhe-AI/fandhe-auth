//! 公開鍵の集合: 退役していない鍵だけを載せ、保存値の並びに依らない。

use super::generate::*;
use super::lifecycle::*;
use super::published::PublishedKeySet;
use super::store::*;
use super::test_support::{MemoryRingPort, RingSha, all_phases, block_on};
use crate::signing_alg::SigningAlg;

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
        let (ring, sets, _) = all_phases(&[alg]);
        let keys = &sets[0];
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
        let (ring, _, _) = all_phases(&[alg]);
        let port = MemoryRingPort::default();
        block_on(save_ring(&port, &SigningKeyRing::default(), &ring)).expect("save");
        let mut reversed = port.records.into_inner().expect("records");
        reversed.reverse();
        let reversed = load(&MemoryRingPort::stored(reversed));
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
        let (ring, sets, _) = all_phases(&[alg]);
        let keys = &sets[0];
        let shown = format!("{:?}", PublishedKeySet::from_ring(&ring));
        for key in keys {
            assert!(!shown.contains(key.key_ref().as_str()), "{alg:?}");
            assert!(
                !shown.contains(key.registration().kid().as_str()),
                "{alg:?}"
            );
        }
    }
}

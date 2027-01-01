//! nonce の HMAC の口の試験（AGCR-56・AGCR-25・HOST-23）。代替の口は形の確認用で、契約テストの本体ではない。

use std::sync::Arc;

use super::nonce_mac::{NonceMacError, NonceMacPort};
use super::port_fakes::{ConfiguredNonceMac, fresh_material};
use super::test_support::run;

fn assert_send<T: Send>(_: &T) {}

#[test]
fn agcr_27_nonce_mac_error_debug_is_fixed() {
    for e in [NonceMacError::Missing, NonceMacError::Unavailable] {
        assert_eq!(format!("{e:?}"), "NonceMacError(..)");
    }
}

#[test]
fn agcr_56_nonce_mac_port_present_and_missing() {
    let present = ConfiguredNonceMac::present(fresh_material());
    let f = present.mac_sha256(b"input");
    assert_send(&f);
    assert!(run(f).is_ok());
    assert!(matches!(
        run(ConfiguredNonceMac::missing().mac_sha256(b"input")),
        Err(NonceMacError::Missing)
    ));
    assert!(matches!(
        run(ConfiguredNonceMac::unavailable().mac_sha256(b"input")),
        Err(NonceMacError::Unavailable)
    ));
}

#[test]
fn host_23_port_is_shared() {
    let p = Arc::new(ConfiguredNonceMac::present(fresh_material()));
    let q = Arc::clone(&p);
    let h = std::thread::spawn(move || run(q.mac_sha256(b"input")).is_ok());
    assert!(run(p.mac_sha256(b"input")).is_ok());
    assert!(h.join().unwrap());
}

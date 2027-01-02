//! 4 つの口を受ける検証の段の試験（AGCR-56・AGCR-19・AGCR-20・AGCR-23・AGCR-25）。
//! 代替の口は形の確認用で、契約テストの本体ではない（5/6）。合格は proof の受理でも AGCR-56 を満たした証拠でもない（ACPT-7）。

use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use fandhe_auth_secret::SecretString;

use super::DpopError;
use super::d6_tests::q;
use super::nonce_mac::{NonceMacError, NonceMacPort};
use super::public_url::{PublicUrlError, PublicUrlResolver, RequestPath, TrustedPublicUrl};
use super::replay::{RecordOutcome, ReplayKey, ReplayStore, ReplayStoreError};
use super::test_support::{base, enc, limits, run, signed};
use super::thumbprint::{Sha256Port, key_thumbprint};
use super::verifier::{DpopPorts, PortCheckError, PortsChecked, ProofRequest, ProofSite};
use crate::ports::Clock;
use crate::ports::fixed::FixedClock;

type Count = Arc<AtomicUsize>;

fn n(c: &Count) -> usize {
    c.load(Ordering::SeqCst)
}

/// 暗号ではない決定的な偽の digest。
pub(super) struct StubSha;

impl Sha256Port for StubSha {
    fn digest(&self, input: &[u8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (k, o) in out.iter_mut().enumerate() {
            let mut h: u64 = 0x0123_4567_89ab_cdef ^ (k as u64);
            for b in input {
                h = (h ^ u64::from(*b)).wrapping_mul(0x0000_0100_0000_0f01 + 2 * (k as u64));
            }
            h ^= h >> 32;
            h = h.wrapping_mul(0xd6e8_feb8_6659_fd93);
            *o = (h >> 7) as u8;
        }
        out
    }
}

struct CountingClock(FixedClock, Count);

impl Clock for CountingClock {
    fn now(&self) -> i64 {
        self.1.fetch_add(1, Ordering::SeqCst);
        self.0.now()
    }
}

#[derive(Clone, Copy)]
enum Store {
    Memory,
    Unavailable,
    Unknown,
}

struct TestStore {
    mode: Store,
    seen: Mutex<HashSet<([u8; 32], [u8; 32])>>,
    calls: Count,
}

impl ReplayStore for TestStore {
    async fn record_once(
        &self,
        key: &ReplayKey,
        _: i64,
    ) -> Result<RecordOutcome, ReplayStoreError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        match self.mode {
            Store::Unavailable => Err(ReplayStoreError::Unavailable),
            Store::Unknown => Err(ReplayStoreError::Unknown),
            Store::Memory => {
                let k = (*key.thumbprint_bytes(), *key.jti_sha256());
                Ok(if self.seen.lock().unwrap().insert(k) {
                    RecordOutcome::Recorded
                } else {
                    RecordOutcome::AlreadyUsed
                })
            }
        }
    }
}

struct TestMac(Option<NonceMacError>, Count);

impl NonceMacPort for TestMac {
    async fn mac_sha256(&self, _: &[u8]) -> Result<[u8; 32], NonceMacError> {
        self.1.fetch_add(1, Ordering::SeqCst);
        match &self.0 {
            None => Ok([0; 32]),
            Some(NonceMacError::Missing) => Err(NonceMacError::Missing),
            Some(NonceMacError::Unavailable) => Err(NonceMacError::Unavailable),
        }
    }
}

enum Url {
    Base(&'static str),
    Unresolvable,
}

struct TestUrl(Url);

impl PublicUrlResolver for TestUrl {
    fn resolve(&self, path: &RequestPath) -> Result<TrustedPublicUrl, PublicUrlError> {
        match &self.0 {
            Url::Base(b) => TrustedPublicUrl::new(&format!("{b}{}", path.as_str())),
            Url::Unresolvable => Err(PublicUrlError::Unresolvable),
        }
    }
}

struct Counts {
    clock: Count,
    store: Count,
    key: Count,
}

type TestPorts = DpopPorts<CountingClock, TestStore, TestMac, TestUrl>;

fn ports(i: usize, store: Store, key: Option<NonceMacError>, url: Url) -> (TestPorts, Counts) {
    ports_at((1_700_000_000 + i as i64) * 1000, store, key, url)
}

fn ports_at(
    now_ms: i64,
    store: Store,
    key: Option<NonceMacError>,
    url: Url,
) -> (TestPorts, Counts) {
    let c = Counts {
        clock: Count::default(),
        store: Count::default(),
        key: Count::default(),
    };
    let p = DpopPorts::new(
        CountingClock(FixedClock::new(now_ms), c.clock.clone()),
        TestStore {
            mode: store,
            seen: Mutex::default(),
            calls: c.store.clone(),
        },
        TestMac(key, c.key.clone()),
        TestUrl(url),
    );
    (p, c)
}

fn ok_ports(i: usize) -> (TestPorts, Counts) {
    ports(i, Store::Memory, None, Url::Base("https://example.test"))
}

fn path() -> RequestPath {
    RequestPath::new("/t").unwrap()
}

fn token() -> SecretString {
    SecretString::new("access-token-value".to_string())
}

fn ath() -> String {
    enc(&StubSha.digest(b"access-token-value"))
}

fn check(
    p: &TestPorts,
    proof: &super::signature::SignedProof,
    site: ProofSite<'_>,
    method: &str,
) -> Result<PortsChecked, PortCheckError> {
    let path = path();
    let req = ProofRequest {
        method,
        path: &path,
        client_id: "client-a",
        site,
    };
    run(p.check_with_ports(proof, &req, limits(), &StubSha))
}

/// `TestMac`（MAC が 0 の 32 バイト）の nonce を載せた `/token` の proof。
fn token_proof(i: usize) -> super::signature::SignedProof {
    signed(&base(i).p("nonce", &q(&enc(&[0; 32]))))
}

fn resource_proof(i: usize) -> (super::signature::SignedProof, String) {
    let with_ath = signed(&base(i).p("ath", &q(&ath())));
    let jkt = key_thumbprint(with_ath.key(), &StubSha).to_base64url();
    (with_ath, jkt)
}

#[test]
fn agcr_56_token_endpoint_passes_with_all_four_ports() {
    let (p, c) = ok_ports(1);
    let proof = token_proof(1);
    assert!(check(&p, &proof, ProofSite::TokenEndpoint, "POST").is_ok());
    assert_eq!((n(&c.clock), n(&c.store), n(&c.key)), (1, 1, 1));
}

#[test]
fn agcr_56_resource_passes_with_ath_and_cnf() {
    let (p, _) = ok_ports(2);
    let (proof, jkt) = resource_proof(2);
    let tok = token();
    let site = ProofSite::Resource {
        access_token: &tok,
        cnf_jkt: Some(&jkt),
    };
    assert!(check(&p, &proof, site, "POST").is_ok());
}

#[test]
fn agcr_21_22_resource_rejects_wrong_ath_and_missing_cnf() {
    let (p, c) = ok_ports(3);
    let (proof, jkt) = resource_proof(3);
    let other = SecretString::new("other".to_string());
    let site = ProofSite::Resource {
        access_token: &other,
        cnf_jkt: Some(&jkt),
    };
    assert!(matches!(
        check(&p, &proof, site, "POST"),
        Err(PortCheckError::Proof(DpopError::Ath))
    ));
    let tok = token();
    let site = ProofSite::Resource {
        access_token: &tok,
        cnf_jkt: None,
    };
    assert!(matches!(
        check(&p, &proof, site, "POST"),
        Err(PortCheckError::Proof(DpopError::CnfJkt))
    ));
    assert_eq!((n(&c.store), n(&c.key)), (0, 0));
}

#[test]
fn agcr_21_22_token_endpoint_does_not_check_ath_or_cnf() {
    let (p, _) = ok_ports(4);
    assert!(check(&p, &token_proof(4), ProofSite::TokenEndpoint, "POST").is_ok());
}

#[test]
fn agcr_20_fixed_clock_outside_window_rejects() {
    let (p, c) = ports_at(
        (1_700_000_000 + 5 + 3600) * 1000,
        Store::Memory,
        None,
        Url::Base("https://example.test"),
    );
    let proof = signed(&base(5));
    assert!(matches!(
        check(&p, &proof, ProofSite::TokenEndpoint, "POST"),
        Err(PortCheckError::Proof(DpopError::Iat))
    ));
    assert_eq!((n(&c.clock), n(&c.store), n(&c.key)), (1, 0, 0));
}

#[test]
fn agcr_19_resolver_decides_htu() {
    for url in [Url::Base("https://other.test"), Url::Unresolvable] {
        let (p, c) = ports(6, Store::Memory, None, url);
        assert!(matches!(
            check(&p, &signed(&base(6)), ProofSite::TokenEndpoint, "POST"),
            Err(PortCheckError::Proof(DpopError::Htu))
        ));
        assert_eq!((n(&c.store), n(&c.key)), (0, 0));
    }
}

#[test]
fn agcr_18_method_mismatch_rejects_before_other_ports() {
    let (p, c) = ok_ports(7);
    assert!(matches!(
        check(&p, &signed(&base(7)), ProofSite::TokenEndpoint, "GET"),
        Err(PortCheckError::Proof(DpopError::Htm))
    ));
    assert_eq!((n(&c.store), n(&c.key)), (0, 0));
}

#[test]
fn agcr_25_nonce_mac_failure_rejects_without_recording() {
    // nonce の有り（検証）と無し（発行）の両方。
    for proof in [token_proof(8), signed(&base(8))] {
        for e in [NonceMacError::Missing, NonceMacError::Unavailable] {
            let (p, c) = ports(8, Store::Memory, Some(e), Url::Base("https://example.test"));
            assert!(matches!(
                check(&p, &proof, ProofSite::TokenEndpoint, "POST"),
                Err(PortCheckError::NonceUnavailable)
            ));
            assert_eq!((n(&c.key), n(&c.store)), (1, 0));
        }
    }
}

#[test]
fn agcr_25_empty_client_id_rejects_without_port_or_record() {
    let (p, c) = ok_ports(12);
    let path = path();
    let req = ProofRequest {
        method: "POST",
        path: &path,
        client_id: "",
        site: ProofSite::TokenEndpoint,
    };
    assert!(matches!(
        run(p.check_with_ports(&signed(&base(12)), &req, limits(), &StubSha)),
        Err(PortCheckError::NonceUnavailable)
    ));
    assert_eq!((n(&c.key), n(&c.store)), (0, 0));
}

#[test]
fn agcr_23_second_use_and_store_failures_reject() {
    let (p, c) = ok_ports(9);
    let proof = token_proof(9);
    assert!(check(&p, &proof, ProofSite::TokenEndpoint, "POST").is_ok());
    assert!(matches!(
        check(&p, &proof, ProofSite::TokenEndpoint, "POST"),
        Err(PortCheckError::ReplayRefused)
    ));
    assert_eq!(n(&c.store), 2);
    for s in [Store::Unavailable, Store::Unknown] {
        let (p, c) = ports(9, s, None, Url::Base("https://example.test"));
        assert!(matches!(
            check(&p, &proof, ProofSite::TokenEndpoint, "POST"),
            Err(PortCheckError::ReplayRefused)
        ));
        assert_eq!(n(&c.store), 1);
    }
}

#[test]
fn agcr_56_debug_hides_values() {
    let (p, _) = ok_ports(10);
    let path = path();
    let tok = token();
    let req = ProofRequest {
        method: "POST",
        path: &path,
        client_id: "client-a",
        site: ProofSite::Resource {
            access_token: &tok,
            cnf_jkt: Some("jkt-value"),
        },
    };
    assert_eq!(format!("{p:?}"), "DpopPorts(..)");
    assert_eq!(format!("{req:?}"), "ProofRequest(..)");
    assert_eq!(format!("{:?}", req.site), "ProofSite(..)");
    assert_eq!(
        format!("{:?}", PortCheckError::Proof(DpopError::Iat)),
        "PortCheckError(..)"
    );
    let ok = check(&p, &token_proof(10), ProofSite::TokenEndpoint, "POST").unwrap();
    assert_eq!(format!("{ok:?}"), "PortsChecked(..)");
}

#[test]
fn agcr_56_future_is_send() {
    fn assert_send<T: Send>(_: &T) {}
    let (p, _) = ok_ports(11);
    let proof = token_proof(11);
    let path = path();
    let req = ProofRequest {
        method: "POST",
        path: &path,
        client_id: "client-a",
        site: ProofSite::TokenEndpoint,
    };
    let fut = p.check_with_ports(&proof, &req, limits(), &StubSha);
    assert_send(&fut);
}

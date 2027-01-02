//! `/token` と下流での D14 の試験（AGCR-23）。口は代替で、合格は proof の受理でも〔実機〕の証拠でもない（ACPT-7）。
//! 代替の口は形の確認用で、AUDB-71 の契約テストの代わりではない（AUDB-6）。場所ごとに別の記録を持つ（下流の stub はメモリ）。

use std::sync::atomic::{AtomicUsize, Ordering};

use fandhe_auth_secret::SecretString;

use super::ath::check_ath;
use super::cnf::check_cnf_jkt;
use super::d6_tests::q;
use super::htu::check_htu;
use super::iat::check_iat;
use super::method::check_htm;
use super::nonce_mac::{NonceMacError, NonceMacPort};
use super::public_url::{PublicUrlError, PublicUrlResolver, RequestPath, TrustedPublicUrl};
use super::rejection::{DpopRejection, ProofPlace};
use super::replay::{RecordOutcome, ReplayKey, ReplayStore, ReplayStoreError, check_jti_once};
use super::test_support::{
    MemStore, Proof, base, enc, limits, rec, run, signed, window, with_nonce,
};
use super::thumbprint::{Sha256Port, key_thumbprint};
use super::verifier::{DpopPorts, PortCheckError, ProofRequest, ProofSite};
use super::{DpopCheck, DpopError};
use crate::ports::fixed::FixedClock;

const TOKEN_URL: &str = "https://example.test/token";
const RESOURCE_URL: &str = "https://example.test/resource";
const NOW_S: i64 = 1_700_000_000;

fn now_ms(i: usize) -> i64 {
    (NOW_S + i as i64) * 1000
}

fn access_token(i: usize) -> SecretString {
    SecretString::new(format!("token-{i}"))
}

fn token_proof(i: usize) -> Proof {
    base(i).p("htu", &q(TOKEN_URL))
}

fn resource_proof(i: usize) -> Proof {
    let ath = enc(&rec().digest(access_token(i).expose().as_bytes()));
    base(i)
        .p("htu", &q(RESOURCE_URL))
        .p("htm", &q("GET"))
        .p("ath", &q(&ath))
}

/// D7 → D8 → D9 → D11 → D14。
fn present_token<S: ReplayStore>(p: &Proof, store: &S) -> Result<(), DpopError> {
    let s = signed(p);
    check_htm(&s, "POST")?;
    check_htu(&s, TOKEN_URL)?;
    check_iat(&s, now_ms(p.i), window())?;
    run(check_jti_once(&s, &rec(), store, now_ms(p.i)))
}

/// D7 → D8 → D9 → D11 → D12 → D13 → D14。
fn present_resource<S: ReplayStore>(p: &Proof, token: usize, store: &S) -> Result<(), DpopError> {
    let s = signed(p);
    let jkt = key_thumbprint(s.key(), &rec()).to_base64url();
    present_resource_bound(p, token, &jkt, store)
}

/// `cnf.jkt` を外から渡す版（D13 の失敗の試験用）。
fn present_resource_bound<S: ReplayStore>(
    p: &Proof,
    token: usize,
    jkt: &str,
    store: &S,
) -> Result<(), DpopError> {
    let s = signed(p);
    check_htm(&s, "GET")?;
    check_htu(&s, RESOURCE_URL)?;
    check_iat(&s, now_ms(p.i), window())?;
    check_ath(&s, &access_token(token), &rec())?;
    check_cnf_jkt(&s, Some(jkt), &rec())?;
    run(check_jti_once(&s, &rec(), store, now_ms(p.i)))
}

fn assert_token_refused(e: DpopError) {
    assert_eq!(e, DpopError::Jti);
    assert_eq!(e.check(), DpopCheck::JtiOnce);
    let r = e.rejection_at(ProofPlace::TokenEndpoint);
    assert_eq!(r, DpopRejection::InvalidDpopProof);
    assert_eq!(r.oauth_error(), Some("invalid_dpop_proof"));
}

fn assert_resource_refused(e: DpopError) {
    assert_eq!(e, DpopError::Jti);
    assert_eq!(e.check(), DpopCheck::JtiOnce);
    let r = e.rejection_at(ProofPlace::Resource);
    assert_eq!(r, DpopRejection::Unauthorized);
    assert_eq!(r.oauth_error(), None);
}

#[test]
fn agcr_23_token_positive_control_100_accepted() {
    let store = MemStore::default();
    for i in 0..100 {
        assert!(present_token(&token_proof(i), &store).is_ok(), "{i}");
    }
}

#[test]
fn agcr_23_token_replay_100_all_refused() {
    let store = MemStore::default();
    for i in 0..100 {
        assert!(present_token(&token_proof(i), &store).is_ok());
    }
    for i in 0..100 {
        assert_token_refused(present_token(&token_proof(i), &store).expect_err("replay"));
    }
}

#[test]
fn agcr_23_resource_positive_control_100_accepted() {
    let store = MemStore::default();
    for i in 0..100 {
        assert!(
            present_resource(&resource_proof(i), i, &store).is_ok(),
            "{i}"
        );
    }
}

#[test]
fn agcr_23_resource_replay_100_all_refused() {
    let store = MemStore::default();
    for i in 0..100 {
        assert!(present_resource(&resource_proof(i), i, &store).is_ok());
    }
    for i in 0..100 {
        let e = present_resource(&resource_proof(i), i, &store).expect_err("replay");
        assert_resource_refused(e);
    }
}

#[test]
fn agcr_23_token_and_resource_pair_is_jti_and_key() {
    let store = MemStore::default();
    let a = token_proof(1).p("jti", "\"same\"");
    assert!(present_token(&a, &store).is_ok());
    assert!(present_token(&token_proof(2).p("jti", "\"same\""), &store).is_ok());
    assert!(present_token(&token_proof(1).p("jti", "\"other\""), &store).is_ok());
    assert_eq!(present_token(&a, &store), Err(DpopError::Jti));

    let store = MemStore::default();
    let r = resource_proof(1).p("jti", "\"same\"");
    assert!(present_resource(&r, 1, &store).is_ok());
    assert!(present_resource(&resource_proof(2).p("jti", "\"same\""), 2, &store).is_ok());
    assert!(present_resource(&resource_proof(1).p("jti", "\"other\""), 1, &store).is_ok());
    assert_eq!(present_resource(&r, 1, &store), Err(DpopError::Jti));
}

struct Counting(AtomicUsize);

impl ReplayStore for Counting {
    async fn record_once(&self, _: &ReplayKey, _: i64) -> Result<RecordOutcome, ReplayStoreError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(RecordOutcome::Recorded)
    }
}

fn calls(c: &Counting) -> usize {
    c.0.load(Ordering::SeqCst)
}

#[test]
fn agcr_23_token_failed_proof_does_not_consume_jti() {
    let counting = Counting(AtomicUsize::new(0));
    let store = MemStore::default();
    let bad: [(Proof, DpopCheck); 3] = [
        (token_proof(3).p("htm", "\"GET\""), DpopCheck::Htm),
        (
            token_proof(3).p("htu", &q("https://example.test/other")),
            DpopCheck::Htu,
        ),
        (token_proof(3).p("iat", "1600000000"), DpopCheck::Iat),
    ];
    for (p, c) in &bad {
        assert_eq!(present_token(p, &counting).expect_err("early").check(), *c);
        assert_eq!(present_token(p, &store).expect_err("early").check(), *c);
    }
    assert_eq!(calls(&counting), 0);
    assert!(present_token(&token_proof(3), &store).is_ok());
}

#[test]
fn agcr_23_resource_failed_proof_does_not_consume_jti() {
    let counting = Counting(AtomicUsize::new(0));
    let store = MemStore::default();
    let good = resource_proof(3);
    let bad: [(Proof, usize, DpopCheck); 4] = [
        (good.clone().p("htm", &q("POST")), 3, DpopCheck::Htm),
        (
            good.clone().p("htu", &q("https://example.test/other")),
            3,
            DpopCheck::Htu,
        ),
        (good.clone().p("iat", "1600000000"), 3, DpopCheck::Iat),
        (good.clone(), 99, DpopCheck::Ath),
    ];
    for (p, tok, c) in &bad {
        assert_eq!(
            present_resource(p, *tok, &counting)
                .expect_err("early")
                .check(),
            *c
        );
        assert_eq!(
            present_resource(p, *tok, &store)
                .expect_err("early")
                .check(),
            *c
        );
    }
    assert_eq!(calls(&counting), 0);
    assert!(present_resource(&good, 3, &store).is_ok());
}

#[test]
fn agcr_23_resource_cnf_jkt_mismatch_does_not_consume_jti() {
    let counting = Counting(AtomicUsize::new(0));
    let store = MemStore::default();
    let good = resource_proof(4);
    let wrong = enc(&rec().digest(b"other-key"));
    let e = present_resource_bound(&good, 4, &wrong, &counting).expect_err("cnf");
    assert_eq!(e.check(), DpopCheck::CnfJkt);
    let e = present_resource_bound(&good, 4, &wrong, &store).expect_err("cnf");
    assert_eq!(e.check(), DpopCheck::CnfJkt);
    assert_eq!(calls(&counting), 0);
    assert!(present_resource(&good, 4, &store).is_ok());
}

#[test]
fn agcr_23_token_proof_at_resource_does_not_consume_jti() {
    let counting = Counting(AtomicUsize::new(0));
    let e = present_resource(&token_proof(5), 5, &counting).expect_err("place");
    assert_eq!(e.check(), DpopCheck::Htm);
    assert_eq!(calls(&counting), 0);
}

struct Fixed(fn() -> Result<RecordOutcome, ReplayStoreError>, AtomicUsize);

impl ReplayStore for Fixed {
    async fn record_once(&self, _: &ReplayKey, _: i64) -> Result<RecordOutcome, ReplayStoreError> {
        self.1.fetch_add(1, Ordering::SeqCst);
        (self.0)()
    }
}

#[test]
fn agcr_23_store_failures_refuse_without_retry_at_both_places() {
    let cases: [fn() -> Result<RecordOutcome, ReplayStoreError>; 3] = [
        || Err(ReplayStoreError::Unavailable),
        || Err(ReplayStoreError::Unknown),
        || Ok(RecordOutcome::AlreadyUsed),
    ];
    for f in cases {
        let store = Fixed(f, AtomicUsize::new(0));
        for i in 0..100 {
            assert_eq!(present_token(&token_proof(i), &store), Err(DpopError::Jti));
        }
        assert_eq!(store.1.load(Ordering::SeqCst), 100);
        let store = Fixed(f, AtomicUsize::new(0));
        for i in 0..100 {
            let r = present_resource(&resource_proof(i), i, &store);
            assert_eq!(r, Err(DpopError::Jti));
        }
        assert_eq!(store.1.load(Ordering::SeqCst), 100);
    }
}

struct Key;

impl NonceMacPort for Key {
    async fn mac_sha256(&self, _: &[u8]) -> Result<[u8; 32], NonceMacError> {
        Ok([0; 32])
    }
}

struct Url;

impl PublicUrlResolver for Url {
    fn resolve(&self, path: &RequestPath) -> Result<TrustedPublicUrl, PublicUrlError> {
        TrustedPublicUrl::new(&format!("https://example.test{}", path.as_str()))
    }
}

/// 時計を固定した検証の段。記録は 1 つで、全ての呼び出しで使い回す。
fn ports() -> DpopPorts<FixedClock, MemStore, Key, Url> {
    DpopPorts::new(FixedClock::new(NOW_S * 1000), MemStore::default(), Key, Url)
}

fn at_now(p: Proof) -> Proof {
    p.p("iat", &NOW_S.to_string())
}

#[test]
fn agcr_23_ports_token_replay_100_all_refused() {
    let ports = ports();
    let path = RequestPath::new("/token").unwrap();
    let go = |i: usize| {
        let p = at_now(base(i).p("htu", &q(TOKEN_URL)));
        let req = ProofRequest {
            method: "POST",
            path: &path,
            client_id: "client-a",
            site: ProofSite::TokenEndpoint,
        };
        with_nonce(&p, |s| {
            run(ports.check_with_ports(s, &req, limits(), &rec()))
        })
    };
    for i in 0..100 {
        assert!(go(i).is_ok(), "{i}");
    }
    for i in 0..100 {
        assert!(matches!(go(i), Err(PortCheckError::ReplayRefused)));
    }
}

#[test]
fn agcr_23_ports_resource_replay_100_all_refused() {
    let ports = ports();
    let path = RequestPath::new("/resource").unwrap();
    let go = |i: usize| {
        let s = signed(&at_now(resource_proof(i)));
        let jkt = key_thumbprint(s.key(), &rec()).to_base64url();
        let tok = access_token(i);
        let req = ProofRequest {
            method: "GET",
            path: &path,
            client_id: "client-a",
            site: ProofSite::Resource {
                access_token: &tok,
                cnf_jkt: Some(&jkt),
            },
        };
        run(ports.check_with_ports(&s, &req, limits(), &rec()))
    };
    for i in 0..100 {
        assert!(go(i).is_ok(), "{i}");
    }
    for i in 0..100 {
        assert!(matches!(go(i), Err(PortCheckError::ReplayRefused)));
    }
}

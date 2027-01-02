//! D10（proof の `nonce`。AGCR-25）の試験。口は代替で、合格は proof の受理でも AGCR-25 を満たした証拠でもない（ACPT-7）。
//! 失敗の文言には番号だけを出し、nonce の値を出さない（SECR-23）。

use std::sync::atomic::{AtomicUsize, Ordering};

use fandhe_auth_secret::SecretString;

use super::claims::{ProofClaims, check_required_claims};
use super::compact::check_compact_jwt;
use super::d6_tests::q;
use super::limits::NonceStep;
use super::nonce::NonceRequest;
use super::nonce_mac::{NonceMacError, NonceMacPort};
use super::port_fakes::{
    Calls, ConfiguredNonceMac, ConfiguredPublicUrl, MemoryReplayStore, calls, fresh_material,
};
use super::public_url::RequestPath;
use super::rejection::{DPOP_NONCE_HEADER, DpopRejection, ProofPlace};
use super::test_support::{MAX, MAX_JTI, Proof, base, enc, limits, member, rec, run, signed};
use super::verifier::{DpopPorts, PortCheckError, PortsChecked, ProofRequest, ProofSite};
use super::{DpopCheck, DpopError};
use crate::ports::fixed::FixedClock;

const NOW_S: i64 = 1_700_000_000;
const NOW_MS: i64 = NOW_S * 1000;
const CLIENT: &str = "client-a";

type Ports<N> = DpopPorts<FixedClock, MemoryReplayStore, N, ConfiguredPublicUrl>;

fn ports<N: NonceMacPort>(mac: N) -> (Ports<N>, Calls) {
    let store = MemoryReplayStore::new();
    let stored = store.calls();
    let url = ConfiguredPublicUrl::new("https://example.test", &["/t"]);
    (
        DpopPorts::new(FixedClock::new(NOW_MS), store, mac, url),
        stored,
    )
}

/// 時刻を固定値に揃えた proof。
fn proof(i: usize) -> Proof {
    base(i).p("iat", &NOW_S.to_string())
}

fn with(i: usize, nonce: &str) -> Proof {
    proof(i).p("nonce", &q(nonce))
}

fn check_at<N: NonceMacPort>(
    p: &Ports<N>,
    proof: &Proof,
    method: &str,
    site: ProofSite<'_>,
) -> Result<PortsChecked, PortCheckError> {
    let path = RequestPath::new("/t").unwrap();
    let req = ProofRequest {
        method,
        path: &path,
        client_id: CLIENT,
        site,
    };
    run(p.check_with_ports(&signed(proof), &req, limits(), &rec()))
}

fn token<N: NonceMacPort>(p: &Ports<N>, proof: &Proof) -> Result<PortsChecked, PortCheckError> {
    check_at(p, proof, "POST", ProofSite::TokenEndpoint)
}

/// 同じ鍵の別の口で、`at_ms` の区切りの nonce を作る。
fn nonce_at(material: &SecretString, at_ms: i64) -> String {
    let req = NonceRequest::new(CLIENT, at_ms, NonceStep::initial()).expect("input");
    let port = ConfiguredNonceMac::present(material.clone());
    run(req.issue(&port))
        .expect("issue")
        .value()
        .expose()
        .to_string()
}

/// `use_dpop_nonce` の拒否から次の nonce を取り出す。
fn next_nonce(result: Result<PortsChecked, PortCheckError>, n: usize) -> String {
    match result {
        Err(PortCheckError::UseDpopNonce(next)) => next.value().expose().to_string(),
        _ => panic!("case {n}: not use_dpop_nonce"),
    }
}

fn is_base64url_43(s: &str) -> bool {
    s.len() == 43
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[test]
fn agcr_25_proofs_without_nonce_are_rejected_100_times() {
    let (p, stored) = ports(ConfiguredNonceMac::present(fresh_material()));
    for i in 0..100 {
        let Err(e) = token(&p, &proof(i)) else {
            panic!("case {i}: accepted");
        };
        assert!(matches!(e, PortCheckError::UseDpopNonce(_)), "case {i}");
        let dpop = e.dpop_error().expect("D10");
        assert_eq!(dpop, DpopError::Nonce);
        assert_eq!(dpop.check(), DpopCheck::Nonce);
        let kind = dpop.rejection_at(ProofPlace::TokenEndpoint);
        assert_eq!(kind.oauth_error(), Some("use_dpop_nonce"));
    }
    assert_eq!(DPOP_NONCE_HEADER, "DPoP-Nonce");
    assert_eq!(calls(&stored), 0);
}

#[test]
fn agcr_25_returned_nonce_is_the_current_step_value() {
    let material = fresh_material();
    let (p, _) = ports(ConfiguredNonceMac::present(material.clone()));
    let next = next_nonce(token(&p, &proof(1)), 1);
    assert!(is_base64url_43(&next));
    assert!(next == nonce_at(&material, NOW_MS), "not the current value");
}

#[test]
fn agcr_25_wrong_nonce_is_rejected_with_a_new_one() {
    let material = fresh_material();
    let (p, stored) = ports(ConfiguredNonceMac::present(material.clone()));
    let good = nonce_at(&material, NOW_MS);
    let first = if good.starts_with('A') { "B" } else { "A" };
    let bad = [
        proof(2).p("nonce", "1"),
        proof(2).p("nonce", "null"),
        with(2, ""),
        with(2, &format!("{first}{}", &good[1..])),
    ];
    for (n, candidate) in bad.iter().enumerate() {
        let next = next_nonce(token(&p, candidate), n);
        assert!(next == good, "case {n}: not a fresh value");
    }
    assert_eq!(calls(&stored), 0);
}

// 陽性対照: 常に拒否する実装を見つける。成功は proof の受理ではない。
#[test]
fn agcr_25_current_and_previous_step_nonce_pass_the_check() {
    let material = fresh_material();
    let (p, _) = ports(ConfiguredNonceMac::present(material.clone()));
    let step = NonceStep::initial().as_millis();
    for (i, at) in [(3, NOW_MS), (4, NOW_MS - step)] {
        let nonce = nonce_at(&material, at);
        assert!(token(&p, &with(i, &nonce)).is_ok(), "case {i}");
    }
    let old = nonce_at(&material, NOW_MS - 2 * step);
    next_nonce(token(&p, &with(5, &old)), 5);
}

#[test]
fn agcr_23_nonce_rejection_does_not_consume_jti() {
    let (p, stored) = ports(ConfiguredNonceMac::present(fresh_material()));
    let next = next_nonce(token(&p, &proof(6)), 6);
    assert_eq!(calls(&stored), 0);
    assert!(token(&p, &with(6, &next)).is_ok());
    assert_eq!(calls(&stored), 1);
}

#[test]
fn agcr_25_earlier_checks_reject_without_returning_a_nonce() {
    let mac = ConfiguredNonceMac::present(fresh_material());
    let mac_calls = mac.calls();
    let (p, _) = ports(mac);
    let cases = [
        (proof(7), "GET", DpopError::Htm),
        (
            proof(7).p("htu", &q("https://example.test/other")),
            "POST",
            DpopError::Htu,
        ),
        (proof(7).p("iat", "1600000000"), "POST", DpopError::Iat),
    ];
    for (n, (candidate, method, want)) in cases.iter().enumerate() {
        let r = check_at(&p, candidate, method, ProofSite::TokenEndpoint);
        assert!(
            matches!(r, Err(PortCheckError::Proof(e)) if e == *want),
            "case {n}"
        );
    }
    assert_eq!(calls(&mac_calls), 0);
}

/// 成功は `ok` 回だけで、その後は失敗する口。
struct FailsAfter {
    ok: usize,
    seen: AtomicUsize,
}

impl NonceMacPort for FailsAfter {
    async fn mac_sha256(&self, _: &[u8]) -> Result<[u8; 32], NonceMacError> {
        if self.seen.fetch_add(1, Ordering::SeqCst) >= self.ok {
            return Err(NonceMacError::Unavailable);
        }
        Ok([0; 32])
    }
}

fn assert_unavailable<N: NonceMacPort>(mac: N, candidate: &Proof, n: usize) {
    let (p, stored) = ports(mac);
    let r = token(&p, candidate);
    assert!(
        matches!(r, Err(PortCheckError::NonceUnavailable)),
        "case {n}"
    );
    assert_eq!(calls(&stored), 0, "case {n}");
}

#[test]
fn agcr_25_mac_failure_rejects_without_nonce_or_record() {
    let wrong = with(8, "wrong");
    for (n, candidate) in [proof(8), wrong.clone()].iter().enumerate() {
        assert_unavailable(ConfiguredNonceMac::missing(), candidate, n);
        assert_unavailable(ConfiguredNonceMac::unavailable(), candidate, n);
    }
    // 検証（不一致まで 2 回）の後に発行だけが失敗する場合も、nonce を返さない。
    let flaky = FailsAfter {
        ok: 2,
        seen: AtomicUsize::new(0),
    };
    assert_unavailable(flaky, &wrong, 2);
}

#[test]
fn agcr_25_port_calls_per_request_are_bounded() {
    let material = fresh_material();
    let step = NonceStep::initial().as_millis();
    let cases = [
        (proof(9), 1),
        (with(10, &nonce_at(&material, NOW_MS)), 1),
        (with(11, &nonce_at(&material, NOW_MS - step)), 2),
        (with(12, "wrong"), 3),
    ];
    for (n, (candidate, want)) in cases.iter().enumerate() {
        let mac = ConfiguredNonceMac::present(material.clone());
        let mac_calls = mac.calls();
        let (p, _) = ports(mac);
        let _ = token(&p, candidate);
        assert_eq!(calls(&mac_calls), *want, "case {n}");
    }
}

// 場所ごとの対外の種類。開始の要求はまだ結線していない（#1304）。
#[test]
fn agcr_25_nonce_rejection_kind_per_place() {
    for (place, want) in [
        (ProofPlace::StartRequest, DpopRejection::UseDpopNonce),
        (ProofPlace::TokenEndpoint, DpopRejection::UseDpopNonce),
        (ProofPlace::Resource, DpopRejection::Unauthorized),
    ] {
        assert!(DpopError::Nonce.rejection_at(place) == want);
    }
}

// 資源では nonce を求めていない（要否は人の判断待ち）。
#[test]
fn agcr_25_resource_does_not_require_a_nonce() {
    let (p, _) = ports(ConfiguredNonceMac::present(fresh_material()));
    let access = fresh_material();
    let ath = enc(&super::thumbprint::Sha256Port::digest(
        &rec(),
        access.expose().as_bytes(),
    ));
    let candidate = proof(13).p("ath", &q(&ath));
    let jkt = super::thumbprint::key_thumbprint(signed(&candidate).key(), &rec()).to_base64url();
    let site = ProofSite::Resource {
        access_token: &access,
        cnf_jkt: Some(&jkt),
    };
    assert!(check_at(&p, &candidate, "POST", site).is_ok());
}

#[test]
fn agcr_27_use_dpop_nonce_debug_hides_the_value() {
    let (p, _) = ports(ConfiguredNonceMac::present(fresh_material()));
    let Err(e) = token(&p, &proof(14)) else {
        panic!("accepted");
    };
    assert_eq!(format!("{e:?}"), "PortCheckError(..)");
    assert_eq!(format!("{e:#?}"), "PortCheckError(..)");
}

fn claims_of(candidate: &Proof) -> Result<ProofClaims, DpopError> {
    let text = candidate.render();
    let compact = check_compact_jwt(text.as_bytes(), MAX).expect("D2");
    check_required_claims(&compact, MAX_JTI)
}

#[test]
fn agcr_25_claim_extraction_of_nonce() {
    let claims = claims_of(&with(15, "Marker-Q9z")).expect("D3");
    assert!(claims.nonce().is_some_and(|v| v.expose() == "Marker-Q9z"));
    assert_eq!(format!("{claims:?}"), "ProofClaims(..)");
    let empty = claims_of(&with(15, "")).expect("D3");
    assert!(empty.nonce().is_some_and(|v| v.expose().is_empty()));
    for (n, candidate) in [proof(15), proof(15).p("nonce", "7")].iter().enumerate() {
        assert!(
            claims_of(candidate).expect("D3").nonce().is_none(),
            "case {n}"
        );
    }
    let mut twice = with(15, "a");
    twice.payload.push(member("nonce", q("b")));
    // 重複したキーは D2 の時点で拒否する。
    let text = twice.render();
    assert!(check_compact_jwt(text.as_bytes(), MAX).is_err());
}

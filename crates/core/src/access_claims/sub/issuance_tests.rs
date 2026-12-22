//! 3 クライアント × 1,000 件の `sub` の発行を数える試験（TASK-330 4/8。#474。`CLM-4`・`CLM-6`・`CLM-7`）。
//!
//! 〔モック〕で、合格しても満たしたことにはならない（ACPT-7）。値（`sub`・鍵）は assert に出さず、件数だけを比べる（SECR-23）。
//! 20 回のログイン・復旧の前後は `stability_tests`（#475）。範囲外: ブラウザ E2E（#476）、発行の経路への結線。

use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};

use ring::hmac;
use ring::rand::SystemRandom;

use super::format::{SubLengthLimit, check_sub_format};
use super::{SUB_CHARS, SubMacPort, SubMacPortFailed, SubjectSector, derive_sub};
use crate::access_claims::AccessTokenClaims;
use crate::access_claims::draft::AccessTokenClaimsDraft;
use crate::access_claims::jti::new_access_jti;
use crate::db_contract::PrincipalId;
use crate::ports::fixed::FixedRng;

const ISS: &str = "https://issuer.example.test";
const PER_CLIENT: usize = 1_000;
const CLIENTS: [&str; 3] = ["client-value-a", "client-value-b", "client-value-c"];
const AUD: [&str; 1] = ["rs-value-a"];
const AMR: [&str; 1] = ["amr-value-q9"];
/// 試験用の仮の上限。自社 RP の上限ではない（A-2026-10-15-7）。誰がどの設定で渡すかは未決（3/8 の記録）。
const TEST_ONLY_LIMIT: usize = 255;

/// 本物の HMAC-SHA-256 を持つ試験専用の口。鍵は実行時の乱数で、`Debug` は鍵を出さない（SECR-30）。
#[derive(Clone)]
pub(crate) struct RingSubMac(hmac::Key);

impl RingSubMac {
    pub(crate) fn random() -> Self {
        let key = hmac::Key::generate(hmac::HMAC_SHA256, &SystemRandom::new()).expect("key");
        Self(key)
    }
}

impl std::fmt::Debug for RingSubMac {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RingSubMac(<redacted>)")
    }
}

impl SubMacPort for RingSubMac {
    fn mac_sha256(&self, input: &[u8]) -> Result<[u8; 32], SubMacPortFailed> {
        hmac::sign(&self.0, input)
            .as_ref()
            .try_into()
            .map_err(|_| SubMacPortFailed)
    }
}

/// 入力によらず同じ値を返す陰性対照用の口。
pub(super) struct ConstSubMac;

impl SubMacPort for ConstSubMac {
    fn mac_sha256(&self, _input: &[u8]) -> Result<[u8; 32], SubMacPortFailed> {
        Ok([0x11; 32])
    }
}

/// 呼ぶたびに値が変わる陰性対照用の口。
#[derive(Default)]
pub(super) struct CountingSubMac(AtomicU64);

impl SubMacPort for CountingSubMac {
    fn mac_sha256(&self, _input: &[u8]) -> Result<[u8; 32], SubMacPortFailed> {
        let n = self.0.fetch_add(1, Ordering::Relaxed);
        let mut out = [0u8; 32];
        out[..8].copy_from_slice(&n.to_be_bytes());
        Ok(out)
    }
}

#[derive(Default)]
struct Tally {
    issued: usize,
    violations: usize,
    mismatch: usize,
    per_client: [HashSet<String>; 3],
}

impl Tally {
    /// 3 組それぞれで、2 つのクライアントに共通の `sub` の数を足す。
    fn pairwise_equal(&self) -> usize {
        let p = &self.per_client;
        p[0].intersection(&p[1]).count()
            + p[0].intersection(&p[2]).count()
            + p[1].intersection(&p[2]).count()
    }

    fn distinct(&self) -> [usize; 3] {
        [
            self.per_client[0].len(),
            self.per_client[1].len(),
            self.per_client[2].len(),
        ]
    }

    fn total_distinct(&self) -> usize {
        self.per_client
            .iter()
            .flatten()
            .collect::<HashSet<_>>()
            .len()
    }
}

fn issue_all(port: &dyn SubMacPort, max_chars: usize) -> Tally {
    let limit = SubLengthLimit::new(max_chars).expect("limit");
    let rng = FixedRng::new(1);
    let mut t = Tally::default();
    for (ci, client) in CLIENTS.iter().enumerate() {
        for i in 0..PER_CLIENT {
            // 本人は毎回同じバイト列から作り直す。
            let principal = PrincipalId::new(b"principal-value-1".to_vec()).expect("principal");
            let sector = SubjectSector::ClientIdDeemed(client);
            let derived = derive_sub(&principal, &sector, port).expect("derive");
            let jti = new_access_jti(&rng).expect("rng");
            let claims = AccessTokenClaims::from_draft(AccessTokenClaimsDraft {
                iss: Some(ISS),
                sub: Some(derived.as_str()),
                aud: Some(&AUD),
                iat: Some(1_700_000_000 + i as u64),
                exp: Some(1_700_001_000 + i as u64),
                jti: Some(jti.as_str()),
                sid: Some("sid-value-a"),
                client_id: Some(client),
                scope: Some("scope-value-q5"),
                auth_time: 1_700_000_050,
                acr: "acr-value-q8",
                amr: &AMR,
                auth_event_id: "event-value-q10",
            })
            .expect("issuance refused");
            t.issued += 1;
            t.violations += usize::from(check_sub_format(Some(claims.sub()), limit).is_err());
            t.mismatch +=
                usize::from(claims.sub() != derived.as_str() || claims.client_id() != *client);
            t.per_client[ci].insert(claims.sub().to_owned());
        }
    }
    t
}

#[test]
fn clm4_6_7_three_clients_by_1000_issuances() {
    // 前提: 1 つの口（1 鍵） / 操作: 3 クライアント × 1,000 件を発行 / 期待: 違反 0・各クライアントで異なる値 1・クライアント間の一致 0
    let t = issue_all(&RingSubMac::random(), TEST_ONLY_LIMIT);
    assert_eq!(t.issued, 3 * PER_CLIENT, "issued total");
    assert_eq!(t.violations, 0, "CLM-4 format violations");
    assert_eq!(t.mismatch, 0, "claim mismatch");
    assert_eq!(t.distinct(), [1, 1, 1], "CLM-6 distinct sub per client");
    assert_eq!(t.pairwise_equal(), 0, "CLM-7 equal sub across clients");
    assert_eq!(t.total_distinct(), 3, "distinct sub overall");
}

#[test]
fn clm7_counter_detects_shared_sub_with_constant_port() {
    let t = issue_all(&ConstSubMac, TEST_ONLY_LIMIT);
    assert_eq!(t.pairwise_equal(), 3);
}

#[test]
fn clm6_counter_detects_varying_sub_with_per_call_port() {
    let t = issue_all(&CountingSubMac::default(), TEST_ONLY_LIMIT);
    assert_eq!(t.distinct(), [PER_CLIENT; 3]);
}

#[test]
fn clm4_counter_detects_violations_below_derived_length() {
    let t = issue_all(&RingSubMac::random(), SUB_CHARS - 1);
    assert_eq!(t.violations, 3 * PER_CLIENT);
}

#[test]
fn ring_sub_mac_debug_does_not_show_key() {
    assert_eq!(
        format!("{:?}", RingSubMac::random()),
        "RingSubMac(<redacted>)"
    );
}

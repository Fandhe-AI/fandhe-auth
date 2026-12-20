//! 3 クライアント × 1,000 件の発行で、`exp − iat` が登録の寿命と一致しない件数を数える試験（`OCL-6`。TASK-298 の 2/8・#456）。
//! 〔モック〕で、`OCL-6` を確定にする根拠にしない（`ACPT-7`）。60・300 は試験の値で要件の値ではない。
//! 期待の寿命は登録から読み戻さずリテラルで持つ。時刻は決定的な列で、assert には件数だけを出す（`DPOL-1`・`SECR-23`）。

use super::issued_window;
use crate::access_claims::AccessTokenClaims;
use crate::access_claims::draft::AccessTokenClaimsDraft;
use crate::client_registry::tests::base;
use crate::client_registry::{ClientRegistration, ClientType, LifetimeSecs};

const PER_CLIENT: usize = 1_000;
const BASE_MS: i64 = 1_700_001_000_000;
const AUD: [&str; 1] = ["rs-value-a"];
const AMR: [&str; 1] = ["amr-value-q9"];

/// (client_id, 登録の寿命, 宣言した上限)。
const CLIENTS: [(&str, u64, u64); 3] = [
    ("client-value-a", 60, 3600),
    ("client-value-b", 300, 3600),
    ("client-value-c", 300, 600),
];
const EXPECTED: [u64; 3] = [60, 300, 300];

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Tally {
    issued: usize,
    refused: usize,
    mismatch: usize,
}

fn regs() -> Vec<ClientRegistration> {
    CLIENTS
        .iter()
        .map(|(id, lifetime, max)| {
            let mut r = base(id, ClientType::Public);
            r.token_lifetime_secs = LifetimeSecs(*lifetime);
            r.declared_max_lifetime_secs = LifetimeSecs(*max);
            r
        })
        .collect()
}

/// 秒未満の端数を含む決定的な時刻（UTC ミリ秒）。
fn now_ms(i: usize) -> i64 {
    let i = i64::try_from(i).unwrap();
    BASE_MS + i * 1_237 + (i * 7_919) % 1_000
}

/// 1 件を発行し、`exp − iat`（秒）を返す。拒否は `None`。
fn issue(reg: &ClientRegistration, now_ms: i64) -> Option<u64> {
    let w = issued_window(reg, now_ms).ok()?;
    let claims = AccessTokenClaims::from_draft(AccessTokenClaimsDraft {
        iss: Some("https://issuer.example.test"),
        sub: Some("subject-value-q1"),
        aud: Some(&AUD),
        iat: Some(w.iat()),
        exp: Some(w.exp()),
        jti: Some("jti-value-q2"),
        sid: Some("sid-value-q3"),
        client_id: Some("client-value-q4"),
        scope: Some("scope-value-q5"),
        auth_time: 1_700_000_050,
        acr: "acr-value-q8",
        amr: &AMR,
        auth_event_id: "event-value-q10",
    })
    .ok()?;
    claims.exp().checked_sub(claims.iat())
}

/// 3 クライアントに交互に `PER_CLIENT` 件ずつ発行し、`expected` と比べた件数を数える。
fn run(expected: [u64; 3]) -> [Tally; 3] {
    let regs = regs();
    let mut t = [Tally::default(); 3];
    for i in 0..PER_CLIENT {
        for (c, reg) in regs.iter().enumerate() {
            match issue(reg, now_ms(i)) {
                None => t[c].refused += 1,
                Some(d) => {
                    t[c].issued += 1;
                    if d != expected[c] {
                        t[c].mismatch += 1;
                    }
                }
            }
        }
    }
    t
}

#[test]
fn ocl6_three_clients_1000_each_mismatch_zero() {
    let t = run(EXPECTED);
    for (c, tally) in t.iter().enumerate() {
        assert!(
            tally.issued == PER_CLIENT && tally.refused == 0 && tally.mismatch == 0,
            "client index {c}: issued={} refused={} mismatch={}",
            tally.issued,
            tally.refused,
            tally.mismatch
        );
    }
}

/// 期待を 1 秒ずらすと全件が不一致になる（集計が空回りしない）。
#[test]
fn ocl6_counter_detects_mismatch() {
    let t = run([61, 301, 299]);
    for tally in t {
        assert!(
            tally.issued == PER_CLIENT && tally.mismatch == PER_CLIENT,
            "counter did not detect the shifted expectation"
        );
    }
}

/// 交互に発行しても、1 クライアントだけで発行した場合と同じ列になる（互いに影響しない）。
#[test]
fn ocl6_interleaving_does_not_change_per_client_series() {
    let regs = regs();
    for (c, reg) in regs.iter().enumerate() {
        let alone: Vec<Option<u64>> = (0..PER_CLIENT).map(|i| issue(reg, now_ms(i))).collect();
        let mut mixed = Vec::with_capacity(PER_CLIENT);
        for i in 0..PER_CLIENT {
            for (k, r) in regs.iter().enumerate() {
                let d = issue(r, now_ms(i));
                if k == c {
                    mixed.push(d);
                }
            }
        }
        assert!(alone == mixed, "client index {c}: series differ");
    }
}

//! 読み込みを通った自社 RP 向けの登録から発行したトークンで、`exp − iat` が L を超える件数が 0 であることの試験
//! （`OCL-9` の期待。TASK-299 3/6・#466）。60・300・86_400 と件数は試験の値で要件の値ではない（L の実値は組込み先の値）。
//! 登録は必ず `load_registrations` を通したものを使う。時刻は決定的な列で、assert には件数だけを出す（`DPOL-1`・`SECR-23`）。
//! 結果は〔モック〕の範囲で `OCL-9` を確定にしない（`ACPT-7`）。発行の経路そのものは TASK-284。

use super::first_party_tests::entry as entry_same;
use super::tests::entry;
use super::{CommonLifetimeMax, FirstPartyRpLifetimeMax, StatelessExceptionLifetimeMax};
use crate::access_claims::AccessTokenClaims;
use crate::access_claims::draft::AccessTokenClaimsDraft;
use crate::client_registry::ClientRegistration;
use crate::client_registry::load::RegistrationEntry;
use crate::client_registry::token_lifetime::issued_window;
use crate::client_registry::unbound::load_registrations;

const PER_CLIENT: usize = 1_000;
const BASE_MS: i64 = 1_700_001_000_000;
const AUD: [&str; 1] = ["rs-value-a"];
const AMR: [&str; 1] = ["amr-value-q9"];

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Tally {
    issued: usize,
    refused: usize,
    over: usize,
}

/// 印つきの 3 件 (寿命, 宣言した上限) = (l, l)・(l − 1, l)・(1, l) を読み込む。
fn loaded(l: u64, common: u64) -> Vec<ClientRegistration> {
    let ids = ["client-value-a", "client-value-b", "client-value-c"];
    let lifetimes = [l, l - 1, 1];
    let entries: Vec<RegistrationEntry> = ids
        .iter()
        .zip(lifetimes)
        .map(|(id, life)| entry(id, life as i64, l as i64))
        .collect();
    let loaded = load_registrations(
        entries,
        crate::provider_profile::ProviderProfile::Production,
        CommonLifetimeMax::new(common),
        FirstPartyRpLifetimeMax::new(l),
        StatelessExceptionLifetimeMax::new(u64::MAX),
    )
    .expect("accept");
    ids.iter()
        .map(|id| loaded.get(id).expect("registered").clone())
        .collect()
}

pub(super) fn now_ms(i: usize) -> i64 {
    let i = i64::try_from(i).unwrap();
    BASE_MS + i * 1_237 + (i * 7_919) % 1_000
}

pub(super) fn issue(reg: &ClientRegistration, now_ms: i64) -> Option<u64> {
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

/// 各登録に `PER_CLIENT` 件発行し、`exp − iat > threshold` の件数を数える。
fn run(regs: &[ClientRegistration], threshold: u64) -> Vec<Tally> {
    let mut t = vec![Tally::default(); regs.len()];
    for i in 0..PER_CLIENT {
        for (c, reg) in regs.iter().enumerate() {
            match issue(reg, now_ms(i)) {
                None => t[c].refused += 1,
                Some(d) => {
                    t[c].issued += 1;
                    if d > threshold {
                        t[c].over += 1;
                    }
                }
            }
        }
    }
    t
}

#[test]
fn ocl9_issued_exp_minus_iat_over_l_is_zero() {
    for l in [60u64, 300, 86_400] {
        for common in [l, l + 1_000] {
            let regs = loaded(l, common);
            for (c, tally) in run(&regs, l).iter().enumerate() {
                assert!(
                    tally.issued == PER_CLIENT && tally.refused == 0 && tally.over == 0,
                    "l={l} client index {c}: issued={} refused={} over={}",
                    tally.issued,
                    tally.refused,
                    tally.over
                );
            }
        }
    }
}

/// 閾値を L − 1 に下げると寿命 L の登録は全件が超過になる（集計が空回りしない）。
#[test]
fn ocl9_counter_detects_over_threshold() {
    for l in [60u64, 300, 86_400] {
        let t = run(&loaded(l, l), l - 1);
        assert_eq!(t[0].over, PER_CLIENT, "l={l}");
        assert_eq!(t[1].over, 0, "l={l}");
        assert_eq!(t[2].over, 0, "l={l}");
    }
}

/// L または共通の上限を 1 秒超える構成は読み込みで拒否され、発行の元になる登録が 0 件。
#[test]
fn ocl9_over_configs_yield_no_registrations_to_issue_from() {
    let over_l = load_registrations(
        vec![entry_same("a", 301, true)],
        crate::provider_profile::ProviderProfile::Production,
        CommonLifetimeMax::new(1_000),
        FirstPartyRpLifetimeMax::new(300),
        StatelessExceptionLifetimeMax::new(u64::MAX),
    );
    let over_common = load_registrations(
        vec![entry_same("a", 301, true)],
        crate::provider_profile::ProviderProfile::Production,
        CommonLifetimeMax::new(300),
        FirstPartyRpLifetimeMax::new(1_000),
        StatelessExceptionLifetimeMax::new(u64::MAX),
    );
    assert!(over_l.is_err());
    assert!(over_common.is_err());
}

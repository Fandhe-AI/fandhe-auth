//! 印つきの登録から発行したトークンの `exp − iat` が登録の寿命と一致することの試験（`OCL-10`。TASK-299 5/6・#468）。
//! 60・300・86_400 と件数は試験の値で要件の値ではない。登録は必ず `load_registrations` を通したものを使う。
//! 時刻は決定的な列で、assert には件数と添字だけを出す（`DPOL-1`・`SECR-23`）。結果は〔モック〕で `OCL-10` を確定にしない（`ACPT-7`）。

use super::first_party_issued_tests::{issue, now_ms};
use super::stateless_exception_tests::entry;
use super::{CommonLifetimeMax, FirstPartyRpLifetimeMax, StatelessExceptionLifetimeMax};
use crate::client_registry::ClientRegistration;
use crate::client_registry::unbound::load_registrations;

const PER_CLIENT: usize = 1_000;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Tally {
    issued: usize,
    refused: usize,
    mismatch: usize,
}

/// 印つきの 3 件 (寿命) = (max, max − 1, 1) を読み込む。index 0 が上限ちょうど。
fn loaded(max: u64) -> Vec<ClientRegistration> {
    let ids = ["client-value-a", "client-value-b", "client-value-c"];
    let entries = ids
        .iter()
        .zip([max, max - 1, 1])
        .map(|(id, life)| entry(id, life as i64, false, true))
        .collect();
    let regs = load_registrations(
        entries,
        crate::provider_profile::ProviderProfile::Production,
        CommonLifetimeMax::new(u64::MAX),
        FirstPartyRpLifetimeMax::new(u64::MAX),
        StatelessExceptionLifetimeMax::new(max),
    )
    .expect("accept");
    ids.iter()
        .map(|id| regs.get(id).expect("registered").clone())
        .collect()
}

/// 各登録に `PER_CLIENT` 件発行し、`exp − iat` が期待と異なる件数を数える。
fn run(regs: &[ClientRegistration], expected: &[u64]) -> Vec<Tally> {
    let mut t = vec![Tally::default(); regs.len()];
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

/// 受け入れ条件 1: 上限ちょうど（index 0）の登録から発行した `exp − iat` が登録の寿命と一致する。
#[test]
fn ocl10_issued_exp_minus_iat_equals_the_registered_lifetime() {
    for max in [60u64, 300, 86_400] {
        let regs = loaded(max);
        for (c, tally) in run(&regs, &[max, max - 1, 1]).iter().enumerate() {
            assert!(
                tally.issued == PER_CLIENT && tally.refused == 0 && tally.mismatch == 0,
                "max={max} client index {c}: issued={} refused={} mismatch={}",
                tally.issued,
                tally.refused,
                tally.mismatch
            );
        }
    }
}

/// 期待を 1 ずらすと全件が不一致になる（集計が空回りしない）。
#[test]
fn ocl10_counter_detects_mismatch() {
    for max in [60u64, 300, 86_400] {
        let t = run(&loaded(max), &[max - 1, max - 2, 2]);
        for (c, tally) in t.iter().enumerate() {
            assert_eq!(tally.mismatch, PER_CLIENT, "max={max} client index {c}");
        }
    }
}

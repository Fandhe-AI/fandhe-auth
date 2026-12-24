//! core の発行経路の実署名のトークンを 1 区画 1,000 件で `jws_verify` に通し、失敗を件数で数える（`SIGN-51`・`ACPT-45`）。
//!
//! - core の `jws_verify` だけの参考の結果で、通っても `SIGN-48`・`SIGN-51`・`ACPT-45` を満たしたことにならない（ACPT-7）。
//! - 表示は区画のラベルと件数だけで、トークンとクレームの値を出さない（SECR-23）。

use std::collections::{BTreeMap, HashSet};

use super::issued_tokens_acceptance_tests::*;
use super::signature_stage_tests::key_set_from;
use crate::jws_issue::issued_tokens::{issue_provider_tokens, issue_provider_tokens_at};

type Cells = BTreeMap<(&'static str, &'static str), Tally>;

/// （種別、方式、受理、理由ごとの拒否）。
type Outcome = (
    &'static str,
    &'static str,
    usize,
    Vec<(&'static str, usize)>,
);

fn failed(tally: &Tally) -> usize {
    tally.rejected.values().sum()
}

fn outcomes(cells: &Cells) -> Vec<Outcome> {
    cells
        .iter()
        .map(|(&(kind, alg), t)| {
            let rejected = t.rejected.iter().map(|(r, n)| (*r, *n)).collect();
            (kind, alg, t.accepted, rejected)
        })
        .collect()
}

/// 全 6 区画が同じ受理の件数と拒否の内訳になる期待値。
fn six_cells(accepted: usize, rejected: &[(&'static str, usize)]) -> Vec<Outcome> {
    [
        ("access", "ES256"),
        ("access", "RS256"),
        ("id", "ES256"),
        ("id", "RS256"),
        ("logout", "ES256"),
        ("logout", "RS256"),
    ]
    .into_iter()
    .map(|(kind, alg)| (kind, alg, accepted, rejected.to_vec()))
    .collect()
}

/// 件数の行は `--show-output` で記録に写す。
#[test]
fn acpt45_thousand_provider_tokens_per_cell_verify_without_failure() {
    let set = issue_provider_tokens(1_000);
    let distinct = set
        .tokens
        .iter()
        .map(|t| t.token.expose())
        .collect::<HashSet<_>>()
        .len();
    let keys = key_set_from(&set.jwks);
    let ports = Ports::new();
    let mut cells = Cells::new();
    let mut alg_mismatch = 0;
    for t in &set.tokens {
        let aud = audience(&set, t.kind);
        let result = verify(&set, t, t.token.expose(), aud, &keys, &ports, set.issued_at);
        alg_mismatch += usize::from(result.as_ref().is_ok_and(|c| c.alg() != t.alg));
        cells.entry(cell_label(t)).or_default().add(result);
    }

    let (mut accepted, mut rejected) = (0, 0);
    for ((kind, alg), tally) in &cells {
        let (ok, ng) = (tally.accepted, failed(tally));
        let presented = ok + ng;
        println!("provider_tokens {kind} {alg} presented={presented} accepted={ok} failed={ng}");
        if ng > 0 {
            println!("provider_tokens {kind} {alg} reasons={:?}", tally.rejected);
        }
        accepted += ok;
        rejected += ng;
    }
    let presented = accepted + rejected;
    println!(
        "provider_tokens total presented={presented} accepted={accepted} failed={rejected} distinct={distinct}"
    );

    assert_eq!(distinct, 6_000, "distinct tokens");
    assert_eq!(outcomes(&cells), six_cells(1_000, &[]), "cells");
    assert_eq!((presented, accepted, rejected), (6_000, 6_000, 0), "total");
    assert_eq!(alg_mismatch, 0, "accepted alg");
    assert_eq!(ports.calls(), (3_000, 3_000), "port calls");
}

/// 失敗が 0 件という数え方が、混ぜた失敗を数えられることの対照。
#[test]
fn sign51_bulk_tally_counts_mixed_in_bad_signatures() {
    let set = issue_provider_tokens(10);
    let keys = key_set_from(&set.jwks);
    let ports = Ports::new();
    let mut cells = Cells::new();
    for t in &set.tokens {
        let tally = cells.entry(cell_label(t)).or_default();
        let index = tally.accepted + failed(tally);
        let broken = [1, 4, 7]
            .contains(&index)
            .then(|| flip_signature_byte(t.token.expose()));
        let token = broken.as_ref().unwrap_or(&t.token).expose();
        let aud = audience(&set, t.kind);
        tally.add(verify(&set, t, token, aud, &keys, &ports, set.issued_at));
    }
    assert_eq!(
        outcomes(&cells),
        six_cells(7, &[("bad_signature", 3)]),
        "cells"
    );
}

/// 生成器の発行時刻の引数がトークンの時刻に効く。期限ちょうどは拒否（SIGN-17）。
#[test]
fn sign17_provider_tokens_follow_the_given_issue_time() {
    // 生成器の固定の時刻より、期限の長さを大きく超えて後。
    const AT: u64 = 1_800_000_000;
    let set = issue_provider_tokens_at(2, AT);
    assert_eq!(set.issued_at, AT, "issued_at");
    let keys = key_set_from(&set.jwks);
    let ports = Ports::new();
    let (mut on_time, mut at_expiry) = (Cells::new(), Cells::new());
    for t in &set.tokens {
        let token = t.token.expose();
        let aud = audience(&set, t.kind);
        for (cells, now) in [(&mut on_time, AT), (&mut at_expiry, AT + LIFETIME_SECS)] {
            let result = verify(&set, t, token, aud, &keys, &ports, now);
            cells.entry(cell_label(t)).or_default().add(result);
        }
    }
    assert_eq!(outcomes(&on_time), six_cells(2, &[]), "on time");
    assert_eq!(
        outcomes(&at_expiry),
        six_cells(0, &[("expired", 2)]),
        "at expiry"
    );
}

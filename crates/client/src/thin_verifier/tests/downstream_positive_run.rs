//! `org*` を持たない正常な本人トークンを薄い検証部に流し、失敗数を数える（TASK-371・SIGN-48）。
//! 解析と署名の口は偽物〔モック〕で、本物の暗号も base64url・JSON の解析も通らない。
//! 失敗 0 件はこの範囲だけの結果で、下流の実物では未検証。SIGN-48 を満たしたことにしない（ACPT-7・CG-2）。
//! 失敗の表示に出すのは種別・方式・件目・件数・理由だけで、トークンとクレームの値は出さない。

use std::collections::BTreeMap;

use super::downstream_negative_run::{Input, Parts, Val, run_input};
use super::downstream_positive_data::{VALID_PER_CELL, cells, positive, positive_claims};
use super::*;

/// 1 区画の受理数と、理由ごとの失敗数。
#[derive(Default)]
struct Tally {
    accepted: usize,
    failures: BTreeMap<&'static str, usize>,
}

/// 最初の失敗で止めずに全件を流して数える。受理した件は解析と署名の口を 1 回ずつ通る。
fn tally(kind: TokenKind, alg: AllowedAlg, inputs: impl Iterator<Item = Input>) -> Tally {
    let mut t = Tally::default();
    for (n, input) in inputs.enumerate() {
        let out = run_input(&input);
        match out.result {
            Ok(()) => {
                let calls = (out.decode_calls, out.signature_calls);
                assert_eq!(calls, (1, 1), "{kind:?} {alg:?} n={n}");
                t.accepted += 1;
            }
            Err(reason) => *t.failures.entry(reason.as_str()).or_default() += 1,
        }
    }
    t
}

#[test]
fn downstream_positive_run_has_no_failures() {
    // SIGN-48・SIGN-9
    let (mut count, mut total, mut failed) = (0, 0, 0);
    for (kind, alg) in cells() {
        let inputs = (0..VALID_PER_CELL).map(|n| positive(kind, alg, n));
        let t = tally(kind, alg, inputs);
        let failures: usize = t.failures.values().sum();
        println!(
            "{kind:?} {alg:?} accepted={} failed={failures} {:?}",
            t.accepted, t.failures
        );
        // 件数はリテラルで固定し、定数を減らして通ることを防ぐ。
        assert_eq!(
            (t.accepted, failures),
            (1_000, 0),
            "{kind:?} {alg:?} {:?}",
            t.failures
        );
        count += 1;
        total += t.accepted + failures;
        failed += failures;
    }
    println!("positive_run cells={count} total={total} failed={failed}");
    assert_eq!((count, total, failed), (6, 6_000, 0));
}

/// 対照: 同じ入力の `exp` だけを検証時刻と同じ値にすると全て失敗に数えられ、失敗 0 件が空振りでない。
#[test]
fn downstream_positive_run_counts_rejections_as_failures() {
    // SIGN-17
    const CONTROL: usize = 100;
    for (kind, alg) in cells() {
        let expired = (0..CONTROL).map(|n| {
            let mut parts = Parts::valid(kind, alg, n);
            parts.claims = positive_claims(kind, n);
            for (name, value) in &mut parts.claims {
                if *name == "exp" {
                    *value = Val::Int(NOW);
                }
            }
            parts.build(kind, alg)
        });
        let t = tally(kind, alg, expired);
        let want = BTreeMap::from([("expired", CONTROL)]);
        assert_eq!((t.accepted, t.failures), (0, want), "{kind:?} {alg:?}");
    }
}

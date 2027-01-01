//! インスタンスの時計がずれたときの、セッションの期限の判定の記録（`SESS-18`・`SESS-19`・`AVLB-31`・TASK-224）。
//! 本番の作成と照会の入口を使い、保存先は模擬〔モック〕。今の挙動の記録で、許す範囲を決めたものではない。
//! 数値は試験の値（5_000 は T_skew の初期値）。照会だけで延長はしない（先の台の判定が次の台を変えないように）。

use super::SessionAuthError;
use super::completion_tests::{
    CREATED_AT, Model, Request, authenticated_at, lifetime_of_ms, person, run,
};
use crate::ports::Clock;
use crate::ports::fixed::FixedRng;
use crate::ports::skewed::ClockFleet;
use fandhe_auth_secret::SecretString;

/// 絶対期限（24 時間）。
const LIFETIME_MS: i64 = 86_400_000;
/// 無操作の期限の既定値（1 時間）。
const IDLE_MS: i64 = 3_600_000;

/// `at_ms` に作る本人 1 のセッション。`seed` は乱数と系譜 ID を兼ねる。
fn create(model: &Model, seed: u8, at_ms: i64) -> SecretString {
    let request = Request {
        rng: &FixedRng::new(u64::from(seed)),
        lineage: seed,
        principal: 1,
        at_ms,
        lifetime: lifetime_of_ms(LIFETIME_MS.unsigned_abs()),
    };
    run(model, None, request).expect("completed")
}

/// 通れば真、ログインしていない扱いなら偽。保存先の失敗や別の本人は試験の失敗。
fn accepted(model: &Model, value: &SecretString, now_ms: i64) -> bool {
    match authenticated_at(model, value, now_ms) {
        Ok(principal) if principal == person(1) => true,
        Err(SessionAuthError::Invalid) => false,
        other => panic!("unexpected result: {:?}", other.err()),
    }
}

const INSTANCES: usize = 3;
// 食い違いを数える段。ずれは T_skew の内だけ。
const AGREE_STAGES: [i64; 7] = [0, 2_500, 5_000, 0, -2_500, -5_000, 0];

/// 距離（無操作の期限の境目 − 基準の時刻）ごとのセッションを作り、`target` の時計をずらして
/// 3 台で照会する。返すのは、結果が揃わない（ずれ, 距離）の列・調べた組の数・全台が通した組の数。
fn disagreements(target: usize, distances: &[i64]) -> (Vec<(i64, i64)>, usize, usize) {
    let model = Model::default();
    let values: Vec<_> = (1u8..)
        .zip(distances)
        .map(|(seed, &distance)| create(&model, seed, CREATED_AT + distance - IDLE_MS))
        .collect();
    let mut fleet = ClockFleet::new(CREATED_AT, INSTANCES);
    let seen = fleet.run_stages(target, &AGREE_STAGES, |fleet, _| {
        values
            .iter()
            .map(|value| {
                (0..INSTANCES)
                    .map(|i| accepted(&model, value, fleet.clock(i).now()))
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>()
    });
    let mut split = Vec::new();
    let (mut examined, mut all_accepted) = (0, 0);
    for (skew, rows) in seen {
        for (row, &distance) in rows.iter().zip(distances) {
            examined += 1;
            all_accepted += usize::from(row.iter().all(|&r| r));
            if row.iter().any(|&r| r != row[0]) {
                split.push((skew, distance));
            }
        }
    }
    (split, examined, all_accepted)
}

// AVLB-31・SESS-19: 無操作の期限の境目が T_skew より離れていれば、判定は食い違わない。
#[test]
fn avlb31_no_idle_disagreement_when_the_boundary_is_farther_than_t_skew() {
    let distances = [-50_000, -10_000, -5_001, 5_001, 10_000, 50_000];
    for target in 0..INSTANCES {
        let (split, examined, all_accepted) = disagreements(target, &distances);
        assert_eq!(examined, 42, "target {target}");
        assert_eq!(split, [], "target {target}");
        // 全部が拒否の「0 件」を合格にしない。境目が先の 3 距離は全台が通す。
        assert_eq!(all_accepted, 21, "target {target}");
    }
}

// 今の挙動の記録: T_skew の内のずれでも、無操作の期限の境目の近くでは結果が分かれる。
#[test]
fn avlb31_idle_disagreements_remain_near_the_boundary() {
    let distances = [-5_000, -2_500, -1, 0, 1, 2_500, 5_000];
    let expected = [
        (2_500, 1),
        (2_500, 2_500),
        (5_000, 1),
        (5_000, 2_500),
        (5_000, 5_000),
        (-2_500, -1),
        (-2_500, 0),
        (-5_000, -2_500),
        (-5_000, -1),
        (-5_000, 0),
    ];
    for target in 0..INSTANCES {
        let (split, examined, _) = disagreements(target, &distances);
        assert_eq!(examined, 49, "target {target}");
        assert_eq!(split, expected, "target {target}");
    }
}

/// （作る側のずれ, 判定する側のずれ, 実際に通る長さと設定の長さの差）。
const PAIRS: [(i64, i64, i64); 5] = [
    (0, 0, 0),
    (5_000, 0, 5_000),
    (0, -5_000, 5_000),
    (5_000, -5_000, 10_000),
    (-5_000, 5_000, -10_000),
];

/// 作る側のずれた時計で作り、`elapsed` の後に判定する側のずれた時計で照会する。
/// `keep_active` は、無操作の期限の影響を外す（絶対期限だけを見る）。
fn created_then_judged(creator: i64, judge: i64, elapsed: i64, keep_active: bool) -> bool {
    let model = Model::default();
    let mut fleet = ClockFleet::new(CREATED_AT, 2);
    let mut created = fleet.run_stages(0, &[creator], |fleet, _| {
        create(&model, 1, fleet.clock(0).now())
    });
    let (_, value) = created.pop().expect("one stage");
    fleet.advance(elapsed);
    let judged = fleet.run_stages(1, &[judge], |fleet, _| {
        let now = fleet.clock(1).now();
        if keep_active {
            model.keep_active(now);
        }
        accepted(&model, &value, now)
    });
    judged[0].1
}

/// 実経過が `length + excess` に達する直前は通り、ちょうどと 1 ms 後は通らないことを組ごとに見る。
fn assert_boundaries(length: i64, keep_active: bool) {
    for (creator, judge, excess) in PAIRS {
        let results = [-1, 0, 1].map(|offset| {
            created_then_judged(creator, judge, length + excess + offset, keep_active)
        });
        assert_eq!(results, [true, false, false], "{creator} {judge}");
    }
}

// SESS-18・D-2026-12-26-3 の (3)(c): 作る側が進み判定する側が遅れると、実際の寿命は 24 時間を超える。
#[test]
fn sess_18_the_real_lifetime_differs_by_the_clock_difference() {
    assert_boundaries(LIFETIME_MS, true);
}

// SESS-19: 無操作の期限にも、同じ幅が出る。
#[test]
fn sess_19_the_real_idle_timeout_differs_by_the_clock_difference() {
    assert_boundaries(IDLE_MS, false);
}

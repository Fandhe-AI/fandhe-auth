//! 1 インスタンスの時計をずらした段ごとの、最近の認証の判定の記録（`AVLB-31`・TASK-554 5/6）。
//! 今の挙動の記録で、要件でも「食い違い 0 件」の確かめでもない。数値は試験の値。
//! `check_recent_auth` が `CLM-20` の判定に当たるかは未確認で、人の確認待ち（`ACPT-7`）。

use std::time::Duration;

use super::session_gate::{GateRefusal, check_recent_auth, resolve_session};
use super::session_gate_tests::{FakeSessions, presented};
use super::store_contract_tests::run;
use crate::ports::Clock;
use crate::ports::skewed::ClockFleet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Recent {
    Pass,
    Reauth,
}
use Recent::{Pass, Reauth};

const BASE_MS: i64 = 1_000_000;
const WINDOW: Duration = Duration::from_millis(100_000);
const INSTANCES: usize = 3;
// 5_000 は T_skew の初期値で、±5_001 はその外。
const STAGES: [i64; 9] = [0, 2_500, 5_000, 5_001, 0, -2_500, -5_000, -5_001, 0];

fn judge(now_ms: i64, auth_time_ms: i64) -> Recent {
    let sessions = FakeSessions::ok(1, auth_time_ms);
    let holder = run(resolve_session(&sessions, &presented(), now_ms)).unwrap();
    match check_recent_auth(&holder, now_ms, Some(WINDOW)) {
        Ok(()) => Pass,
        Err(GateRefusal::ReauthRequired) => Reauth,
        Err(other) => panic!("unexpected refusal: {other:?}"),
    }
}

struct Case {
    name: &'static str,
    auth_time_ms: i64,
    /// ずれていないインスタンスの結果（全段で同じ）。
    aligned: Recent,
    /// ずれを当てたインスタンスの段ごとの結果。
    target: [Recent; 9],
}

#[test]
fn avlb31_recent_auth_results_are_recorded_stage_by_stage() {
    let cases = [
        Case {
            name: "窓の中ほど",
            auth_time_ms: 950_000,
            aligned: Pass,
            target: [Pass; 9],
        },
        Case {
            name: "窓を大きく過ぎた",
            auth_time_ms: 890_000,
            aligned: Reauth,
            target: [Reauth; 9],
        },
        Case {
            name: "窓の終わりの手前",
            auth_time_ms: 902_500,
            aligned: Pass,
            target: [Pass, Reauth, Reauth, Reauth, Pass, Pass, Pass, Pass, Pass],
        },
        Case {
            name: "認証の直後",
            auth_time_ms: 1_000_000,
            aligned: Pass,
            target: [Pass, Pass, Pass, Pass, Pass, Reauth, Reauth, Reauth, Pass],
        },
        Case {
            name: "窓がちょうど終わった",
            auth_time_ms: 900_000,
            aligned: Reauth,
            target: [
                Reauth, Reauth, Reauth, Reauth, Reauth, Pass, Pass, Pass, Reauth,
            ],
        },
        Case {
            name: "窓の終わりが +5_000 の境",
            auth_time_ms: 905_000,
            aligned: Pass,
            target: [Pass, Pass, Reauth, Reauth, Pass, Pass, Pass, Pass, Pass],
        },
        Case {
            name: "窓の終わりが +5_001 の境",
            auth_time_ms: 905_001,
            aligned: Pass,
            target: [Pass, Pass, Pass, Reauth, Pass, Pass, Pass, Pass, Pass],
        },
        Case {
            name: "認証が -5_000 の境",
            auth_time_ms: 995_000,
            aligned: Pass,
            target: [Pass, Pass, Pass, Pass, Pass, Pass, Pass, Reauth, Pass],
        },
        Case {
            name: "認証が -2_500 の境",
            auth_time_ms: 997_500,
            aligned: Pass,
            target: [Pass, Pass, Pass, Pass, Pass, Pass, Reauth, Reauth, Pass],
        },
    ];
    let mut fleet = ClockFleet::new(BASE_MS, INSTANCES);
    // 対象を順に替え、特定の番号に依存しないことを見る。
    for target in 0..INSTANCES {
        for case in &cases {
            let seen = fleet.run_stages(target, &STAGES, |fleet, _| {
                (0..INSTANCES)
                    .map(|i| judge(fleet.clock(i).now(), case.auth_time_ms))
                    .collect::<Vec<_>>()
            });
            let expected: Vec<(i64, Vec<Recent>)> = STAGES
                .iter()
                .zip(case.target)
                .map(|(&skew, skewed)| {
                    let row = (0..INSTANCES)
                        .map(|i| if i == target { skewed } else { case.aligned })
                        .collect();
                    (skew, row)
                })
                .collect();
            assert_eq!(seen, expected, "{}・対象 {target}", case.name);
        }
    }
}

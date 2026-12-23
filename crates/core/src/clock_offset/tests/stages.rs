//! 1 インスタンスの時計だけを段階的にずらす試験（`AVLB-31`・TASK-554 4/6）。数値は試験の値（要件の値ではない）。
//! DB の時刻はずれない基準の時計を返す偽物で、実物の DB と複数のプロセスは使わない。

use super::super::alert::*;
use super::alert::{FakePort, Inbox};
use super::*;
use crate::ports::skewed::{ClockFleet, SkewedClock};

struct FleetDb(SkewedClock);

impl DbTimeSource for FleetDb {
    fn read_db_time_ms(&self) -> impl Future<Output = Result<i64, DbTimeError>> + Send {
        std::future::ready(Ok(self.0.now()))
    }
}

struct Node {
    alerter: ClockOffsetAlerter<FleetDb, SkewedClock, FakePort>,
    inbox: Arc<Inbox>,
}

const INSTANCES: usize = 3;

fn nodes(fleet: &ClockFleet) -> Vec<Node> {
    (0..INSTANCES)
        .zip(1_u64..)
        .map(|(index, seed)| {
            let id = InstanceId::generate(&FixedRng::new(seed)).unwrap();
            let recorder = ClockOffsetRecorder::new(FleetDb(fleet.base()), fleet.clock(index), id);
            let inbox = Arc::new(Inbox::default());
            let port = FakePort(Arc::clone(&inbox));
            Node {
                alerter: ClockOffsetAlerter::new(recorder, TSkew::INITIAL, port),
                inbox,
            }
        })
        .collect()
}

#[test]
fn avlb31_only_the_skewed_instance_alerts_stage_by_stage() {
    let stages = [0, 2_500, 2_501, 5_000, 2_500, 0, -2_500, -2_501, 0];
    let mut fleet = ClockFleet::new(1_000_000, INSTANCES);
    // 対象を順に替え、特定の番号に依存しないことを見る。
    for target in 0..INSTANCES {
        let nodes = nodes(&fleet);
        let seen = fleet.run_stages(target, &stages, |fleet, _| {
            let results: Vec<_> = nodes
                .iter()
                .map(|node| {
                    let outcome = run(node.alerter.check());
                    let record = node.alerter.recorder.latest().expect("記録がある");
                    (outcome, record)
                })
                .collect();
            fleet.advance(1_000);
            results
        });
        assert_eq!(seen.len(), stages.len());
        for ((skew, results), sequence) in seen.iter().zip(1_u64..) {
            assert_eq!(results.len(), INSTANCES);
            for (index, (outcome, record)) in results.iter().enumerate() {
                let own_skew = if index == target { *skew } else { 0 };
                let at = format!("対象 {target}・段 {sequence}・インスタンス {index}");
                assert_eq!(record.sequence(), sequence, "{at}");
                assert_eq!(record.offset(), known(own_skew, own_skew), "{at}");
                let expected = if own_skew.abs() > 2_500 {
                    CheckOutcome::Reported {
                        notice: ClockNotice::Alert {
                            instance_id: record.instance_id(),
                            sequence,
                            reason: AlertReason::Exceeded,
                        },
                        delivery: Ok(()),
                    }
                } else {
                    CheckOutcome::Within
                };
                assert_eq!(*outcome, expected, "{at}");
            }
        }
        for (index, node) in nodes.iter().enumerate() {
            let notices = if index == target { 3 } else { 0 };
            assert_eq!(node.inbox.notices().len(), notices, "対象 {target}");
        }
    }
}

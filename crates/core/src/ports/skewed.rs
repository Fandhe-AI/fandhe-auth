//! 試験専用: 1 インスタンスの時計だけを段階的にずらす仕組み（`AVLB-31`・TASK-554 4/6）。名前と置き場は仮称。
//!
//! - 試験ビルドだけの module で、本番の時刻をずらす口は作らない（OS の時計・環境変数・feature・設定を使わない。`DPOL-28`）。
//! - 基準の時刻を全インスタンスと DB が共有し、インスタンスの時刻は「基準 + 自分のずれ」。
//! - 小さい方へ動く段では `now()` が減る。`HOST-1` の非減少を意図して破る注入で、契約テストの合格例にしない。

use super::Clock;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

/// 共有の基準の時刻に自分のずれを足して返す時計（ミリ秒）。
pub(crate) struct SkewedClock {
    base_ms: Arc<AtomicI64>,
    skew_ms: Arc<AtomicI64>,
}

impl Clock for SkewedClock {
    /// 和が `i64` に収まらないときは、飽和させず panic する。
    fn now(&self) -> i64 {
        self.base_ms
            .load(Ordering::SeqCst)
            .checked_add(self.skew_ms.load(Ordering::SeqCst))
            .expect("skewed clock overflow")
    }
}

/// ずれを 0 に戻すガード。段の観測が panic したときも戻す。
struct ResetSkew(Arc<AtomicI64>);

impl Drop for ResetSkew {
    fn drop(&mut self) {
        self.0.store(0, Ordering::SeqCst);
    }
}

/// 基準の時刻と、インスタンスごとのずれの組。
pub(crate) struct ClockFleet {
    base_ms: Arc<AtomicI64>,
    skews_ms: Vec<Arc<AtomicI64>>,
}

impl ClockFleet {
    /// 全インスタンスのずれを 0 にして作る。
    ///
    /// 2 未満は panic（1 つだけでは、インスタンス間の食い違い 0 件が何も調べずに成り立つ）。
    pub(crate) fn new(base_ms: i64, instances: usize) -> Self {
        assert!(instances >= 2, "at least two instances are required");
        Self {
            base_ms: Arc::new(AtomicI64::new(base_ms)),
            skews_ms: (0..instances).map(|_| Arc::default()).collect(),
        }
    }

    /// `index` 番のインスタンスの時計。返した後のずれの変更も反映する。
    pub(crate) fn clock(&self, index: usize) -> SkewedClock {
        SkewedClock {
            base_ms: Arc::clone(&self.base_ms),
            skew_ms: Arc::clone(&self.skews_ms[index]),
        }
    }

    /// ずれない時計。DB の時刻に使う。
    pub(crate) fn base(&self) -> SkewedClock {
        SkewedClock {
            base_ms: Arc::clone(&self.base_ms),
            skew_ms: Arc::default(),
        }
    }

    /// 全インスタンスと DB の時刻を同じだけ進める。負の値とあふれは panic。
    pub(crate) fn advance(&self, ms: i64) {
        assert!(ms >= 0, "time must not go back");
        self.base_ms
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |v| v.checked_add(ms))
            .expect("base time overflow");
    }

    /// `target` のずれだけを各段の値にし、段ごとに `observe` を 1 回呼んで（ずれ, 結果）を順に返す。
    ///
    /// - 段の間は次の値へ直接入れ替え、ずれ 0 を挟まない。終了時と panic 時は 0 に戻す。
    /// - 空の段と範囲外の `target` は panic（何も調べない試験を合格にしない）。
    pub(crate) fn run_stages<T>(
        &mut self,
        target: usize,
        stages: &[i64],
        mut observe: impl FnMut(&Self, i64) -> T,
    ) -> Vec<(i64, T)> {
        assert!(!stages.is_empty(), "no stages");
        let skew = Arc::clone(&self.skews_ms[target]);
        let _reset = ResetSkew(Arc::clone(&skew));
        stages
            .iter()
            .map(|&stage| {
                skew.store(stage, Ordering::SeqCst);
                (stage, observe(self, stage))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    // 数値は試験の値（要件の値ではない）。
    fn readings(fleet: &ClockFleet) -> [i64; 4] {
        [
            fleet.clock(0).now(),
            fleet.clock(1).now(),
            fleet.clock(2).now(),
            fleet.base().now(),
        ]
    }

    #[test]
    fn avlb31_only_the_target_is_skewed_at_each_stage_in_order() {
        let mut fleet = ClockFleet::new(10_000, 3);
        // 段の前に渡した時計にも、ずれの変更が反映される。
        let handed_out = fleet.clock(1);
        let seen = fleet.run_stages(1, &[0, 500, -500, 500], |f, _| {
            (handed_out.now(), readings(f))
        });
        let expected = [
            (0, (10_000, [10_000, 10_000, 10_000, 10_000])),
            (500, (10_500, [10_000, 10_500, 10_000, 10_000])),
            (-500, (9_500, [10_000, 9_500, 10_000, 10_000])),
            (500, (10_500, [10_000, 10_500, 10_000, 10_000])),
        ];
        assert_eq!(seen, expected);
        assert_eq!(readings(&fleet), [10_000; 4]);
    }

    #[test]
    fn avlb31_skew_is_reset_when_observation_panics() {
        let mut fleet = ClockFleet::new(10_000, 3);
        let result = catch_unwind(AssertUnwindSafe(|| {
            fleet.run_stages(2, &[700, 800], |_, _| panic!("observation failed"))
        }));
        assert!(result.is_err());
        assert_eq!(readings(&fleet), [10_000; 4]);
    }

    #[test]
    fn avlb31_advance_moves_every_clock_and_keeps_the_skew() {
        let mut fleet = ClockFleet::new(10_000, 3);
        let seen = fleet.run_stages(0, &[300], |f, _| {
            f.advance(1_000);
            readings(f)
        });
        assert_eq!(seen, [(300, [11_300, 11_000, 11_000, 11_000])]);
        assert_eq!(readings(&fleet), [11_000; 4]);
    }

    #[test]
    fn host1_injection_makes_the_target_clock_go_back() {
        let mut fleet = ClockFleet::new(10_000, 2);
        let target = fleet.clock(0);
        let seen = fleet.run_stages(0, &[2_000, -2_000], |_, _| target.now());
        assert!(seen[1].1 < seen[0].1);
    }

    #[test]
    #[should_panic(expected = "at least two instances")]
    fn avlb31_single_instance_is_rejected() {
        let _ = ClockFleet::new(0, 1);
    }

    #[test]
    #[should_panic(expected = "no stages")]
    fn avlb31_empty_stages_are_rejected() {
        ClockFleet::new(0, 2).run_stages(0, &[], |_, _| ());
    }

    #[test]
    #[should_panic(expected = "index out of bounds")]
    fn avlb31_unknown_target_is_rejected() {
        ClockFleet::new(0, 2).run_stages(2, &[1], |_, _| ());
    }

    #[test]
    #[should_panic(expected = "time must not go back")]
    fn avlb31_negative_advance_is_rejected() {
        ClockFleet::new(0, 2).advance(-1);
    }

    #[test]
    #[should_panic(expected = "base time overflow")]
    fn avlb31_advance_overflow_is_not_wrapped() {
        ClockFleet::new(i64::MAX, 2).advance(1);
    }

    #[test]
    #[should_panic(expected = "skewed clock overflow")]
    fn avlb31_skewed_time_overflow_is_not_saturated() {
        ClockFleet::new(i64::MAX, 2).run_stages(0, &[1], |f, _| f.clock(0).now());
    }
}

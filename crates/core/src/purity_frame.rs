//! 時刻・乱数・ID を引数で受ける判定の property test の枠（`DPOL-3`。名前は暫定）。試験ビルドだけ。
//!
//! 同じ入力から口（時計・乱数）を毎回作り直して 2 回流し、出力が一致することを確かめる。
//! 失敗時に生成した値を出さない（`SECR-23`・`SECR-26`）: strategy 側で `.prop_map(Generated)` して入力を包み、assert は固定の文言にする。
//! 本番の純粋性とは別に、入力の生成は試験側の乱数で行う。

use proptest::prelude::ProptestConfig;
use std::fmt;

/// 1 つの property の例数。置き場はここだけ。
///
/// 10,000 は `DPOL-3` の目安で、PoC のパラメータであり要件の値ではない。
pub(crate) const PURITY_CASES: u32 = 10_000;

/// 例数を `PURITY_CASES` にし、回帰の記録ファイルを切る設定。
///
/// 記録は生成した値をディスクに残し、木にも生成物を残すため使わない。
/// `cases` は明示の欄で、環境変数 `PROPTEST_CASES` では下がらない。
pub(crate) fn config() -> ProptestConfig {
    ProptestConfig {
        cases: PURITY_CASES,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

/// 生成した入力を失敗の表示から隠す包み型。`Debug` は固定文字列。
pub(crate) struct Generated<T>(pub(crate) T);

impl<T> fmt::Debug for Generated<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Generated(<generated>)")
    }
}

/// `run` を 2 回呼び、出力が一致するかを返す。
///
/// `run` の中で口（時計・乱数）を作ること。外で作って共有すると、状態を持つ口は 2 回目に別の値を返す。
pub(crate) fn same_output<O: PartialEq>(run: impl Fn() -> O) -> bool {
    run() == run()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ports::Rng;
    use crate::ports::fixed::FixedRng;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[test]
    fn pure_function_is_detected_as_same() {
        assert!(same_output(|| 1 + 1));
    }

    #[test]
    fn hidden_counter_is_detected_as_different() {
        let counter = AtomicU64::new(0);
        assert!(!same_output(|| counter.fetch_add(1, Ordering::Relaxed)));
    }

    #[test]
    fn shared_stateful_rng_is_detected_as_different() {
        let rng = FixedRng::new(1);
        let draw = || {
            let mut b = [0u8; 8];
            rng.fill(&mut b).unwrap();
            b
        };
        assert!(!same_output(draw));
        // 閉包の中で作り直せば一致する。
        assert!(same_output(|| {
            let mut b = [0u8; 8];
            FixedRng::new(1).fill(&mut b).unwrap();
            b
        }));
    }

    #[test]
    fn config_has_no_persistence_and_uses_purity_cases() {
        let c = config();
        assert!(c.failure_persistence.is_none());
        assert_eq!(c.cases, PURITY_CASES);
    }

    /// `DPOL-3`: `config()` で `PURITY_CASES` 回の例が実際に流れる。別の例数でも数えが追従する（陽性対照）。
    #[test]
    fn config_runs_exactly_purity_cases_examples() {
        use proptest::prelude::*;
        use proptest::test_runner::TestRunner;
        use std::sync::atomic::AtomicU32;
        let count = |c: ProptestConfig| {
            let n = AtomicU32::new(0);
            TestRunner::new(c)
                .run(&any::<u8>(), |_| {
                    n.fetch_add(1, Ordering::Relaxed);
                    Ok(())
                })
                .unwrap();
            n.load(Ordering::Relaxed)
        };
        assert_eq!(count(config()), PURITY_CASES);
        assert_eq!(
            count(ProptestConfig {
                cases: 3,
                ..config()
            }),
            3
        );
    }

    #[test]
    fn failing_input_display_hides_generated_value() {
        use proptest::prelude::*;
        use proptest::test_runner::{TestCaseError, TestRunner};
        const SENTINEL: i64 = 7_246_813_579;
        let mut runner = TestRunner::new(config());
        let err = runner
            .run(&Just(SENTINEL).prop_map(Generated), |_| {
                Err(TestCaseError::fail("expected"))
            })
            .unwrap_err();
        let shown = err.to_string();
        assert!(shown.contains("Generated(<generated>)"));
        assert!(!shown.contains(&SENTINEL.to_string()));
    }

    #[test]
    fn generated_debug_hides_value() {
        assert_eq!(
            format!("{:?}", Generated(vec![1u8, 2, 3])),
            "Generated(<generated>)"
        );
    }
}

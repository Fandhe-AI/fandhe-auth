//! プレーンのダンプ 2 つの行の比較（TASK-510 5/8。試験専用）。

use std::collections::BTreeMap;

/// 2 つのダンプで数が合わない行の数（0 なら行の多重集合が同じ）。
/// 実行ごとに変わる `\restrict`・`\unrestrict` の行は除く。
pub fn differing_lines(a: &[u8], b: &[u8]) -> usize {
    let mut counts: BTreeMap<&[u8], isize> = BTreeMap::new();
    for (dump, step) in [(a, 1), (b, -1)] {
        for line in dump.split(|c| *c == b'\n') {
            if !line.starts_with(b"\\restrict ") && !line.starts_with(b"\\unrestrict ") {
                *counts.entry(line).or_default() += step;
            }
        }
    }
    counts.values().map(|n| n.unsigned_abs()).sum()
}

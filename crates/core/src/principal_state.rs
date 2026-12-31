//! 本人の状態と遷移の表（`LIFE-49`・`LIFE-50`。TASK-266 1/8）。
//!
//! 状態の組だけの判定で、操作者の権限・再認証・監査・保存は含まない。表にあることは操作の許可ではない。
//! 本番の呼び出し元はまだ無く、置いただけで `LIFE-49` を満たしたことにはならない（`ACPT-7`）。
//! 名前と置き場は仮称で、人の確認待ち。

/// 本人の状態。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PrincipalState {
    /// 有効。
    Active,
    /// 停止中。
    Suspended,
    /// 削除済み。終端で、ここから出る遷移は無い。
    Deleted,
}

/// 状態の組が遷移の表にあるか。`true` でも、操作者の許可は呼び出し側が別に判定する。
pub(crate) const fn is_listed_transition(from: PrincipalState, to: PrincipalState) -> bool {
    use PrincipalState::{Active, Deleted, Suspended};
    // wildcard の腕を置かない。状態を足したら、ここで扱いを決めるまでコンパイルが通らない。
    match (from, to) {
        (Active, Suspended) | (Suspended, Active) | (Active, Deleted) | (Suspended, Deleted) => {
            true
        }
        (Active, Active) | (Suspended, Suspended) | (Deleted, Active | Suspended | Deleted) => {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::PrincipalState::{Active, Deleted, Suspended};
    use super::*;

    // LIFE-49・LIFE-50: 9 組の期待は手で書き、判定の関数から作らない。
    #[test]
    fn life_49_only_four_transitions_are_listed() {
        let table = [
            (Active, Active, false),
            (Active, Suspended, true),
            (Active, Deleted, true),
            (Suspended, Active, true),
            (Suspended, Suspended, false),
            (Suspended, Deleted, true),
            (Deleted, Active, false),
            (Deleted, Suspended, false),
            (Deleted, Deleted, false),
        ];
        // wildcard の無い match なので、状態を足すとここもコンパイルが止まる。
        let position = |state| match state {
            Active => 0,
            Suspended => 1,
            Deleted => 2,
        };
        for (row, (from, to, listed)) in table.into_iter().enumerate() {
            assert_eq!(position(from) * 3 + position(to), row);
            assert_eq!(is_listed_transition(from, to), listed, "{from:?} -> {to:?}");
        }
        assert_eq!(table.iter().filter(|(_, _, listed)| *listed).count(), 4);
    }

    // LIFE-49: 削除は終端。
    #[test]
    fn life_49_nothing_leaves_deleted() {
        for to in [Active, Suspended, Deleted] {
            assert!(!is_listed_transition(Deleted, to), "Deleted -> {to:?}");
        }
    }
}

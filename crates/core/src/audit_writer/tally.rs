//! 件数の一致と表に無い種類の検査（TASK-477 7/8。AAUD-1・AAUD-3・AAUD-5）。試験専用で名前は仮称。
//!
//! 操作の回数と記録の列を種類ごとに数え、差の絶対値の合計と、表に無い種類の記録の件数を返す。
//! 「表」の正は `replay::Op::kind()` と `replay::PLAN`。`AuditEventKind::ALL` は使わない
//! （定義済みでも表に無い種類を許すと検査が空振りする）。
//! 〔モック〕で、AAUD-1 の充足や確定の根拠にしない（ACPT-7・CG-2）。

use std::collections::{HashMap, HashSet};

use super::AuditEventKind;
use super::replay::PLAN;
use crate::db_contract::{AuditKind, NewAuditEntry};

/// 操作の表にある種類の集合。
pub(super) fn table_kinds() -> HashSet<AuditKind> {
    PLAN.iter().map(|(op, _)| op.kind().code()).collect()
}

/// 操作の回数を種類のコードごとに数え直す。
pub(super) fn op_counts(ops: &HashMap<AuditEventKind, usize>) -> HashMap<AuditKind, usize> {
    let mut m: HashMap<AuditKind, usize> = HashMap::new();
    for (k, n) in ops {
        *m.entry(k.code()).or_default() += n;
    }
    m
}

/// 記録の列を種類ごとに数える。
pub(super) fn record_counts(records: &[NewAuditEntry]) -> HashMap<AuditKind, usize> {
    let mut m: HashMap<AuditKind, usize> = HashMap::new();
    for e in records {
        *m.entry(e.kind()).or_default() += 1;
    }
    m
}

/// 種類ごとの差の絶対値の合計。片方にしか無い種類も入れる。
pub(super) fn abs_diff_sum(a: &HashMap<AuditKind, usize>, b: &HashMap<AuditKind, usize>) -> usize {
    let keys: HashSet<&AuditKind> = a.keys().chain(b.keys()).collect();
    keys.into_iter()
        .map(|k| {
            a.get(k)
                .copied()
                .unwrap_or(0)
                .abs_diff(b.get(k).copied().unwrap_or(0))
        })
        .sum()
}

/// 種類が `table` に無い記録の件数。
pub(super) fn unlisted_records(records: &[NewAuditEntry], table: &HashSet<AuditKind>) -> usize {
    records
        .iter()
        .filter(|e| !table.contains(&e.kind()))
        .count()
}

#[cfg(test)]
mod tests {
    use super::super::replay::{Replay, run};
    use super::*;

    fn diff(r: &Replay, records: &[NewAuditEntry]) -> usize {
        abs_diff_sum(&op_counts(&r.ops), &record_counts(records))
    }

    #[test]
    fn replay_kind_diff_sum_is_zero() {
        let r = run();
        let (o, c) = (op_counts(&r.ops), record_counts(&r.records));
        // 失敗時は種類のコードと件数だけを出す。
        for k in o.keys().chain(c.keys()) {
            assert_eq!(o.get(k), c.get(k), "{}", k.as_str());
        }
        assert_eq!(abs_diff_sum(&o, &c), 0);
    }

    #[test]
    fn replay_has_no_unlisted_kinds() {
        let r = run();
        assert_eq!(unlisted_records(&r.records, &table_kinds()), 0);
    }

    #[test]
    fn table_matches_op_counts() {
        let r = run();
        let t = table_kinds();
        assert_eq!(t.len(), 7);
        let ops: HashSet<AuditKind> = op_counts(&r.ops).into_keys().collect();
        assert_eq!(ops, t);
    }

    #[test]
    fn dropping_a_record_is_detected() {
        let r = run();
        let mut v = r.records.clone();
        v.pop().unwrap();
        assert_eq!(diff(&r, &v), 1);
    }

    #[test]
    fn duplicating_a_record_is_detected() {
        let r = run();
        let mut v = r.records.clone();
        v.push(v[0].clone());
        assert_eq!(diff(&r, &v), 1);
    }

    #[test]
    fn swapping_kind_keeps_total_but_is_detected() {
        let r = run();
        let mut v = r.records.clone();
        assert_ne!(v[0].kind(), AuditEventKind::LoginOk.code());
        v[0] = NewAuditEntry::new(AuditEventKind::LoginOk.code(), 1);
        assert_eq!(v.len(), r.records.len());
        assert_eq!(diff(&r, &v), 2);
    }

    #[test]
    fn defined_but_unlisted_kind_is_detected() {
        let r = run();
        let mut v = r.records.clone();
        v.push(NewAuditEntry::new(
            AuditEventKind::FailedAttemptInvalidPasskey.code(),
            1,
        ));
        assert_eq!(unlisted_records(&v, &table_kinds()), 1);
        assert_eq!(diff(&r, &v), 1);
    }

    #[test]
    fn undefined_kind_is_detected() {
        let r = run();
        let mut v = r.records.clone();
        v.push(NewAuditEntry::new(
            AuditKind::new("unlisted_probe").unwrap(),
            1,
        ));
        assert_eq!(unlisted_records(&v, &table_kinds()), 1);
    }
}

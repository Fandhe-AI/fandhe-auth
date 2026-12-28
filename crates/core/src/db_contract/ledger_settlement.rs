//! 台帳の欠番と「適用しない」記録を済みと数えるための証拠の型（`AUDB-70`。名前は仮称で人の確認待ち）。
//!
//! どちらも台帳を読んで作る型だけを受け渡し、番号や記録の写しからは作れない。
//! 台帳の実装が [`TombstoneLedger::read_ledger_records_after`] の契約に反する並びを返すことは、型では防げない。

use super::{LedgerOperatorId, LedgerRecord, LedgerSeq, StoreError, TombstoneLedger};
use std::num::NonZeroU32;

/// 証拠を作れなかった理由。どちらでも証拠は無く、番号を進めない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LedgerEvidenceError {
    /// 台帳の読み取りが返した誤り。
    Read(StoreError),
    /// 読めた並びが [`TombstoneLedger::read_ledger_records_after`] の契約に反する。
    InconsistentRead,
}

impl std::fmt::Display for LedgerEvidenceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Read(_) => "ledger read failed",
            Self::InconsistentRead => "ledger read is inconsistent",
        })
    }
}

impl std::error::Error for LedgerEvidenceError {}

/// 台帳を読んで確定した欠番（記録が無く、後ろに記録がある番号）。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::*;
/// let _ = LedgerGaps { numbers: Vec::new(), through: None };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerGaps {
    numbers: Vec<LedgerSeq>,
    through: Option<LedgerSeq>,
}

impl LedgerGaps {
    /// `after` の後を 1 回読み、`after+1` から読んだ最大の番号（`after+limit` まで）の欠番を確定する。
    ///
    /// - 読めた記録が無ければ空。最後の記録より後の番号は含めない。
    /// - エラー: 読み取りの失敗は [`LedgerEvidenceError::Read`]。並びが狭義の昇順でない、`after` 以下の番号がある、
    ///   `limit` を超える、のどれかは [`LedgerEvidenceError::InconsistentRead`]。
    pub async fn from_ledger(
        ledger: &impl TombstoneLedger,
        after: Option<LedgerSeq>,
        limit: NonZeroU32,
    ) -> Result<Self, LedgerEvidenceError> {
        let records = ledger
            .read_ledger_records_after(after, limit)
            .await
            .map_err(LedgerEvidenceError::Read)?;
        let start = after.map_or(0, LedgerSeq::get);
        let ascending = records.iter().try_fold(start, |last, r| {
            (r.seq().get() > last).then_some(r.seq().get())
        });
        let too_many = u32::try_from(records.len()).map_or(true, |n| n > limit.get());
        let Some(last) = ascending.filter(|_| !too_many) else {
            return Err(LedgerEvidenceError::InconsistentRead);
        };
        if records.is_empty() {
            return Ok(Self {
                numbers: Vec::new(),
                through: after,
            });
        }
        let end = last.min(start.saturating_add(i64::from(limit.get())));
        let mut present = records.iter().map(|r| r.seq().get()).peekable();
        let mut numbers = Vec::new();
        // 記録があるので `start < i64::MAX`。
        for seq in start.saturating_add(1)..=end {
            if present.next_if_eq(&seq).is_none() {
                numbers.extend(LedgerSeq::new(seq));
            }
        }
        Ok(Self {
            numbers,
            through: LedgerSeq::new(end),
        })
    }

    /// 欠番（昇順）。
    pub fn numbers(&self) -> &[LedgerSeq] {
        &self.numbers
    }

    /// 調べ終えた位置。続きはこれを次の `after` にする（進まなければ `after` のまま）。
    pub fn through(&self) -> Option<LedgerSeq> {
        self.through
    }
}

/// 台帳を読んで actor の規則を満たさないと確かめた記録と、「適用しない」とした運用担当・時刻。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::*;
/// let id = PrincipalId::new(vec![1]).unwrap();
/// let record = LedgerRecord::new(LedgerSeq::new(1).unwrap(), LedgerChange::contact_change(id), None, 0, None);
/// let operator = LedgerOperatorId::new(vec![2]).unwrap();
/// let _ = DeclinedLedgerEntry { record, operator, at_ms: 0 };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclinedLedgerEntry {
    record: LedgerRecord,
    operator: LedgerOperatorId,
    at_ms: i64,
}

impl DeclinedLedgerEntry {
    /// 番号 `seq` の記録を台帳から読み直して作る。呼び出し元の持つ記録は受けない。
    ///
    /// - 前提（呼び出し元の義務）: `operator` は認証済みの運用担当の人。型では確かめられない。
    /// - 戻り値: 記録が無いか、適用すべき記録（[`super::LedgerEntryKind::accepts_actor`] が真）なら `Ok(None)`。
    /// - エラー: 読み取りの失敗は [`LedgerEvidenceError::Read`]。`seq` より前の記録か、`limit`（1 件）を超える
    ///   2 件以上が返れば [`LedgerEvidenceError::InconsistentRead`]。
    pub async fn from_ledger(
        ledger: &impl TombstoneLedger,
        seq: LedgerSeq,
        operator: LedgerOperatorId,
        at_ms: i64,
    ) -> Result<Option<Self>, LedgerEvidenceError> {
        let after = LedgerSeq::new(seq.get() - 1);
        let mut records = ledger
            .read_ledger_records_after(after, NonZeroU32::MIN)
            .await
            .map_err(LedgerEvidenceError::Read)?;
        let record = records.pop();
        if !records.is_empty() || record.as_ref().is_some_and(|r| r.seq() < seq) {
            return Err(LedgerEvidenceError::InconsistentRead);
        }
        Ok(record
            .filter(|r| r.seq() == seq && !r.kind().accepts_actor(r.actor()))
            .map(|record| Self {
                record,
                operator,
                at_ms,
            }))
    }

    /// 適用しない記録。
    pub fn record(&self) -> &LedgerRecord {
        &self.record
    }

    /// 「適用しない」とした運用担当の ID。
    pub fn operator(&self) -> &LedgerOperatorId {
        &self.operator
    }

    /// 「適用しない」とした時刻（ミリ秒）。
    pub fn at_ms(&self) -> i64 {
        self.at_ms
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db_contract::{LedgerActor, LedgerChange, NewLedgerEntry, PrincipalId};
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    fn block_on<F: Future>(f: F) -> F::Output {
        let mut f = pin!(f);
        let mut cx = Context::from_waker(Waker::noop());
        loop {
            if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
                return v;
            }
        }
    }

    /// 渡された並びを `after`・`limit` を見ずに返す台帳。`None` は読み取りの失敗。
    struct Rows(Option<Vec<LedgerRecord>>);

    impl TombstoneLedger for Rows {
        async fn append_ledger_entry(&self, _: &NewLedgerEntry) -> Result<LedgerSeq, StoreError> {
            Err(StoreError::Unknown)
        }
        async fn last_ledger_seq(&self) -> Result<Option<LedgerSeq>, StoreError> {
            Err(StoreError::Unknown)
        }
        async fn read_ledger_records_after(
            &self,
            _: Option<LedgerSeq>,
            _: NonZeroU32,
        ) -> Result<Vec<LedgerRecord>, StoreError> {
            self.0.clone().ok_or(StoreError::Retryable)
        }
    }

    fn id() -> PrincipalId {
        PrincipalId::new(vec![1]).unwrap()
    }

    fn seq(n: i64) -> LedgerSeq {
        LedgerSeq::new(n).unwrap()
    }

    fn row(n: i64, change: LedgerChange, actor: Option<LedgerActor>) -> LedgerRecord {
        LedgerRecord::new(seq(n), change, actor, 0, None)
    }

    fn rows(seqs: &[i64]) -> Rows {
        let row = |&n| row(n, LedgerChange::contact_change(id()), None);
        Rows(Some(seqs.iter().map(row).collect()))
    }

    fn gaps(ledger: &Rows, after: i64, limit: u32) -> Result<(Vec<i64>, i64), LedgerEvidenceError> {
        let limit = NonZeroU32::new(limit).unwrap();
        let found = block_on(LedgerGaps::from_ledger(
            ledger,
            LedgerSeq::new(after),
            limit,
        ))?;
        let numbers = found.numbers().iter().map(|s| s.get()).collect();
        Ok((numbers, found.through().map_or(0, LedgerSeq::get)))
    }

    #[test]
    fn audb70_gaps_are_only_numbers_before_a_record() {
        assert_eq!(gaps(&rows(&[]), 0, 9), Ok((vec![], 0)));
        assert_eq!(gaps(&rows(&[]), 4, 9), Ok((vec![], 4)));
        assert_eq!(gaps(&rows(&[1, 2]), 0, 9), Ok((vec![], 2)));
        assert_eq!(gaps(&rows(&[3, 4, 7]), 0, 9), Ok((vec![1, 2, 5, 6], 7)));
        assert_eq!(gaps(&rows(&[6]), 3, 9), Ok((vec![4, 5], 6)));
        // `limit` で切れたら `through` から続ける。
        assert_eq!(gaps(&rows(&[10]), 2, 3), Ok((vec![3, 4, 5], 5)));
        assert_eq!(gaps(&rows(&[10]), 8, 3), Ok((vec![9], 10)));
        let max = i64::MAX;
        assert_eq!(gaps(&rows(&[max]), max - 2, 9), Ok((vec![max - 1], max)));
        assert_eq!(gaps(&rows(&[]), max, 9), Ok((vec![], max)));
    }

    #[test]
    fn audb70_gaps_refuse_broken_reads() {
        for (ledger, after, limit) in [
            (rows(&[3, 2]), 0, 9),
            (rows(&[2, 2]), 0, 9),
            (rows(&[2]), 2, 9),
            (rows(&[1, 2, 3]), 0, 2),
        ] {
            assert_eq!(
                gaps(&ledger, after, limit),
                Err(LedgerEvidenceError::InconsistentRead)
            );
        }
        let read = LedgerEvidenceError::Read(StoreError::Retryable);
        assert_eq!(gaps(&Rows(None), 0, 9), Err(read));
    }

    fn declined(ledger: &Rows, n: i64) -> Result<Option<DeclinedLedgerEntry>, LedgerEvidenceError> {
        let operator = LedgerOperatorId::new(vec![2]).unwrap();
        block_on(DeclinedLedgerEntry::from_ledger(
            ledger,
            seq(n),
            operator,
            7,
        ))
    }

    #[test]
    fn audb70_declined_needs_a_record_that_must_not_be_applied() {
        type C = LedgerChange;
        let human = LedgerActor::Principal(id());
        let operator = LedgerActor::Operator(LedgerOperatorId::new(vec![3]).unwrap());
        let changes = [
            C::contact_change(id()),
            C::principal_suspension(id()),
            C::principal_deletion(id()),
            C::principal_reactivation(id()),
        ];
        for change in changes {
            for actor in [&human, &operator] {
                let ledger = Rows(Some(vec![row(5, change.clone(), Some(actor.clone()))]));
                assert_eq!(declined(&ledger, 5), Ok(None));
            }
            for actor in [
                None,
                Some(LedgerActor::AutomaticMark),
                Some(LedgerActor::AutomaticRecord),
            ] {
                let record = row(5, change.clone(), actor);
                let found = declined(&Rows(Some(vec![record.clone()])), 5).unwrap();
                let found = found.expect("declinable");
                assert_eq!((found.record(), found.at_ms()), (&record, 7));
                assert_eq!(found.operator().as_bytes(), [2]);
            }
        }
        let mark = row(5, C::automatic_mark(), Some(LedgerActor::AutomaticMark));
        assert_eq!(declined(&Rows(Some(vec![mark])), 5), Ok(None));
    }

    #[test]
    fn audb70_declined_needs_the_record_at_that_number() {
        assert_eq!(declined(&rows(&[]), 5), Ok(None));
        assert_eq!(declined(&rows(&[6]), 5), Ok(None));
        assert_eq!(
            declined(&rows(&[4]), 5),
            Err(LedgerEvidenceError::InconsistentRead)
        );
        assert_eq!(
            declined(&rows(&[5, 6]), 5),
            Err(LedgerEvidenceError::InconsistentRead)
        );
        let read = LedgerEvidenceError::Read(StoreError::Retryable);
        assert_eq!(declined(&Rows(None), 5), Err(read));
    }
}

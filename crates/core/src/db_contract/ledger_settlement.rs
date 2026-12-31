//! 台帳を読んで作る値の共通の検査と、欠番を済みと数えるための証拠の型（`AUDB-70`。名前は仮称で人の確認待ち）。
//!
//! 台帳を読んで作る型だけを受け渡し、番号を直接渡しては作れない。渡された台帳の実装が本物かは確かめられない。
//! その実装が [`TombstoneLedger::read_ledger_records_after`] の契約に反する並びを返すことも、型では防げない。
//! 読んだ台帳の ID を持ち、DB が登録した ID と照らす（[`super::LedgerApplicationStore`]）。

use super::{LedgerId, LedgerPage, LedgerSeq, StoreError, TombstoneLedger};
use std::num::NonZeroU32;

/// 台帳を読んで値（欠番の証拠・再適用の並び）を作れなかった理由。どちらでも値は無く、番号を進めない。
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

/// `after` の後を 1 回読み、狭義の昇順・`after` より後・`limit` 件以下で、各記録の台帳の ID がページの ID と
/// 同じであることを確かめて返す。
pub(super) async fn read_page(
    ledger: &impl TombstoneLedger,
    after: Option<LedgerSeq>,
    limit: NonZeroU32,
) -> Result<LedgerPage, LedgerEvidenceError> {
    let read = ledger
        .read_ledger_records_after(after, limit)
        .await
        .map_err(LedgerEvidenceError::Read)?;
    let records = read.records();
    let start = after.map_or(0, LedgerSeq::get);
    let ascending = records.iter().try_fold(start, |last, r| {
        (r.seq().get() > last).then_some(r.seq().get())
    });
    let too_many = u32::try_from(records.len()).map_or(true, |n| n > limit.get());
    let foreign = records.iter().any(|r| r.ledger() != read.ledger());
    if ascending.is_none() || too_many || foreign {
        return Err(LedgerEvidenceError::InconsistentRead);
    }
    Ok(read)
}

/// 台帳を読んで確定した欠番（記録が無く、後ろに記録がある番号）。
///
/// 限界:
/// - 使われなかった番号と、記録が失われた番号は区別できない。
/// - 読んだ台帳の ID（[`Self::ledger`]）を持ち、DB が登録した ID と照らす。別の台帳から作った値を渡さないのは、
///   引き続き呼び出し元の義務（#8234）。
///
/// 呼び出し元の義務（Claude の案）: [`Self::numbers`] を運用担当の人に見せてから
/// [`super::LedgerApplicationStore::settle_ledger_gaps`] を呼ぶ。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::*;
/// let _ = LedgerGaps { ledger: LedgerId::new([0; 16]), numbers: Vec::new(), through: None };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerGaps {
    ledger: LedgerId,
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
        let read = read_page(ledger, after, limit).await?;
        let (id, records) = (read.ledger(), read.records());
        let start = after.map_or(0, LedgerSeq::get);
        let Some(last) = records.last().map(|r| r.seq().get()) else {
            return Ok(Self {
                ledger: id,
                numbers: Vec::new(),
                through: after,
            });
        };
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
            ledger: id,
            numbers,
            through: LedgerSeq::new(end),
        })
    }

    /// 読んだ台帳の ID。
    pub fn ledger(&self) -> LedgerId {
        self.ledger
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db_contract::{
        LedgerChange, LedgerHead, LedgerReceipt, LedgerRecord, NewLedgerEntry, PrincipalId,
    };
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
        async fn append_ledger_entry(
            &self,
            _: &NewLedgerEntry,
        ) -> Result<LedgerReceipt, StoreError> {
            Err(StoreError::Unknown)
        }
        async fn ledger_head(&self) -> Result<LedgerHead, StoreError> {
            Err(StoreError::Unknown)
        }
        async fn read_ledger_records_after(
            &self,
            _: Option<LedgerSeq>,
            _: NonZeroU32,
        ) -> Result<LedgerPage, StoreError> {
            let records = self.0.clone().ok_or(StoreError::Retryable)?;
            Ok(LedgerPage::new(LedgerId::new([1; 16]), records))
        }
    }

    fn id() -> PrincipalId {
        PrincipalId::new(vec![1]).unwrap()
    }

    fn seq(n: i64) -> LedgerSeq {
        LedgerSeq::new(n).unwrap()
    }

    fn rows(seqs: &[i64]) -> Rows {
        let row = |&n| {
            let change = LedgerChange::contact_change(id());
            LedgerRecord::new(LedgerId::new([1; 16]), seq(n), change, None, 0, None)
        };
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
    fn audb68_a_record_of_another_ledger_is_an_inconsistent_read() {
        let change = LedgerChange::contact_change(id());
        let other = LedgerRecord::new(LedgerId::new([2; 16]), seq(2), change, None, 0, None);
        let mut ledger = rows(&[1]);
        ledger.0.get_or_insert_default().push(other);
        assert_eq!(
            gaps(&ledger, 0, 9),
            Err(LedgerEvidenceError::InconsistentRead)
        );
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
}

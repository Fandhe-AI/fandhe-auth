//! 追記の後の DB の更新の失敗で、再適用できる記録が台帳に残ることの試験（`AUDB-68` の (c)・`ORST-10`）。
//!
//! 本番の [`write_ledger_first`] と復旧の完了の入口を通す。台帳と保存先は〔モック〕で、`ledger_ahead` と
//! 再適用の成立は見ない（`ACPT-7`・`CG-2`）。失敗の表示には種類の名前と件数だけを出す（`SECR-23`）。

use super::*;
use crate::db_contract::LedgerId;

const FAILURES: [StoreError; 3] = [
    StoreError::Retryable,
    StoreError::Unknown,
    StoreError::Rejected(Rejection::AlreadyConsumed),
];

/// DB の更新が失敗した 1 回の書き込みで見えたもの。
struct AheadOutcome {
    result: Result<(), LedgerWriteError<Infallible>>,
    /// 更新の呼び出しごとに受けた記録。
    updates: Vec<Vec<LedgerRecord>>,
    appends: u32,
    kept: Vec<NewLedgerEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Violation {
    /// DB の更新の失敗として返っていない。
    Result,
    /// 更新が 1 回でない。
    Updates,
    /// 追記の呼び出しが変更の件数でない。
    Appends,
    /// 台帳の記録が残っていないか、更新が受けた記録と一致しない。
    Records,
}

/// 再適用が受け付ける形で、台帳の記録と同じ内容か（番号はモックの台帳が 1 から振る）。
fn reapplicable(records: &[LedgerRecord], kept: &[NewLedgerEntry]) -> bool {
    records.len() == kept.len()
        && records.iter().zip(kept).zip(1_i64..).all(|((r, e), seq)| {
            r.seq().get() == seq
                && r.kind() == e.kind()
                && r.target() == e.target()
                && r.actor() == Some(e.actor())
                && r.at_ms() == e.at_ms()
                && r.writer() == Some(e.writer())
                && r.kind().accepts_actor(r.actor())
        })
        && reads_as_batch(records)
}

/// `records` を返す台帳。
struct Rows<'a>(&'a [LedgerRecord]);

#[cfg(test)]
impl TombstoneLedger for Rows<'_> {
    async fn append_ledger_entry(&self, _: &NewLedgerEntry) -> Result<LedgerSeq, StoreError> {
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
        Ok(LedgerPage::new(LedgerId::new([1; 16]), self.0.to_vec()))
    }
}

/// 記録の全部が、先頭からの読み取りの再適用の並びになるか。
fn reads_as_batch(records: &[LedgerRecord]) -> bool {
    let limit = u32::try_from(records.len()).ok().and_then(NonZeroU32::new);
    let limit = limit.unwrap_or(NonZeroU32::MIN);
    let batch = block_on(LedgerReapplyBatch::from_ledger(&Rows(records), None, limit));
    batch.is_ok_and(|b| b.records() == records)
}

/// 判定。本番と陰性対照で共有する。
fn violations(outcome: &AheadOutcome, changes: usize, failure: StoreError) -> Vec<Violation> {
    let records = match outcome.updates.first() {
        Some(records) => records.as_slice(),
        None => &[],
    };
    [
        (
            outcome.result != Err(LedgerWriteError::Update(failure)),
            Violation::Result,
        ),
        (outcome.updates.len() != 1, Violation::Updates),
        (outcome.appends as usize != changes, Violation::Appends),
        (
            outcome.kept.len() != changes || !reapplicable(records, &outcome.kept),
            Violation::Records,
        ),
    ]
    .into_iter()
    .filter_map(|(broken, violation)| broken.then_some(violation))
    .collect()
}

/// 本番の順序を通し、DB の更新を `failure` で失敗させる。
fn run(change: LedgerChange, failure: StoreError) -> AheadOutcome {
    let ledger = CountingLedger::default();
    let updates = Mutex::new(Vec::new());
    let judge = ready(Ok(vec![change]));
    let result = block_on(write_ledger_first(
        write(&ledger),
        Some(operator()),
        judge,
        |records| {
            updates.lock().unwrap().push(records);
            ready(Err::<(), _>(failure))
        },
    ));
    AheadOutcome {
        result,
        updates: updates.into_inner().unwrap(),
        appends: ledger.calls(),
        kept: ledger.entries(),
    }
}

#[test]
fn audb68_update_failure_keeps_a_reapplicable_record_for_every_kind() {
    for change in changes() {
        for failure in FAILURES {
            let kind = change.kind();
            let outcome = run(change.clone(), failure);
            assert_eq!(violations(&outcome, 1, failure), [], "{kind:?} {failure:?}");
        }
    }
}

#[test]
fn orst10_recovery_update_failure_keeps_every_record() {
    for failure in FAILURES {
        let ledger = CountingLedger::default();
        let world = World {
            db_result: Err(failure),
            ..World::new(&[3, 4], SessionScope::RecoveryPasskeyRegistration)
        };
        let code_id = RecoveryCodeId::new(vec![0]).unwrap();
        let code = NewRecoveryCode::new(code_id, runtime_secret()).unwrap();
        let result = block_on(complete_recovery_ledger_first(
            write(&ledger),
            &world,
            &world,
            &world,
            &holder(),
            NewCredential::new(principal(), cid(50)),
            vec![code],
        ));
        assert_eq!(result, Err(LedgerWriteError::Update(failure)));
        let kept = ledger.entries();
        assert_eq!((ledger.calls(), kept.len()), (2, 2), "{failure:?}");
        let completions = world.completions.lock().unwrap();
        assert_eq!(completions.len(), 1, "{failure:?}");
        let records = completions[0].as_deref().unwrap_or_default();
        assert!(reapplicable(records, &kept), "{failure:?}");
    }
}

/// 陰性対照: 本番の結果を、壊した順序が残す形に変えた写し。
fn swallowing_failure(mut outcome: AheadOutcome) -> AheadOutcome {
    outcome.result = Ok(());
    outcome
}

/// 陰性対照: 更新の失敗を追記の失敗として返す写し。
fn mislabeling_failure(mut outcome: AheadOutcome) -> AheadOutcome {
    if let Err(LedgerWriteError::Update(failure)) = outcome.result {
        outcome.result = Err(LedgerWriteError::Ledger(failure));
    }
    outcome
}

/// 陰性対照: 失敗した更新を繰り返す写し。
fn repeating_update(mut outcome: AheadOutcome) -> AheadOutcome {
    let again = outcome.updates[0].clone();
    outcome.updates.push(again);
    outcome
}

/// 陰性対照: 失敗の後に追記し直す写し。
fn appending_again(mut outcome: AheadOutcome) -> AheadOutcome {
    let again = outcome.kept[0].clone();
    outcome.kept.push(again);
    outcome.appends += 1;
    outcome
}

/// 陰性対照: 失敗の後に記録を取り消す写し。
fn removing_record(mut outcome: AheadOutcome) -> AheadOutcome {
    outcome.kept.clear();
    outcome
}

/// 判定が壊れた順序の結果を落とすことを見る（空振りの防止。`AUDB-6`）。
#[test]
fn orst10_broken_outcomes_are_detected() {
    type BrokenAhead = fn(AheadOutcome) -> AheadOutcome;
    let cases: [(BrokenAhead, &[Violation]); 5] = [
        (swallowing_failure, &[Violation::Result]),
        (mislabeling_failure, &[Violation::Result]),
        (repeating_update, &[Violation::Updates]),
        (appending_again, &[Violation::Appends, Violation::Records]),
        (removing_record, &[Violation::Records]),
    ];
    let failure = StoreError::Unknown;
    for (broken, want) in cases {
        let change = LedgerChange::principal_deletion(principal());
        let outcome = broken(run(change, failure));
        assert_eq!(violations(&outcome, 1, failure), want);
    }
}

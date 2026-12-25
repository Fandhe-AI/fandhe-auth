//! 墓標の台帳へ追記する入口（名前・置き場は仮称で人の確認待ち。crate 内）。
//!
//! 人の actor の無い変更を、契約の結果の拒否にする（`AUDB-68`・`AUDB-30`・`ORST-4`）。
//! actor の判定は持たず、[`NewLedgerEntry::new`] の検査を使う。本人確認・復旧・権限は判断しない（`ORST-13`）。

use crate::db_contract::{
    LedgerActor, LedgerChange, LedgerEntryError, LedgerSeq, LedgerWriterId, NewLedgerEntry,
    Rejection, StoreError, TombstoneLedger,
};

/// 変更を台帳に 1 件追記する。
///
/// - 前提: `actor` が認証済みであることは呼び出し元が確かめる。
/// - 戻り値: 採番された番号。`Ok` を得てから DB を更新する（`ORST-9`）。
/// - エラー: actor なし・自動の actor は [`Rejection::ActorNotAccepted`] で、台帳を呼ばない。
///   台帳の失敗はそのまま返し、再試行しない。
pub(crate) async fn append_ledger_change<L: TombstoneLedger>(
    ledger: &L,
    change: LedgerChange,
    actor: Option<LedgerActor>,
    at_ms: i64,
    writer: LedgerWriterId,
) -> Result<LedgerSeq, StoreError> {
    let entry = actor
        .ok_or(LedgerEntryError::HumanActorRequired)
        .and_then(|a| NewLedgerEntry::new(change, a, at_ms, writer))
        .map_err(refused)?;
    ledger.append_ledger_entry(&entry).await
}

/// 組み立ての拒否を契約の結果にする。列挙子が増えたらコンパイルが止まるよう wildcard を置かない。
fn refused(error: LedgerEntryError) -> StoreError {
    match error {
        LedgerEntryError::HumanActorRequired => StoreError::Rejected(Rejection::ActorNotAccepted),
    }
}

/// 人の actor の無い追記の拒否の試験（`AUDB-68`・`AUDB-30`・`ORST-9`）。
///
/// 〔モック〕の台帳と DB の更新の計数で見るだけで、`AUDB-68` を確定にしない（`ACPT-7`・`CG-2`）。
/// 人のレビュー（`TASK-83`）の代わりにならない。
#[cfg(test)]
mod tests {
    use super::*;
    use crate::db_contract::{
        CredentialId, LedgerOperatorId, LedgerRecord, PrincipalId, SigningKeyId,
    };
    use crate::external_login::ConnectionId;
    use std::cell::Cell;
    use std::future::{Future, ready};
    use std::num::NonZeroU32;
    use std::pin::pin;
    use std::sync::Mutex;
    use std::task::{Context, Poll, Waker};

    const MAX_ATTEMPTS: u32 = 3;

    fn block_on<F: Future>(f: F) -> F::Output {
        let mut f = pin!(f);
        let mut cx = Context::from_waker(Waker::noop());
        loop {
            if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
                return v;
            }
        }
    }

    /// 追記の呼び出しと残った記録を数える台帳。`failure` があれば何も残さず返す。
    #[derive(Default)]
    struct CountingLedger {
        failure: Option<StoreError>,
        calls: Mutex<u32>,
        entries: Mutex<Vec<NewLedgerEntry>>,
    }

    impl CountingLedger {
        fn failing(failure: StoreError) -> Self {
            Self {
                failure: Some(failure),
                ..Self::default()
            }
        }

        fn calls(&self) -> u32 {
            *self.calls.lock().unwrap()
        }

        fn entries(&self) -> Vec<NewLedgerEntry> {
            self.entries.lock().unwrap().clone()
        }
    }

    impl TombstoneLedger for CountingLedger {
        fn append_ledger_entry(
            &self,
            entry: &NewLedgerEntry,
        ) -> impl Future<Output = Result<LedgerSeq, StoreError>> + Send {
            *self.calls.lock().unwrap() += 1;
            ready(match self.failure {
                Some(e) => Err(e),
                None => {
                    let mut entries = self.entries.lock().unwrap();
                    entries.push(entry.clone());
                    Ok(LedgerSeq::new(entries.len() as i64).unwrap())
                }
            })
        }

        fn last_ledger_seq(
            &self,
        ) -> impl Future<Output = Result<Option<LedgerSeq>, StoreError>> + Send {
            ready(Err(StoreError::Unknown))
        }

        fn read_ledger_records_after(
            &self,
            _: Option<LedgerSeq>,
            _: NonZeroU32,
        ) -> impl Future<Output = Result<Vec<LedgerRecord>, StoreError>> + Send {
            ready(Err(StoreError::Unknown))
        }
    }

    /// 台帳先行（`ORST-9`）の模擬。`Retryable` だけを上限まで繰り返し、追記が `Ok` のときだけ DB を更新する。
    ///
    /// 戻り値は最後の結果と試行回数。
    fn ledger_first(
        ledger: &CountingLedger,
        change: &LedgerChange,
        actor: Option<&LedgerActor>,
        db_updates: &Cell<u32>,
    ) -> (Result<LedgerSeq, StoreError>, u32) {
        let mut attempts = 0;
        loop {
            attempts += 1;
            let result = block_on(append_ledger_change(
                ledger,
                change.clone(),
                actor.cloned(),
                5,
                writer(),
            ));
            if result == Err(StoreError::Retryable) && attempts < MAX_ATTEMPTS {
                continue;
            }
            if result.is_ok() {
                db_updates.set(db_updates.get() + 1);
            }
            return (result, attempts);
        }
    }

    fn writer() -> LedgerWriterId {
        LedgerWriterId::new([9; 16])
    }

    fn principal() -> PrincipalId {
        PrincipalId::new(vec![1]).unwrap()
    }

    fn operator() -> LedgerActor {
        LedgerActor::Operator(LedgerOperatorId::new(vec![2]).unwrap())
    }

    /// 今作れる全ての変更（残りの種類は構築子が無い。TODO(#1583)）。
    fn changes() -> [LedgerChange; 10] {
        let c = CredentialId::new(vec![3]).unwrap();
        let k = SigningKeyId::new("k1".to_string()).unwrap();
        let n = ConnectionId::new("c1").unwrap();
        type C = LedgerChange;
        [
            C::credential_removal(c.clone()),
            C::recovery_credential_removal(c),
            C::principal_suspension(principal()),
            C::principal_reactivation(principal()),
            C::principal_deletion(principal()),
            C::principal_api_keys_revocation(principal()),
            C::contact_change(principal()),
            C::signing_key_retirement(k),
            C::connection_disable(n.clone()),
            C::connection_reenable(n),
        ]
    }

    fn assert_refused(actor: Option<LedgerActor>) {
        for change in changes() {
            let ledger = CountingLedger::default();
            let db_updates = Cell::new(0);
            let (result, attempts) = ledger_first(&ledger, &change, actor.as_ref(), &db_updates);
            let kind = change.kind();
            assert_eq!(
                result,
                Err(StoreError::Rejected(Rejection::ActorNotAccepted)),
                "{kind:?}"
            );
            assert_eq!(attempts, 1, "{kind:?}");
            assert_eq!(ledger.calls(), 0, "{kind:?}");
            assert!(ledger.entries().is_empty(), "{kind:?}");
            assert_eq!(db_updates.get(), 0, "{kind:?}");
        }
    }

    #[test]
    fn audb68_automatic_actor_is_refused_before_the_ledger() {
        assert_refused(Some(LedgerActor::AutomaticMark));
        assert_refused(Some(LedgerActor::AutomaticRecord));
    }

    #[test]
    fn audb68_missing_actor_is_refused_before_the_ledger() {
        assert_refused(None);
    }

    #[test]
    fn audb68_human_actor_is_appended_once() {
        for actor in [LedgerActor::Principal(principal()), operator()] {
            for change in changes() {
                let ledger = CountingLedger::default();
                let db_updates = Cell::new(0);
                let (result, attempts) = ledger_first(&ledger, &change, Some(&actor), &db_updates);
                assert_eq!(result, Ok(LedgerSeq::new(1).unwrap()));
                assert_eq!((attempts, ledger.calls(), db_updates.get()), (1, 1, 1));
                let want = NewLedgerEntry::new(change, actor.clone(), 5, writer()).unwrap();
                assert_eq!(ledger.entries(), [want]);
            }
        }
    }

    /// 陽性対照: 再試行のループは働き、尽きたら DB を更新しない。
    #[test]
    fn audb30_retryable_ledger_failure_is_retried_without_db_update() {
        let ledger = CountingLedger::failing(StoreError::Retryable);
        let db_updates = Cell::new(0);
        let change = LedgerChange::principal_deletion(principal());
        let (result, attempts) = ledger_first(&ledger, &change, Some(&operator()), &db_updates);
        assert_eq!(result, Err(StoreError::Retryable));
        assert_eq!(
            (attempts, ledger.calls(), db_updates.get()),
            (MAX_ATTEMPTS, MAX_ATTEMPTS, 0)
        );
    }

    #[test]
    fn orst9_unknown_ledger_failure_is_returned_as_is() {
        let ledger = CountingLedger::failing(StoreError::Unknown);
        let db_updates = Cell::new(0);
        let change = LedgerChange::principal_deletion(principal());
        let (result, attempts) = ledger_first(&ledger, &change, Some(&operator()), &db_updates);
        assert_eq!(result, Err(StoreError::Unknown));
        assert_eq!((attempts, ledger.calls(), db_updates.get()), (1, 1, 0));
    }
}

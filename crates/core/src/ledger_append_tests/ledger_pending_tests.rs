//! 台帳の追記の応答が返らない間と打ち切りの後に DB を更新しないことの試験（`AUDB-68` の (b)・`ORST-9`・`AUDB-28`）。
//!
//! 本番の [`write_ledger_first`] と各入口を手動の poll で通す。打ち切りの後に台帳の記録が残ることは許す
//! （台帳が先行する側）。台帳と保存先は〔モック〕で、合格は充足や確定を示さない（`ACPT-7`・`CG-2`）。
//! 失敗の表示には種類の名前と件数だけを出す（`SECR-23`）。

use super::*;
use std::future::poll_fn;

/// 保留の間に poll する回数。
const POLLS: usize = 3;

/// `hold_at` 番目の追記の応答を、[`HeldReply::release`] まで返さない台帳。記録は呼ばれた時点で残る。
struct HeldReply {
    inner: CountingLedger,
    hold_at: u32,
    released: Mutex<bool>,
}

impl HeldReply {
    fn at(hold_at: u32) -> Self {
        Self {
            inner: CountingLedger::default(),
            hold_at,
            released: Mutex::new(false),
        }
    }

    fn release(&self) {
        *self.released.lock().unwrap() = true;
    }
}

#[cfg(test)]
impl TombstoneLedger for HeldReply {
    fn append_ledger_entry(
        &self,
        entry: &NewLedgerEntry,
    ) -> impl Future<Output = Result<LedgerReceipt, StoreError>> + Send {
        let appended = self.inner.append_ledger_entry(entry);
        let held = self.inner.calls() == self.hold_at;
        async move {
            poll_fn(|_| {
                if held && !*self.released.lock().unwrap() {
                    Poll::Pending
                } else {
                    Poll::Ready(())
                }
            })
            .await;
            appended.await
        }
    }

    fn ledger_head(&self) -> impl Future<Output = Result<LedgerHead, StoreError>> + Send {
        self.inner.ledger_head()
    }

    fn read_ledger_records_after(
        &self,
        _: Option<LedgerSeq>,
        _: NonZeroU32,
    ) -> impl Future<Output = Result<LedgerPage, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }
}

/// 保留させた書き込み 1 回で見えた DB の更新の回数。
struct Abandoned {
    /// `POLLS` 回の poll がすべて `Pending` だった。
    pending: bool,
    /// `Pending` を返した poll ごとの、その時点の回数。
    waiting: Vec<usize>,
    /// future を捨てた後の回数。
    dropped: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Violation {
    /// 追記の応答を待たずに終わった。
    Finished,
    /// 応答を待つ間に DB を更新した。
    UpdatedWhileWaiting,
    /// 打ち切った後に DB が更新されている。
    UpdatedAfterDrop,
}

/// 判定。本番と陰性対照で共有する。
fn violations(seen: &Abandoned) -> Vec<Violation> {
    [
        (!seen.pending, Violation::Finished),
        (
            seen.waiting.iter().any(|n| *n != 0),
            Violation::UpdatedWhileWaiting,
        ),
        (seen.dropped != 0, Violation::UpdatedAfterDrop),
    ]
    .into_iter()
    .filter_map(|(broken, violation)| broken.then_some(violation))
    .collect()
}

/// 有限回だけ poll して future を捨てる。
fn abandon<F: Future>(f: F, updates: impl Fn() -> usize) -> Abandoned {
    let mut f = Box::pin(f);
    let mut cx = Context::from_waker(Waker::noop());
    let mut waiting = Vec::new();
    while waiting.len() < POLLS && f.as_mut().poll(&mut cx).is_pending() {
        waiting.push(updates());
    }
    let pending = waiting.len() == POLLS;
    drop(f);
    Abandoned {
        pending,
        waiting,
        dropped: updates(),
    }
}

/// 保留を 1 回見てから応答を返し、最後まで進める。
fn release_and_finish<F: Future>(ledger: &HeldReply, f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(f.as_mut().poll(&mut cx).is_pending(), "not held");
    ledger.release();
    block_on(f)
}

/// 本番の順序。DB の更新は回数を数えるだけ。
async fn counted_write<L: TombstoneLedger>(
    ledger: &L,
    changes: Vec<LedgerChange>,
    updates: &Cell<usize>,
) -> Result<(), LedgerWriteError<Infallible>> {
    let judge = ready(Ok(changes));
    write_ledger_first(write(ledger), Some(operator()), judge, |_| {
        updates.set(updates.get() + 1);
        ready(Ok(()))
    })
    .await
}

async fn remove_held(
    ledger: &HeldReply,
    world: &World,
) -> Result<(), LedgerWriteError<EntranceRefusal>> {
    let acting = ActingSessionCondition::new(holder(), 5);
    remove_credential_ledger_first(write(ledger), world, world, world, acting, cid(3)).await
}

async fn recover_held(
    ledger: &HeldReply,
    world: &World,
) -> Result<(), LedgerWriteError<EntranceRefusal>> {
    let code_id = RecoveryCodeId::new(vec![0]).unwrap();
    let code = NewRecoveryCode::new(code_id, runtime_secret()).unwrap();
    complete_recovery_ledger_first(
        write(ledger),
        world,
        world,
        world,
        &holder(),
        NewCredential::new(principal(), cid(50)),
        vec![code],
    )
    .await
}

#[test]
fn orst9_unanswered_append_never_reaches_the_db_for_every_kind() {
    for change in changes() {
        let kind = change.kind();
        let ledger = HeldReply::at(1);
        let updates = Cell::new(0);
        let held = counted_write(&ledger, vec![change], &updates);
        assert_eq!(violations(&abandon(held, || updates.get())), [], "{kind:?}");
        assert_eq!(ledger.inner.calls(), 1, "{kind:?}");
    }
}

#[test]
fn orst9_unanswered_append_at_any_position_leaves_the_db_untouched() {
    for at in 1..=3 {
        let ledger = HeldReply::at(at);
        let updates = Cell::new(0);
        let changes = [3, 4, 5]
            .map(|n| LedgerChange::recovery_credential_removal(cid(n)))
            .to_vec();
        let held = counted_write(&ledger, changes, &updates);
        assert_eq!(violations(&abandon(held, || updates.get())), [], "at {at}");
        assert_eq!(ledger.inner.calls(), at, "at {at}");
    }
}

#[test]
fn audb28_entrances_do_not_update_while_the_append_is_unanswered() {
    let ledger = HeldReply::at(1);
    let world = World::new(&[3], SessionScope::Standard);
    let seen = abandon(remove_held(&ledger, &world), || world.db_calls());
    assert_eq!(violations(&seen), [], "removal");
    assert_eq!(ledger.inner.calls(), 1, "removal");

    let ledger = HeldReply::at(1);
    let world = World::new(&[3], SessionScope::RecoveryPasskeyRegistration);
    let seen = abandon(recover_held(&ledger, &world), || world.db_calls());
    assert_eq!(violations(&seen), [], "recovery");
    assert_eq!(ledger.inner.calls(), 1, "recovery");

    let (ledger, marks) = (HeldReply::at(1), Marks::default());
    let write = LedgerWrite {
        ledger: &ledger,
        application: &marks,
        at_ms: 5,
        writer: writer(),
    };
    let held = append_automatic_mark(write);
    let seen = abandon(held, || marks.applied.lock().unwrap().len());
    assert_eq!(violations(&seen), [], "mark");
    assert_eq!(ledger.inner.calls(), 1, "mark");
}

/// 陽性対照: 応答が返れば DB の更新はちょうど 1 回で、回数の数え方は働いている。
#[test]
fn orst9_an_answered_append_updates_the_db_once() {
    let ledger = HeldReply::at(1);
    let updates = Cell::new(0);
    let change = LedgerChange::principal_deletion(principal());
    let held = counted_write(&ledger, vec![change], &updates);
    assert_eq!(release_and_finish(&ledger, held), Ok(()));
    assert_eq!(updates.get(), 1);

    let ledger = HeldReply::at(1);
    let world = World::new(&[3], SessionScope::Standard);
    let held = remove_held(&ledger, &world);
    assert_eq!(release_and_finish(&ledger, held), Ok(()));
    assert_eq!(world.db_calls(), 1, "removal");

    let ledger = HeldReply::at(1);
    let world = World::new(&[3], SessionScope::RecoveryPasskeyRegistration);
    let held = recover_held(&ledger, &world);
    assert_eq!(release_and_finish(&ledger, held), Ok(()));
    assert_eq!(world.db_calls(), 1, "recovery");
}

#[test]
fn audb28_a_failure_after_waiting_leaves_the_db_untouched() {
    for failure in append_failures() {
        let ledger = HeldReply {
            inner: CountingLedger::failing(failure),
            ..HeldReply::at(1)
        };
        let updates = Cell::new(0);
        let change = LedgerChange::principal_deletion(principal());
        let held = counted_write(&ledger, vec![change], &updates);
        let result = release_and_finish(&ledger, held);
        assert_eq!(result, Err(LedgerWriteError::Ledger(failure)));
        assert_eq!((ledger.inner.calls(), updates.get()), (1, 0), "{failure:?}");
    }
}

/// 陰性対照: 追記を始めた直後、応答を待つ前に DB を更新する写し。
async fn updating_before_reply(
    ledger: &HeldReply,
    change: LedgerChange,
    updates: &Cell<usize>,
) -> Result<(), StoreError> {
    let entry = NewLedgerEntry::new(change, operator(), 5, writer()).unwrap();
    let appended = ledger.append_ledger_entry(&entry);
    updates.set(updates.get() + 1);
    appended.await.map(|_| ())
}

/// 陰性対照: 追記を 1 回 poll し、`Pending` なら追記済みとみなして DB を更新する写し。
async fn reading_pending_as_appended(
    ledger: &HeldReply,
    change: LedgerChange,
    updates: &Cell<usize>,
) -> Result<(), StoreError> {
    let entry = NewLedgerEntry::new(change, operator(), 5, writer()).unwrap();
    let mut appended = pin!(ledger.append_ledger_entry(&entry));
    if let Poll::Ready(answer) = poll_fn(|cx| Poll::Ready(appended.as_mut().poll(cx))).await {
        answer?;
    }
    updates.set(updates.get() + 1);
    Ok(())
}

/// 判定が壊れた順序を落とすことを見る（空振りの防止。`AUDB-6`）。
#[test]
fn orst9_updates_before_the_reply_are_detected() {
    let change = || LedgerChange::principal_deletion(principal());

    let ledger = HeldReply::at(1);
    let updates = Cell::new(0);
    let broken = updating_before_reply(&ledger, change(), &updates);
    assert_eq!(
        violations(&abandon(broken, || updates.get())),
        [Violation::UpdatedWhileWaiting, Violation::UpdatedAfterDrop]
    );

    let ledger = HeldReply::at(1);
    let updates = Cell::new(0);
    let broken = reading_pending_as_appended(&ledger, change(), &updates);
    assert_eq!(
        violations(&abandon(broken, || updates.get())),
        [Violation::Finished, Violation::UpdatedAfterDrop]
    );
}

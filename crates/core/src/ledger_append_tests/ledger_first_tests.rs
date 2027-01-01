//! 台帳への追記が失敗したら DB を更新せず、失敗を返すことの試験（`AUDB-68` の (b)・`ORST-9`・`AUDB-28`）。
//! 判定の中の失効と 1 件ずつの追記（`AUDB-68` の (e)）の陰性対照もここに置く。
//!
//! 本番の [`write_ledger_first`] と削除・復旧の入口を通す。台帳と保存先は〔モック〕で、合格は充足や確定を
//! 示さない（`ACPT-7`・`CG-2`）。失敗の表示には種類の名前と件数だけを出す（`SECR-23`）。

use super::*;

/// 追記の記録は残すが、応答を失って `Unknown` を返す台帳。
#[derive(Default)]
struct LostReply(CountingLedger);

#[cfg(test)]
impl TombstoneLedger for LostReply {
    fn append_ledger_entry(
        &self,
        entry: &NewLedgerEntry,
    ) -> impl Future<Output = Result<LedgerReceipt, StoreError>> + Send {
        let appended = self.0.append_ledger_entry(entry);
        async move { appended.await.and(Err(StoreError::Unknown)) }
    }

    fn ledger_head(&self) -> impl Future<Output = Result<LedgerHead, StoreError>> + Send {
        self.0.ledger_head()
    }

    fn read_ledger_records_after(
        &self,
        _: Option<LedgerSeq>,
        _: NonZeroU32,
    ) -> impl Future<Output = Result<LedgerPage, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }
}

/// 1 回の書き込みの結果と、DB の更新の呼び出し回数。
struct Outcome {
    result: Result<(), LedgerWriteError<Infallible>>,
    updates: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Violation {
    /// 注入した追記の失敗が返っていない。
    Result,
    /// DB を更新した。
    Updates,
    /// 台帳の呼び出し回数が、失敗した件までの回数でない。
    Appends,
}

/// 追記が失敗した書き込みの判定。本番と陰性対照で共有する。
fn violations(outcome: &Outcome, appends: u32, failure: StoreError, at: u32) -> Vec<Violation> {
    [
        (
            outcome.result != Err(LedgerWriteError::Ledger(failure)),
            Violation::Result,
        ),
        (outcome.updates != 0, Violation::Updates),
        (appends != at, Violation::Appends),
    ]
    .into_iter()
    .filter_map(|(broken, violation)| broken.then_some(violation))
    .collect()
}

/// 本番の順序を通す。DB の更新は回数を数えるだけ。
fn run<L: TombstoneLedger>(ledger: &L, changes: Vec<LedgerChange>) -> Outcome {
    let write = LedgerWrite {
        ledger,
        application: &REGISTERED,
        at_ms: 5,
        writer: writer(),
    };
    let updates = Cell::new(0);
    let judge = ready(Ok(changes));
    let result = block_on(write_ledger_first(write, Some(operator()), judge, |_| {
        updates.set(updates.get() + 1);
        ready(Ok(()))
    }));
    Outcome {
        result,
        updates: updates.get(),
    }
}

fn state_transitions() -> [LedgerChange; 3] {
    [
        LedgerChange::principal_suspension(principal()),
        LedgerChange::principal_reactivation(principal()),
        LedgerChange::principal_deletion(principal()),
    ]
}

fn assert_nothing_written(change: &LedgerChange) {
    for failure in append_failures() {
        let ledger = CountingLedger::failing(failure);
        let outcome = run(&ledger, vec![change.clone()]);
        let found = violations(&outcome, ledger.calls(), failure, 1);
        assert_eq!(found, [], "{:?} {failure:?}", change.kind());
        assert!(ledger.entries().is_empty(), "{:?}", change.kind());
    }
}

/// 本人の状態の遷移（`AUDB-68` の (b)）を含む。「every change kind」は印（`AUDB-70`）を除く。
#[test]
fn audb68_every_change_kind_is_ledger_first() {
    for change in changes() {
        assert_nothing_written(&change);

        // 陽性対照: 追記が通れば DB の更新は 1 回で、回数の数え方は働いている。
        let ledger = CountingLedger::default();
        let outcome = run(&ledger, vec![change.clone()]);
        assert_eq!(outcome.result, Ok(()), "{:?}", change.kind());
        assert_eq!(
            (outcome.updates, ledger.calls()),
            (1, 1),
            "{:?}",
            change.kind()
        );
    }
}

#[test]
fn orst9_append_failure_at_any_position_leaves_the_db_untouched() {
    for failure in append_failures() {
        for at in 1..=3 {
            let ledger = CountingLedger {
                failure: Some(failure),
                failure_from: at,
                ..CountingLedger::default()
            };
            let changes = [3, 4, 5]
                .map(|n| LedgerChange::recovery_credential_removal(cid(n)))
                .to_vec();
            let outcome = run(&ledger, changes);
            let found = violations(&outcome, ledger.calls(), failure, at);
            assert_eq!(found, [], "{failure:?} at {at}");
            assert_eq!(ledger.entries().len() as u32, at - 1, "{failure:?} at {at}");
        }
    }
}

/// 書けたかは分からないので（`AUDB-28`）、DB は呼ばず、追記を繰り返さない。
#[test]
fn audb28_a_lost_append_reply_never_reaches_the_db() {
    let lost = StoreError::Unknown;
    for change in state_transitions() {
        let ledger = LostReply::default();
        let outcome = run(&ledger, vec![change.clone()]);
        let found = violations(&outcome, ledger.0.calls(), lost, 1);
        assert_eq!(found, [], "{:?}", change.kind());
        assert_eq!(ledger.0.entries().len(), 1, "{:?}", change.kind());
    }

    let ledger = LostReply::default();
    let world = World::new(&[3], SessionScope::Standard);
    let write = LedgerWrite {
        ledger: &ledger,
        application: &REGISTERED,
        at_ms: 5,
        writer: writer(),
    };
    let result = block_on(remove_credential_ledger_first(
        write,
        &world,
        &world,
        &world,
        ActingSessionCondition::new(holder(), 5),
        cid(3),
    ));
    assert_eq!(result, Err(LedgerWriteError::Ledger(lost)));
    let counts = (ledger.0.calls(), ledger.0.entries().len(), world.db_calls());
    assert_eq!(counts, (1, 1, 0), "removal");

    let ledger = LostReply::default();
    let world = World::new(&[3], SessionScope::RecoveryPasskeyRegistration);
    let write = LedgerWrite {
        ledger: &ledger,
        application: &REGISTERED,
        at_ms: 5,
        writer: writer(),
    };
    let code_id = RecoveryCodeId::new(vec![0]).unwrap();
    let code = NewRecoveryCode::new(code_id, SecretString::new("tst-code")).unwrap();
    let result = block_on(complete_recovery_ledger_first(
        write,
        &world,
        &world,
        &world,
        &holder(),
        NewCredential::new(principal(), cid(50)),
        vec![code],
    ));
    assert_eq!(result, Err(LedgerWriteError::Ledger(lost)));
    let counts = (ledger.0.calls(), ledger.0.entries().len(), world.db_calls());
    assert_eq!(counts, (1, 1, 0), "recovery");
}

/// 本番の順序を使わずに追記する（陰性対照の写し用）。
fn append_directly(ledger: &CountingLedger, change: LedgerChange) -> Result<(), StoreError> {
    let entry = NewLedgerEntry::new(change, operator(), 5, writer()).unwrap();
    block_on(ledger.append_ledger_entry(&entry)).map(|_| ())
}

/// 陰性対照: DB を先に更新する写し。順序は模さず、更新 1 回という結果だけを合成する。
fn db_first(ledger: &CountingLedger, change: LedgerChange) -> Outcome {
    let updates = 1;
    let result = append_directly(ledger, change).map_err(LedgerWriteError::Ledger);
    Outcome { result, updates }
}

/// 陰性対照: 追記の失敗を無視して DB を更新する写し。
fn ignoring_append_failure(ledger: &CountingLedger, change: LedgerChange) -> Outcome {
    let _ = append_directly(ledger, change);
    Outcome {
        result: Ok(()),
        updates: 1,
    }
}

/// 陰性対照: 失敗した追記を 1 回繰り返す写し。DB は更新せず、失敗を返す。
fn repeating_append(ledger: &CountingLedger, change: LedgerChange) -> Outcome {
    let result = append_directly(ledger, change.clone())
        .or_else(|_| append_directly(ledger, change))
        .map_err(LedgerWriteError::Ledger);
    Outcome { result, updates: 0 }
}

/// 陰性対照: `accepted` の失敗だけを追記済みとみなす写し。ほかの失敗は返し、DB を更新しない。
fn treating_as_appended(
    ledger: &CountingLedger,
    change: LedgerChange,
    accepted: StoreError,
) -> Outcome {
    match append_directly(ledger, change) {
        Err(e) if e != accepted => Outcome {
            result: Err(LedgerWriteError::Ledger(e)),
            updates: 0,
        },
        _ => Outcome {
            result: Ok(()),
            updates: 1,
        },
    }
}

/// 特定の拒否を追記済みと読む順序を、その拒否を流したときに落とす（`AUDB-6`）。
#[test]
fn orst9_a_rejection_read_as_appended_is_detected() {
    let rejections = append_failures()
        .into_iter()
        .filter(|f| matches!(f, StoreError::Rejected(_)));
    for accepted in rejections {
        for failure in append_failures() {
            let ledger = CountingLedger::failing(failure);
            let change = LedgerChange::principal_deletion(principal());
            let outcome = treating_as_appended(&ledger, change, accepted);
            let found = violations(&outcome, ledger.calls(), failure, 1);
            let want: &[Violation] = if failure == accepted {
                &[Violation::Result, Violation::Updates]
            } else {
                &[]
            };
            assert_eq!(found, want, "{accepted:?} {failure:?}");
        }
    }
}

/// 判定が壊れた順序を落とすことを見る（空振りの防止。`AUDB-6`）。
#[test]
fn orst9_broken_orders_are_detected() {
    type Broken = fn(&CountingLedger, LedgerChange) -> Outcome;
    let cases: [(Broken, &[Violation]); 3] = [
        (db_first, &[Violation::Updates]),
        (
            ignoring_append_failure,
            &[Violation::Result, Violation::Updates],
        ),
        (repeating_append, &[Violation::Appends]),
    ];
    for (broken, want) in cases {
        for failure in append_failures() {
            for change in state_transitions() {
                let ledger = CountingLedger::failing(failure);
                let outcome = broken(&ledger, change);
                let found = violations(&outcome, ledger.calls(), failure, 1);
                assert_eq!(found, want, "{failure:?}");
            }
        }
    }
}

/// 陰性対照: 削除の判定の中で失効の操作を呼んで結果を捨てる写し。
fn revoking_in_judge(
    ledger: &CountingLedger,
    world: &World,
    whole_principal: bool,
) -> Result<(), LedgerWriteError<EntranceRefusal>> {
    let judge = async {
        let kind = ChangeKind::Revocation;
        if whole_principal {
            let all = PrincipalSessionsRevocation::new(principal(), None, 5);
            let revocation = Recorded::new(all, kind);
            let _ = world
                .revoke_principal_sessions_with_notice(revocation)
                .await;
        } else {
            let one = SessionRevocation::new(holder().session().clone(), 5);
            let _ = world.revoke_session(Recorded::new(one, kind)).await;
        }
        Ok(vec![LedgerChange::credential_removal(cid(3))])
    };
    let actor = Some(LedgerActor::Principal(principal()));
    block_on(write_ledger_first(write(ledger), actor, judge, |_| {
        ready(Ok(()))
    }))
}

/// 判定の中の失効は、戻り値が正しくても DB の操作の件数で落ちる（`AUDB-68` の (b)・`AUDB-6`）。
#[test]
fn orst9_a_revocation_inside_the_judge_is_detected() {
    for failure in append_failures() {
        for whole_principal in [true, false] {
            let ledger = CountingLedger::failing(failure);
            let world = World::new(&[3], SessionScope::Standard);
            let result = revoking_in_judge(&ledger, &world, whole_principal);
            assert_eq!(result, Err(LedgerWriteError::Ledger(failure)));
            assert!(!left_db_untouched(&ledger, &world), "{failure:?}");
            assert_eq!(world.db_calls(), 1, "{failure:?}");
        }
    }
}

/// 陰性対照: 複数件の変更を 1 件ずつ組み立てて追記する写し。
fn appending_one_by_one(
    ledger: &CountingLedger,
    actor: &LedgerActor,
    changes: Vec<LedgerChange>,
) -> BatchOutcome {
    let updates = Cell::new(0);
    let mut result = Ok(());
    for change in changes {
        let judge = ready(Ok::<_, ()>(vec![change]));
        let actor = Some(actor.clone());
        result = block_on(write_ledger_first(write(ledger), actor, judge, |_| {
            updates.set(updates.get() + 1);
            ready(Ok(()))
        }));
        if result.is_err() {
            break;
        }
    }
    (result, ledger.calls(), updates.get())
}

/// 後ろだけが拒否の並びで、手前の記録が台帳に残る形を落とす（`AUDB-68` の (e)・`AUDB-6`）。
#[test]
fn audb68_appending_one_by_one_is_detected() {
    let ledger = CountingLedger::default();
    let changes = vec![
        LedgerChange::automatic_mark(),
        LedgerChange::principal_suspension(principal()),
    ];
    let outcome = appending_one_by_one(&ledger, &LedgerActor::AutomaticMark, changes);
    assert!(!appended_none(&outcome), "{outcome:?}");
    let refused = StoreError::Rejected(Rejection::ActorNotAccepted);
    assert_eq!(outcome, (Err(LedgerWriteError::Ledger(refused)), 1, 1));
    assert_eq!(ledger.entries().len(), 1);
}

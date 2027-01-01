//! 追記の前と追記の戻りの台帳の ID の照合の試験（`AUDB-68`・#8234）。
//!
//! 台帳と保存先は〔モック〕で、合格は充足や確定を示さない（`ACPT-7`・`CG-2`）。DB の側の照合は契約テストで見る。

use super::*;

const OTHER: LedgerId = LedgerId::new([8; 16]);

/// 追記の前に拒む 4 通りと、返る値。
fn refusals() -> [(CountingLedger, Marks, StoreError); 4] {
    let marks = |registered| Marks {
        registered: Some(registered),
        ..Marks::default()
    };
    let head = |head| CountingLedger {
        head: Some(head),
        ..CountingLedger::default()
    };
    [
        (
            CountingLedger::default(),
            marks(Ok(None)),
            StoreError::Rejected(Rejection::UnregisteredLedger),
        ),
        (
            head(Ok(OTHER)),
            Marks::default(),
            StoreError::Rejected(Rejection::DifferentLedger),
        ),
        (
            CountingLedger::default(),
            marks(Err(StoreError::Retryable)),
            StoreError::Retryable,
        ),
        (
            head(Err(StoreError::Unknown)),
            Marks::default(),
            StoreError::Unknown,
        ),
    ]
}

fn write_to<'a>(
    ledger: &'a CountingLedger,
    application: &'a Marks,
) -> LedgerWrite<'a, CountingLedger, Marks> {
    LedgerWrite {
        ledger,
        application,
        at_ms: 5,
        writer: writer(),
    }
}

fn remove_with(
    ledger: &CountingLedger,
    application: &Marks,
    world: &World,
) -> Result<(), LedgerWriteError<EntranceRefusal>> {
    let write = write_to(ledger, application);
    block_on(remove_credential_ledger_first(
        write,
        world,
        world,
        world,
        ActingSessionCondition::new(holder(), 5),
        cid(3),
    ))
}

fn recover_to(
    ledger: &CountingLedger,
    application: &Marks,
    world: &World,
) -> Result<(), LedgerWriteError<EntranceRefusal>> {
    let code_id = RecoveryCodeId::new(vec![0]).unwrap();
    let code = NewRecoveryCode::new(code_id, runtime_secret()).unwrap();
    block_on(complete_recovery_ledger_first(
        write_to(ledger, application),
        world,
        world,
        world,
        &holder(),
        NewCredential::new(principal(), cid(50)),
        vec![code],
    ))
}

#[test]
fn audb68_a_wrong_unregistered_or_unreadable_ledger_gets_no_record() {
    for (ledger, marks, want) in refusals() {
        let world = World::new(&[3], SessionScope::Standard);
        let got = remove_with(&ledger, &marks, &world);
        assert_eq!(got, Err(LedgerWriteError::Ledger(want)), "removal");
        assert_eq!((ledger.calls(), world.db_calls()), (0, 0), "removal");

        let world = World::new(&[3], SessionScope::RecoveryPasskeyRegistration);
        let got = recover_to(&ledger, &marks, &world);
        assert_eq!(got, Err(LedgerWriteError::Ledger(want)), "recovery");
        assert_eq!((ledger.calls(), world.db_calls()), (0, 0), "recovery");

        let got = block_on(append_automatic_mark(write_to(&ledger, &marks)));
        assert_eq!(got, Err(LedgerWriteError::Ledger(want)), "mark");
        assert_eq!(ledger.calls(), 0, "mark");
        assert!(marks.applied.lock().unwrap().is_empty(), "mark");
    }
}

// 控えを使わず、操作のたびに両方を読む。
#[test]
fn audb68_the_ledger_id_is_read_for_every_write() {
    let (ledger, marks) = (CountingLedger::default(), Marks::default());
    for n in 1..=3 {
        block_on(append_automatic_mark(write_to(&ledger, &marks))).expect("mark");
        let read = (
            *ledger.heads.lock().unwrap(),
            *marks.lookups.lock().unwrap(),
        );
        assert_eq!(read, (n, n));
    }
}

// 確かめた後に台帳が入れ替わると、戻りの ID で止める。書けた 1 件は残り、後ろは追記せず DB も呼ばない。
#[test]
fn audb68_a_receipt_of_another_ledger_stops_before_the_db() {
    let different = LedgerWriteError::Ledger(StoreError::Rejected(Rejection::DifferentLedger));
    let ledger = CountingLedger {
        receipts: vec![TEST_LEDGER, OTHER],
        ..CountingLedger::default()
    };
    let world = World::new(&[3, 4, 5], SessionScope::RecoveryPasskeyRegistration);
    let got = recover_to(&ledger, &Marks::default(), &world);
    assert_eq!(got, Err(different));
    assert_eq!((ledger.calls(), world.db_calls()), (2, 0));

    let ledger = CountingLedger {
        receipts: vec![OTHER],
        ..CountingLedger::default()
    };
    let marks = Marks::default();
    let got = block_on(append_automatic_mark(write_to(&ledger, &marks)));
    assert_eq!(
        got,
        Err(LedgerWriteError::Ledger(StoreError::Rejected(
            Rejection::DifferentLedger
        )))
    );
    assert!(marks.applied.lock().unwrap().is_empty());
}

// 記録が 0 件の復旧の完了は、台帳も登録した ID も読まない。
#[test]
fn audb68_recovery_without_records_does_not_read_the_ledger_id() {
    let ledger = CountingLedger {
        head: Some(Err(StoreError::Unknown)),
        ..CountingLedger::default()
    };
    let marks = Marks {
        registered: Some(Err(StoreError::Unknown)),
        ..Marks::default()
    };
    let world = World::new(&[], SessionScope::RecoveryPasskeyRegistration);
    assert_eq!(recover_to(&ledger, &marks, &world), Ok(()));
    let read = (
        *ledger.heads.lock().unwrap(),
        *marks.lookups.lock().unwrap(),
    );
    assert_eq!((read, ledger.calls()), ((0, 0), 0));
    assert_eq!(world.db_calls(), 1);
}

#[test]
fn audb70_a_refused_mark_is_returned_with_its_kind() {
    for (refusal, want) in [
        (
            LedgerApplyError::DifferentLedger,
            StoreError::Rejected(Rejection::DifferentLedger),
        ),
        (
            LedgerApplyError::UnregisteredLedger,
            StoreError::Rejected(Rejection::UnregisteredLedger),
        ),
    ] {
        let marks = Marks {
            refusal: Some(refusal),
            ..Marks::default()
        };
        let ledger = CountingLedger::default();
        let got = block_on(append_automatic_mark(write_to(&ledger, &marks)));
        assert_eq!(got, Err(LedgerWriteError::Update(want)));
    }
}

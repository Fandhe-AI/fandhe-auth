//! TASK-621 2/6: 復旧の開始と完了の型・trait の形が crate の外から使える（AUDB-54）。
//!
//! 〔モック〕。契約の形の確認だけで、AUDB-54 の充足の根拠にならない。参照実装は adapter-pg、PG 試験は `recovery_flow_pg`。

use fandhe_auth_core::db_contract::{
    ChangeKind, CredentialId, NewCredential, NewRecoveryCode, PresentedRecoveryCode, PrincipalId,
    Recorded, RecoveryCodeId, RecoveryCompletion, RecoveryFlowStore, RecoveryStart, SessionId,
    StoreError,
};
use fandhe_auth_secret::SecretString;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicUsize, Ordering};

/// 試験用の値を実行時に作る（SECR-23・SECR-26・SECR-27: 固定の値をコミットしない）。
///
/// 十分性の根拠: 値は試験の入れ物の中身だけに使い、本番の鍵・署名・MAC には使わない（DPOL-4・DPOL-47 の自作暗号に当たらない）。
/// 要るのは実行ごと・呼び出しごとに異なることだけで、予測困難性は要らない。重複識別部の確認は識別部（`RecoveryCodeId`）で行い、秘密部の値に依存しない。
fn fresh_value() -> String {
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let mut h = RandomState::new().build_hasher();
    h.write_usize(SEQ.fetch_add(1, Ordering::SeqCst));
    format!("{:016x}", h.finish())
}

fn principal() -> PrincipalId {
    PrincipalId::new(vec![1; 16]).expect("principal")
}

fn code(tag: u8) -> NewRecoveryCode {
    NewRecoveryCode::new(
        RecoveryCodeId::new(vec![tag]).expect("id"),
        SecretString::new(fresh_value()),
    )
    .expect("code")
}

fn presented() -> PresentedRecoveryCode {
    PresentedRecoveryCode::new(
        principal(),
        RecoveryCodeId::new(vec![9]).expect("id"),
        SecretString::new(fresh_value()),
    )
    .expect("presented")
}

fn credential() -> NewCredential {
    NewCredential::new(principal(), CredentialId::new(vec![7; 8]).expect("cid"))
}

fn session() -> SessionId {
    SessionId::new(fresh_value()).expect("session")
}

#[test]
fn start_requires_expiry_after_now() {
    assert!(RecoveryStart::new(presented(), session(), 100, 100).is_none());
    assert!(RecoveryStart::new(presented(), session(), 99, 100).is_none());
    let s = RecoveryStart::new(presented(), session(), 101, 100).expect("valid");
    assert_eq!((s.expires_at_ms(), s.at_ms()), (101, 100));
}

#[test]
fn completion_requires_distinct_nonempty_codes() {
    assert!(RecoveryCompletion::new(session(), credential(), vec![], 1).is_none());
    assert!(RecoveryCompletion::new(session(), credential(), vec![code(1), code(1)], 1).is_none());
    let c =
        RecoveryCompletion::new(session(), credential(), vec![code(1), code(2)], 5).expect("valid");
    assert_eq!(c.codes().len(), 2);
    assert_eq!(c.at_ms(), 5);
    assert_eq!(c.credential().principal().as_bytes(), &[1; 16]);
}

#[test]
fn debug_prints_fixed_strings_only() {
    let s = RecoveryStart::new(presented(), session(), 101, 100).expect("valid");
    assert_eq!(format!("{s:?}"), "RecoveryStart(<redacted>)");
    let c = RecoveryCompletion::new(session(), credential(), vec![code(1)], 1).expect("valid");
    assert_eq!(format!("{c:?}"), "RecoveryCompletion(<redacted>)");
}

struct Unit;
impl RecoveryFlowStore for Unit {
    fn start_recovery(
        &self,
        start: Recorded<RecoveryStart>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        let (s, recs) = start.into_parts();
        let ok = s.at_ms() == 100 && recs.len() == 2;
        std::future::ready(if ok { Ok(()) } else { Err(StoreError::Unknown) })
    }
    fn complete_recovery(
        &self,
        _completion: Recorded<RecoveryCompletion>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

#[test]
fn trait_is_implementable_and_callable_from_outside() {
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};
    let start = RecoveryStart::new(presented(), session(), 101, 100).expect("valid");
    let rec = Recorded::new(start, ChangeKind::Revocation).with_kind(ChangeKind::Issuance);
    let mut f = pin!(Unit.start_recovery(rec));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(f.as_mut().poll(&mut cx), Poll::Ready(Ok(()))));
}

/// 復旧の記録は、狭義の昇順・重複なし・新しい passkey を含まない・人の actor のものだけ（`ORST-16`）。
#[test]
fn orst16_completion_accepts_only_well_formed_ledger_records() {
    use fandhe_auth_core::db_contract::{
        LedgerActor, LedgerChange, LedgerId, LedgerRecord, LedgerSeq,
    };
    let id = |n| CredentialId::new(vec![n]).expect("cid");
    let record = |seq, change| {
        let actor = Some(LedgerActor::Principal(principal()));
        let seq = LedgerSeq::new(seq).expect("seq");
        LedgerRecord::new(LedgerId::new([1; 16]), seq, change, actor, 5, None)
    };
    let removal = |seq, n| record(seq, LedgerChange::recovery_credential_removal(id(n)));
    let base =
        || RecoveryCompletion::new(session(), credential(), vec![code(1)], 5).expect("completion");
    assert!(base().ledger_records().is_none());
    let empty = base().with_ledger_records(Vec::new()).expect("empty");
    assert_eq!(empty.ledger_records(), Some(&[][..]));
    let two = vec![removal(1, 2), removal(3, 4)];
    let with = base().with_ledger_records(two.clone()).expect("two");
    assert_eq!(with.ledger_records(), Some(&two[..]));
    let new_passkey =
        LedgerChange::recovery_credential_removal(credential().credential_id().clone());
    let without_actor = LedgerRecord::new(
        LedgerId::new([1; 16]),
        LedgerSeq::new(1).expect("seq"),
        LedgerChange::recovery_credential_removal(id(2)),
        None,
        5,
        None,
    );
    let refused = [
        vec![removal(2, 2), removal(1, 4)],
        vec![removal(1, 2), removal(1, 4)],
        vec![removal(1, 2), removal(2, 2)],
        vec![record(1, new_passkey)],
        vec![record(1, LedgerChange::credential_removal(id(2)))],
        vec![record(1, LedgerChange::principal_deletion(principal()))],
        vec![without_actor],
        vec![LedgerRecord::new(
            LedgerId::new([1; 16]),
            LedgerSeq::new(1).expect("seq"),
            LedgerChange::automatic_mark(),
            Some(LedgerActor::AutomaticMark),
            5,
            None,
        )],
        // 台帳の ID が混ざる組（#8234）。
        vec![removal(1, 2), {
            let change = LedgerChange::recovery_credential_removal(id(4));
            let actor = Some(LedgerActor::Principal(principal()));
            let seq = LedgerSeq::new(3).expect("seq");
            LedgerRecord::new(LedgerId::new([2; 16]), seq, change, actor, 5, None)
        }],
    ];
    for records in refused {
        assert!(base().with_ledger_records(records).is_none());
    }
}

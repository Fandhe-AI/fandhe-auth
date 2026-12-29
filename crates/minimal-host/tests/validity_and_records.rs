//! セッションの有効性の条件（`AUDB-11`・`AUDB-48`）と、復旧コードの失効・再発行の記録（`AUDB-49`・`HOST-11`）の試験。
//!
//! 同じプロセスのロックで守るメモリ実装の〔仮想〕の試験で、確定に数えない（`ACPT-7`）。

#[allow(dead_code)]
mod support;

use fandhe_auth_core::db_contract::*;
use fandhe_auth_minimal_host::{
    IssuedCounts, MemoryStore, RecordCounts, RefreshReuseEffects, ReissueInjection,
};
use support::*;

/// コードの期限より手前で切れるセッションの期限。
const SESSION_END: i64 = EXP - 10;

fn code_with_session(store: &MemoryStore, code: &str) -> SessionId {
    let session = SessionId::new(format!("s{code}")).unwrap();
    run(store.seed_session_with_expiry(&session, 0, 0, SESSION_END)).unwrap();
    let grant = auth_code_grant();
    let value = NewAuthCode::new(code_value(code), grant, session, EXP);
    run(store.issue_auth_code(&value)).unwrap();
    SessionId::new(format!("s{code}")).unwrap()
}

fn assert_nothing_issued(store: &MemoryStore, code: &str) {
    let value = code_value(code);
    assert_eq!(
        run(store.count_issued(&value)),
        Ok(IssuedCounts {
            stored: 0,
            live_refresh: 0,
            live_access_jti: 0
        })
    );
    assert_eq!(run(store.count_records(&value)), Ok(records(0, 0)));
}

fn records(issuance: usize, revocation: usize) -> RecordCounts {
    RecordCounts {
        issuance,
        revocation,
    }
}

#[test]
fn audb_11_expired_session_leaves_the_code_unused() {
    let store = MemoryStore::new();
    let code = plain();
    code_with_session(&store, &code);
    for now in [SESSION_END, SESSION_END + 1] {
        assert_eq!(
            exchange(&store, &code, 1, now).map(|_| ()),
            rejected(Rejection::Expired)
        );
        assert_nothing_issued(&store, &code);
    }
    exchange(&store, &code, 1, SESSION_END - 1).expect("still unused");
}

#[test]
fn audb_11_revoked_session_refuses_the_exchange() {
    let store = MemoryStore::new();
    let code = plain();
    let session = code_with_session(&store, &code);
    run(store.seed_revoke_session(&session)).unwrap();
    assert_eq!(
        exchange(&store, &code, 1, NOW).map(|_| ()),
        rejected(Rejection::Expired)
    );
    assert_nothing_issued(&store, &code);
}

#[test]
fn audb_48_rotation_requires_a_valid_owner() {
    for (owner_end, revoked) in [(NOW, false), (NOW - 1, false), (FAR, true)] {
        let store = MemoryStore::new();
        let (first, next) = (plain(), plain());
        run(store.seed_refresh_with_owner(&new_refresh(&first), &client(), owner_end, revoked))
            .unwrap();
        assert_eq!(
            run(store.rotate_refresh(rotation(&first, &next, NOW))),
            rejected(Rejection::Expired)
        );
        let jtis = [refresh_jti(&first), refresh_jti(&next)];
        // 旧いものは未消費のまま、新しいものと失効の記録は 0 件。
        assert_eq!(
            run(store.count_refresh_effects(&jtis, NOW)),
            Ok(RefreshReuseEffects {
                stored: 1,
                active: 1,
                revoked_records: 0,
                issued_records: 0,
                notices: 0
            })
        );
    }
}

#[test]
fn audb_49_recovery_code_changes_are_recorded_in_the_same_unit() {
    use ReissueInjection as P;
    let store = MemoryStore::new();
    let count = || run(store.count_recovery_records(&principal(1))).unwrap();
    let revoke = || {
        let change = RecoveryCodeRevocation::new(principal(1), NOW);
        run(store.revoke_unused_recovery_codes(Recorded::new(change, ChangeKind::Revocation)))
    };
    // 対象が 0 件の失効は記録を足さない。
    revoke().unwrap();
    assert_eq!(count(), records(0, 0));
    run(store.reissue_recovery_codes(reissue(&store, 1, &[(1, &plain())]))).unwrap();
    assert_eq!(count(), records(1, 1));
    for at in [P::AfterRevoke, P::AfterStore, P::BeforeCommit] {
        assert_eq!(
            run(store.reissue_recovery_codes_interrupted(reissue(&store, 1, &[(2, &plain())]), at)),
            Err(StoreError::Unknown),
            "{at:?}"
        );
        assert_eq!(count(), records(1, 1), "{at:?}");
    }
    revoke().unwrap();
    assert_eq!(count(), records(1, 2));
    revoke().unwrap();
    assert_eq!(count(), records(1, 2));
}

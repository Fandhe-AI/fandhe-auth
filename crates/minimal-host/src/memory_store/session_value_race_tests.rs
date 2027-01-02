//! 値の入れ替えの「確認」と「書き込み」の間に別の操作が割り込む形を、実スレッドで試す（`SESS-16`・`AUDB-2`・`HOST-25`）。
//!
//! 割り込みは確率的に起きるので、合格は原子性の証明ではない。同じプロセスの中だけを見る。回数は試験の値。

use std::sync::Barrier;
use std::thread;

use fandhe_auth_core::db_contract::{
    ChangeKind, PrincipalId, PrincipalSessionsRevocation, Recorded, Rejection, RevocationStore,
    SessionStore, StoreError,
};

use super::MemoryStore;
use super::contract_session_value_tests::{AT, login, plain, presented, renewal};
use super::contract_tests::block_on;

const TRIALS: usize = 100;
/// 認証と失効の確認の時刻。
const LATER: i64 = AT + 200;

fn renew(store: &MemoryStore, old: &str, new: &str, at_ms: i64) -> Result<(), StoreError> {
    block_on(store.renew_session_value(
        &presented(old),
        Recorded::new(renewal(new, at_ms), ChangeKind::Reauthentication),
    ))
}

fn authenticates(store: &MemoryStore, value: &str) -> bool {
    block_on(store.authenticate_session(&presented(value), LATER))
        .expect("authenticate")
        .is_some()
}

#[test]
fn sess_16_threads_renew_one_old_value_once() {
    const THREADS: usize = 64;
    for _ in 0..TRIALS {
        let store = MemoryStore::new();
        let (old, _) = login(&store);
        let values: Vec<String> = (0..THREADS).map(|_| plain()).collect();
        let times: Vec<i64> = (AT + 1..).take(THREADS).collect();
        let barrier = Barrier::new(THREADS);
        let results: Vec<_> = thread::scope(|scope| {
            let handles: Vec<_> = values
                .iter()
                .zip(&times)
                .map(|(new, &at_ms)| {
                    let (store, old, barrier) = (&store, &old, &barrier);
                    scope.spawn(move || {
                        barrier.wait();
                        renew(store, old, new, at_ms)
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().expect("renewal thread"))
                .collect()
        });
        let winners: Vec<usize> = (0..THREADS).filter(|&i| results[i].is_ok()).collect();
        assert_eq!(winners.len(), 1, "exactly one renewal succeeds");
        assert!(
            results
                .iter()
                .filter_map(|r| r.as_ref().err())
                .all(|e| *e == StoreError::Rejected(Rejection::Expired)),
            "the others are rejected as expired"
        );
        let winner = winners[0];
        let rows: Vec<Option<i64>> = store
            .lock()
            .expect("state")
            .sessions
            .values()
            .map(|row| row.auth_time_ms)
            .collect();
        assert_eq!(
            rows,
            [Some(times[winner])],
            "one row, the winner's auth_time"
        );
        assert!(authenticates(&store, &values[winner]));
        assert!(!authenticates(&store, &old), "the old value is dead");
        assert!(
            (0..THREADS)
                .filter(|&i| i != winner)
                .all(|i| !authenticates(&store, &values[i])),
            "only the winner authenticates"
        );
    }
}

#[test]
fn audb_2_renewal_does_not_revive_a_revoked_session() {
    const RENEWERS: usize = 8;
    for _ in 0..TRIALS {
        let store = MemoryStore::new();
        let (old, _) = login(&store);
        let values: Vec<String> = (0..RENEWERS).map(|_| plain()).collect();
        let barrier = Barrier::new(RENEWERS + 1);
        let (renewed, revoked) = thread::scope(|scope| {
            let handles: Vec<_> = values
                .iter()
                .map(|new| {
                    let (store, old, barrier) = (&store, &old, &barrier);
                    scope.spawn(move || {
                        barrier.wait();
                        renew(store, old, new, AT + 1)
                    })
                })
                .collect();
            let revocation = scope.spawn(|| {
                barrier.wait();
                let principal = PrincipalId::new(vec![1]).expect("principal");
                block_on(store.revoke_principal_sessions_with_notice(Recorded::new(
                    PrincipalSessionsRevocation::new(principal, None, AT + 2),
                    ChangeKind::Revocation,
                )))
            });
            let renewed = handles
                .into_iter()
                .filter_map(|h| h.join().expect("renewal thread").ok())
                .count();
            (renewed, revocation.join().expect("revocation thread"))
        });
        assert_eq!(revoked, Ok(()));
        assert!(renewed <= 1, "at most one renewal succeeds");
        let live = store
            .lock()
            .expect("state")
            .sessions
            .values()
            .filter(|row| row.revoked_at_ms.is_none())
            .count();
        assert_eq!(live, 0, "a revoked session came back");
        let reauthentications = store
            .lock()
            .expect("state")
            .changes
            .iter()
            .filter(|c| c.kind == ChangeKind::Reauthentication)
            .count();
        assert_eq!(
            reauthentications, renewed,
            "a successful renewal lost its record"
        );
        assert!(
            values
                .iter()
                .chain([&old])
                .all(|v| !authenticates(&store, v)),
            "no value authenticates after the revocation"
        );
    }
}

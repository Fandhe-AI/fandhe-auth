//! 種類違いと別の本人の数え上げ（TASK-190 8/8。`PKEY-14`・`PKEY-10`・`PKEY-11`・`AUDB-16`・`AUDB-28`・SECR-23）。
//! store は〔モック〕で、契約の充足の根拠にせず、`PKEY-14` の確定の範囲も広げない。
//! 内部の拒否理由だけを数え、login/finish 以外の外へのコード・状態コードは主張しない（`D-2026-12-19-2`）。
//! login/finish の 3 組は `login_count_tests` にもある。

use super::consume_count_tests::CountStore;
use super::consume_tests::{block_on, pid};
use super::finish::{
    FinishExpectation, FinishStateError, FinishStateRejection, consume_finish_state,
};
use super::login::{LoginStateError, consume_login_state};
use super::login_count_tests::issue_kind;
use super::{ChallengeKind, StateBinding, StateId};
use crate::db_contract::PrincipalId;
use crate::uniform_failure::LoginFailureReason;

const ISSUE_AT: i64 = 1_000;
const N: usize = 100;
const KINDS: [ChallengeKind; 4] = [
    ChallengeKind::Register,
    ChallengeKind::Login,
    ChallengeKind::Reauth,
    ChallengeKind::AddPasskey,
];

/// 種類に対応する state の束縛（本人を持つ種類は `p`）。
fn binding(k: ChallengeKind, p: &PrincipalId) -> StateBinding {
    match k {
        ChallengeKind::Register => StateBinding::Register,
        ChallengeKind::Login => StateBinding::Login,
        ChallengeKind::Reauth => StateBinding::Reauth(p.clone()),
        ChallengeKind::AddPasskey => StateBinding::AddPasskey(p.clone()),
    }
}

/// 入口の結果を理由別に数えた件数。
#[derive(Default, Debug, PartialEq, Eq)]
struct FinishTally {
    accepted: usize,
    kind_mismatch: usize,
    principal_mismatch: usize,
    invalid_state: usize,
    other_reason: usize,
    store: usize,
    internal: usize,
}

/// finish の入口 `k` に `id` を送って数える。`p` は呼び出し側の本人。
fn send(
    t: &mut FinishTally,
    store: &CountStore,
    k: ChallengeKind,
    p: &PrincipalId,
    id: &StateId,
    now: i64,
) {
    let r = match k {
        ChallengeKind::Login => match block_on(consume_login_state(store, id.expose(), now)) {
            Ok(_) => return t.accepted += 1,
            Err(LoginStateError::Rejected(LoginFailureReason::StateKindMismatch)) => {
                return t.kind_mismatch += 1;
            }
            Err(LoginStateError::Rejected(LoginFailureReason::CeremonyStateInvalid)) => {
                return t.invalid_state += 1;
            }
            Err(LoginStateError::Rejected(_)) => return t.other_reason += 1,
            Err(LoginStateError::Store(_)) => return t.store += 1,
            Err(LoginStateError::Internal) => return t.internal += 1,
        },
        ChallengeKind::Register => {
            consume_finish_state(store, id.expose(), FinishExpectation::Register, now)
        }
        ChallengeKind::Reauth => {
            consume_finish_state(store, id.expose(), FinishExpectation::Reauth(p), now)
        }
        ChallengeKind::AddPasskey => {
            consume_finish_state(store, id.expose(), FinishExpectation::AddPasskey(p), now)
        }
    };
    match block_on(r) {
        Ok(_) => t.accepted += 1,
        Err(FinishStateError::Rejected(FinishStateRejection::KindMismatch)) => {
            t.kind_mismatch += 1;
        }
        Err(FinishStateError::Rejected(FinishStateRejection::PrincipalMismatch)) => {
            t.principal_mismatch += 1;
        }
        Err(FinishStateError::Rejected(FinishStateRejection::InvalidState)) => {
            t.invalid_state += 1;
        }
        Err(FinishStateError::Store(_)) => t.store += 1,
        Err(FinishStateError::Internal) => t.internal += 1,
    }
}

/// 本人の違いが意味を持つのは本人を持つ種類だけ。
const PRINCIPAL_KINDS: [ChallengeKind; 2] = [ChallengeKind::Reauth, ChallengeKind::AddPasskey];

/// `pid()` と必ず違う、添字ごとに異なる本人。
fn other_principal(i: usize) -> PrincipalId {
    let mut v = vec![0xEE];
    v.extend_from_slice(&u32::try_from(i).unwrap().to_be_bytes());
    PrincipalId::new(v).unwrap()
}

#[test]
fn pkey14_all_kind_mismatch_pairs_100_each() {
    let p = pid();
    let (mut pairs, mut accepted, mut mismatch) = (0, 0, 0);
    let mut seed = 100u64;
    for state_kind in KINDS {
        for finish_kind in KINDS {
            if state_kind == finish_kind {
                continue;
            }
            seed += 1;
            let store = CountStore::new(true);
            let ids = issue_kind(&store, seed, &binding(state_kind, &p), N);
            let mut t = FinishTally::default();
            for id in &ids {
                send(&mut t, &store, finish_kind, &p, id, ISSUE_AT + 1);
            }
            assert_eq!(
                t,
                FinishTally {
                    kind_mismatch: N,
                    ..FinishTally::default()
                }
            );
            // 各件 1 回の消費で、再試行しない（AUDB-28）。
            assert_eq!(store.calls(), N);
            pairs += 1;
            accepted += t.accepted;
            mismatch += t.kind_mismatch;
        }
    }
    assert_eq!((pairs, accepted, mismatch), (12, 0, 12 * N));
}

#[test]
fn pkey14_other_principal_100_each() {
    let p = pid();
    let mut accepted = 0;
    for (seed, k) in (200u64..).zip(PRINCIPAL_KINDS) {
        let store = CountStore::new(true);
        let ids = issue_kind(&store, seed, &binding(k, &p), N);
        let mut t = FinishTally::default();
        for (i, id) in ids.iter().enumerate() {
            send(&mut t, &store, k, &other_principal(i), id, ISSUE_AT + 1);
        }
        assert_eq!(
            t,
            FinishTally {
                principal_mismatch: N,
                ..FinishTally::default()
            }
        );
        assert_eq!(store.calls(), N);
        accepted += t.accepted;
    }
    assert_eq!(accepted, 0);
}

#[test]
fn pkey10_principal_mismatch_resend_is_invalid_state_100_each() {
    let p = pid();
    for (seed, k) in (300u64..).zip(PRINCIPAL_KINDS) {
        let store = CountStore::new(true);
        let ids = issue_kind(&store, seed, &binding(k, &p), N);
        let mut first = FinishTally::default();
        for (i, id) in ids.iter().enumerate() {
            send(&mut first, &store, k, &other_principal(i), id, ISSUE_AT + 1);
        }
        assert_eq!(first.principal_mismatch, N);
        // 拒否でも消費済みで、正しい本人で再送しても受理されない。
        let mut t = FinishTally::default();
        for id in &ids {
            send(&mut t, &store, k, &p, id, ISSUE_AT + 2);
        }
        assert_eq!(
            t,
            FinishTally {
                invalid_state: N,
                ..FinishTally::default()
            }
        );
    }
}

#[test]
fn pkey14_matching_kind_and_principal_positive_control_10() {
    let p = pid();
    for (seed, k) in (400u64..).zip(KINDS) {
        let store = CountStore::new(true);
        let ids = issue_kind(&store, seed, &binding(k, &p), 10);
        let mut t = FinishTally::default();
        for id in &ids {
            send(&mut t, &store, k, &p, id, ISSUE_AT + 1);
        }
        assert_eq!(
            t,
            FinishTally {
                accepted: 10,
                ..FinishTally::default()
            }
        );
    }
}

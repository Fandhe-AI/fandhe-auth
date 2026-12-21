//! login/finish に種類の違う state を送る数え上げ（TASK-190 追記 2/2。`PKEY-14`・`PKEY-10`・`PKEY-36`・`AUDB-16`・`AUDB-28`・SECR-23）。
//! store は〔モック〕で、契約の充足の根拠にせず、`PKEY-14` の確定の範囲も広げない。
//! 外へのコードの名前・状態コードは主張せず、外への形は `UniformFailure` が 1 種類であることだけを見る（`D-2026-12-11-1` の (5)(a)）。
//! 本人の照合とほかの finish の組は `finish_count_tests` で扱う。

use std::collections::HashSet;

use super::consume_count_tests::CountStore;
use super::consume_tests::{block_on, pid, random_text};
use super::issue::issue_state;
use super::login::{LoginStateError, consume_login_state};
use super::payload::DecodedState;
use super::{ChallengeKind, StateBinding, StateId};
use crate::ports::fixed::FixedRng;
use crate::uniform_failure::{LoginFailureReason, UniformFailure};
use fandhe_auth_secret::SecretString;

const ISSUE_AT: i64 = 1_000;
const TTL: i64 = 300_000;
const N: usize = 100;

/// 登録・再認証・追加登録の 3 種類（login/finish が受理してはならない種類）。
fn other_kinds() -> [StateBinding; 3] {
    [
        StateBinding::Register,
        StateBinding::Reauth(pid()),
        StateBinding::AddPasskey(pid()),
    ]
}

/// 1 つの rng から異なる ID の state を `n` 件、指定の種類で発行する（衝突すれば store が拒否して落ちる）。
pub(super) fn issue_kind(
    store: &CountStore,
    seed: u64,
    b: &StateBinding,
    n: usize,
) -> Vec<StateId> {
    let rng = FixedRng::new(seed);
    (0..n)
        .map(|_| {
            block_on(issue_state(
                store,
                &rng,
                b,
                &SecretString::new(random_text("body")),
                ISSUE_AT,
                TTL,
            ))
            .unwrap()
        })
        .collect()
}

/// 受理と拒否の理由別の件数。
#[derive(Default, Debug, PartialEq, Eq)]
struct LoginTally {
    accepted: usize,
    kind_mismatch: usize,
    ceremony_state_invalid: usize,
    other_reason: usize,
    store: usize,
    internal: usize,
}

impl LoginTally {
    fn add(&mut self, r: Result<DecodedState, LoginStateError>) {
        match r {
            Ok(d) => {
                assert_eq!(d.binding().kind(), ChallengeKind::Login);
                self.accepted += 1;
            }
            Err(LoginStateError::Rejected(LoginFailureReason::StateKindMismatch)) => {
                self.kind_mismatch += 1;
            }
            Err(LoginStateError::Rejected(LoginFailureReason::CeremonyStateInvalid)) => {
                self.ceremony_state_invalid += 1;
            }
            Err(LoginStateError::Rejected(_)) => self.other_reason += 1,
            Err(LoginStateError::Store(_)) => self.store += 1,
            Err(LoginStateError::Internal) => self.internal += 1,
        }
    }
}

fn send(store: &CountStore, ids: &[StateId], now: i64) -> (LoginTally, Vec<LoginFailureReason>) {
    let mut t = LoginTally::default();
    let mut reasons = Vec::new();
    for id in ids {
        let r = block_on(consume_login_state(store, id.expose(), now));
        if let Err(LoginStateError::Rejected(x)) = &r {
            reasons.push(*x);
        }
        t.add(r);
    }
    (t, reasons)
}

#[test]
fn pkey14_login_finish_rejects_other_kinds_100_each() {
    let mut accepted = 0;
    let mut mismatch = 0;
    for (seed, b) in (31u64..).zip(other_kinds()) {
        let store = CountStore::new(true);
        let ids = issue_kind(&store, seed, &b, N);
        let (t, _) = send(&store, &ids, ISSUE_AT + 1);
        assert_eq!(
            t,
            LoginTally {
                kind_mismatch: N,
                ..LoginTally::default()
            }
        );
        // 各件 1 回の消費で、再試行しない（AUDB-28）。
        assert_eq!(store.calls(), N);
        accepted += t.accepted;
        mismatch += t.kind_mismatch;
    }
    assert_eq!((accepted, mismatch), (0, 3 * N));
}

#[test]
fn pkey14_login_state_positive_control_10() {
    let store = CountStore::new(true);
    let ids = issue_kind(&store, 41, &StateBinding::Login, 10);
    let (t, _) = send(&store, &ids, ISSUE_AT + 1);
    assert_eq!(
        t,
        LoginTally {
            accepted: 10,
            ..LoginTally::default()
        }
    );
}

#[test]
fn d_2026_12_11_1_kind_mismatch_folds_to_single_outward_failure() {
    let mut all = Vec::new();
    for (seed, b) in (51u64..).zip(other_kinds()) {
        let store = CountStore::new(true);
        let ids = issue_kind(&store, seed, &b, N);
        all.extend(send(&store, &ids, ISSUE_AT + 1).1);
    }
    assert_eq!(all.len(), 3 * N);
    assert!(
        all.iter()
            .all(|r| *r == LoginFailureReason::StateKindMismatch)
    );
    let outward: HashSet<UniformFailure> = all.iter().map(|r| r.fold()).collect();
    assert_eq!(outward, HashSet::from([UniformFailure::new()]));

    // 対照: 内部では state 不正と区別でき、外では区別できない。
    let store = CountStore::new(true);
    let ids = issue_kind(&store, 61, &StateBinding::Login, 1);
    assert!(send(&store, &ids, ISSUE_AT + 1).0.accepted == 1);
    let (_, resent) = send(&store, &ids, ISSUE_AT + 2);
    assert_eq!(resent, vec![LoginFailureReason::CeremonyStateInvalid]);
    assert_ne!(all[0], resent[0]);
    assert_eq!(all[0].fold(), resent[0].fold());
}

#[test]
fn pkey36_kind_mismatch_audit_label_uses_existing_word() {
    // TODO(#7042): 専用の語を足すかは人が決める。決まったらこの期待を直す。
    let l = LoginFailureReason::StateKindMismatch.audit_label();
    assert_eq!(l, "auth_rejected:ceremony_state_invalid");
    assert_eq!(l, LoginFailureReason::CeremonyStateInvalid.audit_label());
}

#[test]
fn pkey10_kind_mismatch_resend_is_state_invalid_100_each() {
    for (seed, b) in (71u64..).zip(other_kinds()) {
        let store = CountStore::new(true);
        let ids = issue_kind(&store, seed, &b, N);
        assert_eq!(send(&store, &ids, ISSUE_AT + 1).0.kind_mismatch, N);
        let (t, _) = send(&store, &ids, ISSUE_AT + 2);
        assert_eq!(
            t,
            LoginTally {
                ceremony_state_invalid: N,
                ..LoginTally::default()
            }
        );
    }
}

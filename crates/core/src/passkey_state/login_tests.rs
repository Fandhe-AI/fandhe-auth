//! login/finish の種類の照合の試験（TASK-190 追記 1/2。`PKEY-14`・`PKEY-10`・`PKEY-11`・`AUDB-28`・SECR-23）。
//! store は〔モック〕で、契約の充足の根拠にせず、`PKEY-14` の確定の範囲も広げない。各 100 件の数え上げは #7041。

use super::consume_tests::{FixedStore, MemStore, block_on, issued, pid, random_text};
use super::login::{LoginStateError, consume_login_state};
use super::{ChallengeKind, StateBinding};
use crate::db_contract::{Rejection, StoreError};
use crate::uniform_failure::{LoginFailureReason, UniformFailure};

fn run(
    mem: &MemStore,
    text: &str,
    now: i64,
) -> Result<super::payload::DecodedState, LoginStateError> {
    block_on(consume_login_state(mem, text, now))
}

#[test]
fn pkey14_login_state_is_accepted() {
    let mem = MemStore::default();
    let id = issued(&mem, 3, &StateBinding::Login, &random_text("body"), 300_000);
    let d = run(&mem, id.expose(), 1_001).unwrap();
    assert_eq!(d.binding().kind(), ChallengeKind::Login);
}

#[test]
fn pkey14_non_login_kinds_are_rejected_as_kind_mismatch() {
    for (seed, b) in (3u64..).zip([
        StateBinding::Register,
        StateBinding::Reauth(pid()),
        StateBinding::AddPasskey(pid()),
    ]) {
        let mem = MemStore::default();
        let id = issued(&mem, seed, &b, &random_text("body"), 300_000);
        let e = run(&mem, id.expose(), 1_001).unwrap_err();
        assert_eq!(
            e,
            LoginStateError::Rejected(LoginFailureReason::StateKindMismatch)
        );
        // 外へは 1 種類だけ。
        if let LoginStateError::Rejected(r) = e {
            assert_eq!(r.fold(), UniformFailure::new());
        }
    }
}

#[test]
fn pkey10_kind_mismatch_consumes_the_state() {
    let mem = MemStore::default();
    let id = issued(
        &mem,
        3,
        &StateBinding::Register,
        &random_text("body"),
        300_000,
    );
    assert_eq!(
        run(&mem, id.expose(), 1_001).unwrap_err(),
        LoginStateError::Rejected(LoginFailureReason::StateKindMismatch)
    );
    assert_eq!(
        run(&mem, id.expose(), 1_002).unwrap_err(),
        LoginStateError::Rejected(LoginFailureReason::CeremonyStateInvalid)
    );
}

#[test]
fn pkey10_pkey11_invalid_states_are_ceremony_state_invalid() {
    let mem = MemStore::default();
    let id = issued(&mem, 3, &StateBinding::Login, &random_text("body"), 5_000);
    // 期限切れ（種類違いでも期限が先）。
    let other = issued(
        &mem,
        4,
        &StateBinding::Register,
        &random_text("body"),
        5_000,
    );
    let want = LoginStateError::Rejected(LoginFailureReason::CeremonyStateInvalid);
    assert_eq!(run(&mem, other.expose(), 6_000).unwrap_err(), want);
    assert_eq!(run(&mem, id.expose(), 6_000).unwrap_err(), want);
    // 消費済み。
    let id2 = issued(&mem, 5, &StateBinding::Login, &random_text("body"), 300_000);
    assert!(run(&mem, id2.expose(), 1_001).is_ok());
    assert_eq!(run(&mem, id2.expose(), 1_002).unwrap_err(), want);
    // 未知・正規形でない。
    let other_id = issued(
        &MemStore::default(),
        9,
        &StateBinding::Login,
        &random_text("body"),
        10,
    );
    assert_eq!(run(&mem, other_id.expose(), 0).unwrap_err(), want);
    assert_eq!(run(&mem, "not-a-state-id", 0).unwrap_err(), want);
}

#[test]
fn audb28_store_errors_are_not_folded_into_rejection() {
    let id = issued(
        &MemStore::default(),
        3,
        &StateBinding::Login,
        &random_text("body"),
        10,
    );
    for e in [
        StoreError::Unknown,
        StoreError::Retryable,
        StoreError::Rejected(Rejection::Reused),
    ] {
        let store = FixedStore::new(Err(e));
        let r = block_on(consume_login_state(&store, id.expose(), 0));
        assert_eq!(r.unwrap_err(), LoginStateError::Store(e));
    }
}

//! register・reauth・passkeys/add の finish の照合の試験（TASK-190 4/8。`PKEY-14`・`PKEY-10`・`PKEY-11`・`AUDB-28`・SECR-23）。
//! store は〔モック〕で、契約の充足の根拠にせず、`PKEY-14` の確定の範囲も広げない。100 件の数え上げは `finish_count_tests`。

use super::consume_tests::{FixedStore, MemStore, block_on, issued, pid, random_text};
use super::finish::{
    FinishExpectation, FinishStateError, FinishStateRejection, consume_finish_state,
};
use super::{ChallengeKind, StateBinding};
use crate::db_contract::{PrincipalId, Rejection, StoreError};

fn other() -> PrincipalId {
    PrincipalId::new(vec![1, 2, 3, 4]).unwrap()
}

fn run(
    mem: &MemStore,
    text: &str,
    e: FinishExpectation<'_>,
    now: i64,
) -> Result<super::finish::CheckedFinishState, FinishStateError> {
    block_on(consume_finish_state(mem, text, e, now))
}

fn rej(r: FinishStateRejection) -> FinishStateError {
    FinishStateError::Rejected(r)
}

#[test]
fn pkey14_matching_kind_and_principal_are_accepted() {
    let p = pid();
    let cases = [
        (StateBinding::Register, FinishExpectation::Register),
        (
            StateBinding::Reauth(p.clone()),
            FinishExpectation::Reauth(&p),
        ),
        (
            StateBinding::AddPasskey(p.clone()),
            FinishExpectation::AddPasskey(&p),
        ),
    ];
    for (seed, (b, e)) in (3u64..).zip(cases) {
        let mem = MemStore::default();
        let text = random_text("body");
        let id = issued(&mem, seed, &b, &text, 300_000);
        let d = run(&mem, id.expose(), e, 1_001).unwrap();
        assert_eq!(d.binding(), &b);
        assert_eq!(d.body().expose(), text);
    }
}

#[test]
fn pkey14_kind_mismatch_is_state_kind_for_all_nine_pairs() {
    let p = pid();
    let bindings = || {
        [
            StateBinding::Register,
            StateBinding::Login,
            StateBinding::Reauth(p.clone()),
            StateBinding::AddPasskey(p.clone()),
        ]
    };
    let expects = [
        FinishExpectation::Register,
        FinishExpectation::Reauth(&p),
        FinishExpectation::AddPasskey(&p),
    ];
    let mut seed = 3u64;
    let mut n = 0;
    for e in expects {
        for b in bindings() {
            let ek = match e {
                FinishExpectation::Register => ChallengeKind::Register,
                FinishExpectation::Reauth(_) => ChallengeKind::Reauth,
                FinishExpectation::AddPasskey(_) => ChallengeKind::AddPasskey,
            };
            if b.kind() == ek {
                continue;
            }
            seed += 1;
            let mem = MemStore::default();
            let id = issued(&mem, seed, &b, &random_text("body"), 300_000);
            let r = run(&mem, id.expose(), e, 1_001).unwrap_err();
            assert_eq!(r, rej(FinishStateRejection::KindMismatch));
            n += 1;
        }
    }
    assert_eq!(n, 9);
}

#[test]
fn pkey14_other_principal_is_state_mismatch() {
    let (p, q) = (pid(), other());
    for (seed, (b, e)) in (3u64..).zip([
        (
            StateBinding::Reauth(p.clone()),
            FinishExpectation::Reauth(&q),
        ),
        (
            StateBinding::AddPasskey(p.clone()),
            FinishExpectation::AddPasskey(&q),
        ),
    ]) {
        let mem = MemStore::default();
        let id = issued(&mem, seed, &b, &random_text("body"), 300_000);
        assert_eq!(
            run(&mem, id.expose(), e, 1_001).unwrap_err(),
            rej(FinishStateRejection::PrincipalMismatch)
        );
    }
}

#[test]
fn pkey14_order_is_expiry_then_kind_then_principal() {
    let (p, q) = (pid(), other());
    let mem = MemStore::default();
    // 期限切れが種類より先。
    let id = issued(&mem, 3, &StateBinding::Login, &random_text("body"), 5_000);
    assert_eq!(
        run(&mem, id.expose(), FinishExpectation::Register, 6_000).unwrap_err(),
        rej(FinishStateRejection::InvalidState)
    );
    // 種類違いと本人違いが重なれば種類。
    let id = issued(
        &mem,
        4,
        &StateBinding::Reauth(p),
        &random_text("body"),
        300_000,
    );
    assert_eq!(
        run(&mem, id.expose(), FinishExpectation::AddPasskey(&q), 1_001).unwrap_err(),
        rej(FinishStateRejection::KindMismatch)
    );
}

#[test]
fn pkey10_rejected_state_is_consumed() {
    let (p, q) = (pid(), other());
    let mem = MemStore::default();
    let b = StateBinding::Reauth(p.clone());
    let id = issued(&mem, 3, &b, &random_text("body"), 300_000);
    assert_eq!(
        run(&mem, id.expose(), FinishExpectation::Reauth(&q), 1_001).unwrap_err(),
        rej(FinishStateRejection::PrincipalMismatch)
    );
    assert_eq!(
        run(&mem, id.expose(), FinishExpectation::Reauth(&p), 1_002).unwrap_err(),
        rej(FinishStateRejection::InvalidState)
    );
    let id = issued(&mem, 4, &b, &random_text("body"), 300_000);
    assert_eq!(
        run(&mem, id.expose(), FinishExpectation::Register, 1_001).unwrap_err(),
        rej(FinishStateRejection::KindMismatch)
    );
    assert_eq!(
        run(&mem, id.expose(), FinishExpectation::Reauth(&p), 1_002).unwrap_err(),
        rej(FinishStateRejection::InvalidState)
    );
}

#[test]
fn pkey11_boundary_and_invalid_forms() {
    let mem = MemStore::default();
    let exp = 1_000 + 5_000;
    let a = issued(&mem, 3, &StateBinding::Register, &random_text("b"), 5_000);
    let b = issued(&mem, 4, &StateBinding::Register, &random_text("b"), 5_000);
    assert!(run(&mem, a.expose(), FinishExpectation::Register, exp - 1).is_ok());
    assert_eq!(
        run(&mem, b.expose(), FinishExpectation::Register, exp).unwrap_err(),
        rej(FinishStateRejection::InvalidState)
    );
    assert_eq!(
        run(&mem, "not-a-state-id", FinishExpectation::Register, 0).unwrap_err(),
        rej(FinishStateRejection::InvalidState)
    );
}

#[test]
fn audb28_store_errors_are_not_folded_and_called_once() {
    let id = issued(
        &MemStore::default(),
        3,
        &StateBinding::Register,
        &random_text("body"),
        10,
    );
    for e in [
        StoreError::Unknown,
        StoreError::Retryable,
        StoreError::Rejected(Rejection::Reused),
    ] {
        let store = FixedStore::new(Err(e));
        let r = block_on(consume_finish_state(
            &store,
            id.expose(),
            FinishExpectation::Register,
            0,
        ));
        assert_eq!(r.unwrap_err(), FinishStateError::Store(e));
        assert_eq!(store.calls(), 1);
    }
}

#[test]
fn secr23_debug_does_not_expose_values() {
    let p = pid();
    let mem = MemStore::default();
    let text = random_text("body");
    let id = issued(&mem, 3, &StateBinding::Reauth(p.clone()), &text, 300_000);
    let ok = run(&mem, id.expose(), FinishExpectation::Reauth(&p), 1_001).unwrap();
    let shown = format!("{ok:?}");
    assert!(!shown.contains(&text));
    assert!(!shown.contains(id.expose()));
    let e = run(&mem, id.expose(), FinishExpectation::Reauth(&p), 1_002).unwrap_err();
    assert!(!format!("{e:?}").contains(id.expose()));
}

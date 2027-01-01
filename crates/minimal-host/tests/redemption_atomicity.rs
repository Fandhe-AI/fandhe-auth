//! 再招待・登録の冪等の記録・復旧の開始・冪等な発行・署名鍵の切り替えの原子性の試験（`AUDB-24`・`AUDB-28`・`AUDB-49`・`AUDB-54`・`LIFE-11`）。
//!
//! 同じプロセスのロックで守るメモリ実装の〔仮想〕の試験で、確定に数えない（`ACPT-7`）。

#[allow(dead_code)]
mod support;

use fandhe_auth_core::db_contract::*;
use fandhe_auth_core::signing_alg::SigningAlg;
use fandhe_auth_minimal_host::{
    IssuanceInjection, MemoryStore, RecordCounts, RecoveryStartInjection, ReinvitationInjection,
    SwitchInjection,
};
use support::*;

/// 招待の消費で本人 1（credential 1）を作る。
fn enrolled(store: &MemoryStore) -> String {
    let value = plain();
    invite(store, &value, "a@example.invalid");
    run(store.redeem_invitation(redemption(&value, 1, 1, 1), NOW)).unwrap();
    value
}

fn shape(store: &MemoryStore) -> (usize, usize) {
    let effects = run(store.count_redemption_effects(&[principal(1)])).unwrap();
    (effects.credentials, effects.records)
}

#[test]
fn audb_49_interrupted_reinvitation_leaves_it_unused() {
    use ReinvitationInjection as P;
    let store = MemoryStore::new();
    enrolled(&store);
    let again = invitation_value();
    run(store.seed_reinvitation(&reinvitation(&again), &principal(1), EXP)).unwrap();
    for at in [P::AfterConsume, P::AfterCredential, P::BeforeCommit] {
        let result = run(store.redeem_reinvitation_interrupted(re_redemption(&again, 2), NOW, at));
        assert!(result == Err(StoreError::Unknown), "{at:?}");
        assert_eq!(shape(&store), (1, 1), "{at:?}");
    }
    let redeem =
        |credential, now| run(store.redeem_reinvitation(re_redemption(&again, credential), now));
    assert!(redeem(2, EXP) == rejected(Rejection::Expired));
    // 既にある credential は拒否し、再招待は未消費のまま。
    assert!(redeem(1, NOW) == rejected(Rejection::AlreadyRegistered));
    assert_eq!(shape(&store), (1, 1));
    assert!(redeem(2, NOW) == Ok(principal(1)));
    assert_eq!(shape(&store), (2, 2));
    assert!(redeem(3, NOW) == rejected(Rejection::AlreadyConsumed));
}

#[test]
fn life_11_attempt_is_recorded_once_and_matched_exactly() {
    let store = MemoryStore::new();
    let value = enrolled(&store);
    let binding = plain();
    let attempt = |who| {
        let change = RegistrationAttempt::new(
            state_id(9),
            invitation(&value),
            principal(who),
            CredentialId::new(vec![1]).unwrap(),
            RegistrationBinding::new(secret(&binding)).unwrap(),
            NOW,
        );
        run(store.record_registration_attempt(Recorded::new(change, ChangeKind::Issuance)))
    };
    let matched = |credential: u8, binding: &str| {
        let replay = RegistrationReplay::new(
            state_id(9),
            invitation(&value),
            CredentialId::new(vec![credential]).unwrap(),
            RegistrationBinding::new(secret(binding)).unwrap(),
        );
        run(store.match_registration_attempt(&replay))
    };
    assert_eq!(attempt(2), rejected(Rejection::AlreadyConsumed));
    assert!(matched(1, &binding) == Ok(None));
    attempt(1).unwrap();
    assert_eq!(attempt(1), rejected(Rejection::AlreadyRegistered));
    assert_eq!(shape(&store), (1, 2));
    assert!(matched(1, &binding) == Ok(Some(principal(1))));
    assert!(matched(2, &binding) == Ok(None));
    assert!(matched(1, &plain()) == Ok(None));
    // 招待か `state` だけが違っても一致にしない。
    for (state, value) in [(9, plain()), (8, value.clone())] {
        let replay = RegistrationReplay::new(
            state_id(state),
            invitation(&value),
            CredentialId::new(vec![1]).unwrap(),
            RegistrationBinding::new(secret(&binding)).unwrap(),
        );
        assert!(run(store.match_registration_attempt(&replay)) == Ok(None));
    }
}

#[test]
fn life_5_reinvitation_without_a_principal_is_refused() {
    let store = MemoryStore::new();
    let again = invitation_value();
    run(store.seed_reinvitation(&reinvitation(&again), &principal(1), EXP)).unwrap();
    let result = run(store.redeem_reinvitation(re_redemption(&again, 2), NOW));
    assert!(result == rejected(Rejection::AlreadyConsumed));
    assert_eq!(shape(&store), (0, 0));
}

#[test]
fn audb_54_interrupted_recovery_start_keeps_the_code() {
    use RecoveryStartInjection as P;
    let store = MemoryStore::new();
    let code = plain();
    run(store.reissue_recovery_codes(reissue(&store, 1, &[(1, &code)]))).unwrap();
    let sessions = || run(store.count_recovery_sessions(&principal(1), NOW)).unwrap();
    let records = || run(store.count_recovery_records(&principal(1))).unwrap();
    let before = RecordCounts {
        issuance: 1,
        revocation: 1,
    };
    for at in [P::AfterConsume, P::AfterSession, P::BeforeCommit] {
        assert_eq!(
            run(store.start_recovery_interrupted(recovery_start(1, &code, "r"), at)),
            Err(StoreError::Unknown),
            "{at:?}"
        );
        assert_eq!((sessions(), records()), (0, before), "{at:?}");
    }
    // 既にあるセッション ID との衝突は全体を捨て、コードは未消費のまま。
    let taken = SessionId::new("taken".to_string()).unwrap();
    run(store.seed_session_with_expiry(&taken, 0, 0, FAR)).unwrap();
    assert_eq!(
        run(store.start_recovery(recovery_start(1, &code, "taken"))),
        rejected(Rejection::AlreadyRegistered)
    );
    assert_eq!((sessions(), records()), (0, before));
    run(store.start_recovery(recovery_start(1, &code, "r"))).expect("start");
    assert_eq!(sessions(), 1);
    assert_eq!(records().issuance, 2);
    assert_eq!(
        run(store.consume_recovery_code(&presented_recovery(1, 1, &code))),
        rejected(Rejection::AlreadyConsumed)
    );
}

#[test]
fn audb_28_interrupted_issuance_leaves_nothing() {
    use IssuanceInjection as P;
    let store = MemoryStore::new();
    let id = IssuanceRequestId::new(vec![1]).unwrap();
    let client = IssuedClientId::new(vec![2]).unwrap();
    let record = PrincipalClientIssuance::new(principal(1), client.clone(), NOW);
    let issuance = NewIssuance::new(id.clone(), record);
    let clients = || run(store.issued_clients_of_principal(&principal(1))).unwrap();
    for at in [P::AfterRequestId, P::BeforeCommit] {
        assert_eq!(
            run(store.issue_with_request_id_interrupted(&issuance, at)),
            Err(StoreError::Unknown),
            "{at:?}"
        );
        assert_eq!(run(store.issuance_exists(&id)), Ok(false), "{at:?}");
        assert!(clients().is_empty(), "{at:?}");
    }
    assert_eq!(
        run(store.issue_with_request_id(&issuance)),
        Ok(IssuanceOutcome::Issued)
    );
    assert_eq!(run(store.issuance_exists(&id)), Ok(true));
    assert!(clients() == vec![client.clone()]);
    // 同じ本人とクライアントは、別の要求 ID でも 1 行。
    let record = PrincipalClientIssuance::new(principal(1), client.clone(), NOW + 1);
    let again = NewIssuance::new(IssuanceRequestId::new(vec![3]).unwrap(), record);
    assert_eq!(
        run(store.issue_with_request_id(&again)),
        Ok(IssuanceOutcome::Issued)
    );
    assert!(clients() == vec![client]);
}

#[test]
fn audb_24_key_switch_is_one_unit() {
    use SwitchInjection as P;
    let store = MemoryStore::new();
    let key = |kid: &str| {
        NewSigningKey::new(
            SigningKeyId::new(kid.to_string()).unwrap(),
            SigningAlg::Es256,
        )
    };
    let kid = |kid: &str| SigningKeyId::new(kid.to_string()).unwrap();
    let active = || run(store.active_signing_keys(SigningAlg::Es256)).unwrap();
    run(store.switch_active_signing_key(&key("a"), NOW)).unwrap();
    run(store.register_signing_key(&key("standby"))).unwrap();
    for at in [P::AfterRetire, P::BeforeCommit] {
        assert_eq!(
            run(store.switch_active_signing_key_interrupted(&key("b"), NOW, at)),
            Err(StoreError::Unknown),
            "{at:?}"
        );
        assert!(active() == vec![kid("a")], "{at:?}");
    }
    for taken in ["a", "standby"] {
        assert_eq!(
            run(store.switch_active_signing_key(&key(taken), NOW)),
            rejected(Rejection::AlreadyRegistered)
        );
        assert!(active() == vec![kid("a")]);
    }
    assert_eq!(run(store.signing_key_retired_at(&kid("a"))), Ok(None));
    run(store.switch_active_signing_key(&key("b"), NOW + 1)).unwrap();
    assert!(active() == vec![kid("b")]);
    assert_eq!(
        run(store.signing_key_retired_at(&kid("a"))),
        Ok(Some(NOW + 1))
    );
    assert_eq!(
        run(store.register_signing_key(&key("a"))),
        rejected(Rejection::AlreadyRegistered)
    );
}

//! 状態の変更と記録が同じ単位になる試験（`AUDB-2`・`AUDB-48`・`AUDB-49`・`AUDB-52`・`AUDB-53`・`HOST-11`・`HOST-12`）。
//!
//! 同じプロセスのロックで守るメモリ実装の〔仮想〕の試験で、確定に数えない（`ACPT-7`）。

#[allow(dead_code)]
mod support;

use fandhe_auth_core::db_contract::*;
use fandhe_auth_minimal_host::{
    ExchangeInjection, IssuedCounts, MemoryStore, RecordCounts, RedeemInjection, RedemptionEffects,
    RefreshReuseEffects, ReissueInjection, RotateInjection,
};
use support::*;

const NONE: RedemptionEffects = RedemptionEffects {
    principals: 0,
    credentials: 0,
    records: 0,
    contacts: 0,
    roles: 0,
    attempts: 0,
};
const ONE: RedemptionEffects = RedemptionEffects {
    principals: 1,
    credentials: 1,
    records: 1,
    contacts: 1,
    roles: 1,
    attempts: 1,
};
const NOT_ISSUED: IssuedCounts = IssuedCounts {
    stored: 0,
    live_refresh: 0,
    live_access_jti: 0,
};
const ISSUED: IssuedCounts = IssuedCounts {
    stored: 1,
    live_refresh: 1,
    live_access_jti: 1,
};
const REVOKED: IssuedCounts = IssuedCounts {
    stored: 1,
    live_refresh: 0,
    live_access_jti: 0,
};

fn records(issuance: usize, revocation: usize) -> RecordCounts {
    RecordCounts {
        issuance,
        revocation,
    }
}

fn effects(store: &MemoryStore, who: u8) -> RedemptionEffects {
    run(store.count_redemption_effects(&[principal(who)])).unwrap()
}

fn enrollment(store: &MemoryStore, who: u8) -> Option<CredentialEnrollment> {
    run(store.credential_enrollment(&principal(who))).unwrap()
}

fn issued(store: &MemoryStore, code: &str) -> (IssuedCounts, RecordCounts) {
    let value = code_value(code);
    (
        run(store.count_issued(&value)).unwrap(),
        run(store.count_records(&value)).unwrap(),
    )
}

fn refresh_effects(store: &MemoryStore, plains: &[&str]) -> RefreshReuseEffects {
    let jtis: Vec<_> = plains.iter().map(|p| refresh_jti(p)).collect();
    run(store.count_refresh_effects(&jtis, NOW)).unwrap()
}

fn tally(
    stored: usize,
    active: usize,
    revoked_records: usize,
    issued_records: usize,
    notices: usize,
) -> RefreshReuseEffects {
    RefreshReuseEffects {
        stored,
        active,
        revoked_records,
        issued_records,
        notices,
    }
}

#[test]
fn audb_14_interrupted_redemption_leaves_nothing() {
    use RedeemInjection as P;
    for at in [
        P::AfterConsume,
        P::AfterPrincipal,
        P::AfterCredential,
        P::AfterContact,
        P::AfterRole,
        P::AfterAttempt,
        P::BeforeCommit,
    ] {
        let store = MemoryStore::new();
        let value = plain();
        invite(&store, &value, "a@example.invalid");
        assert_eq!(
            run(store.redeem_invitation_interrupted(redemption(&value, 1, 1, 1), NOW, at)),
            Err(StoreError::Unknown),
            "{at:?}"
        );
        assert_eq!(effects(&store, 1), NONE, "{at:?}");
        assert_eq!(enrollment(&store, 1), None, "{at:?}");
        run(store.redeem_invitation(redemption(&value, 1, 1, 1), NOW)).expect("redeem");
        assert_eq!(effects(&store, 1), ONE, "{at:?}");
        assert_eq!(enrollment(&store, 1), Some(CredentialEnrollment::Enrolled));
    }
}

// 本人・credential・連絡先・state の重なりと連絡先なしは、招待を未消費のまま残す。
#[test]
fn audb_53_rejected_redemption_changes_nothing() {
    let store = MemoryStore::new();
    let first = plain();
    invite(&store, &first, "a@example.invalid");
    run(store.redeem_invitation(redemption(&first, 1, 1, 1), NOW)).unwrap();

    let second = plain();
    invite(&store, &second, "b@example.invalid");
    for (who, credential, state) in [(1, 2, 2), (2, 1, 2), (2, 2, 1)] {
        assert_eq!(
            run(store.redeem_invitation(redemption(&second, who, credential, state), NOW)),
            rejected(Rejection::AlreadyRegistered)
        );
        assert_eq!(effects(&store, 1), ONE);
        assert_eq!(effects(&store, 2), NONE);
    }
    let same_contact = plain();
    invite(&store, &same_contact, "a@example.invalid");
    assert_eq!(
        run(store.redeem_invitation(redemption(&same_contact, 3, 3, 3), NOW)),
        rejected(Rejection::AlreadyRegistered)
    );
    assert_eq!(effects(&store, 3), NONE);

    let bare = plain();
    run(store.seed_invitation(&invitation(&bare), EXP)).unwrap();
    assert_eq!(
        run(store.redeem_invitation(redemption(&bare, 4, 4, 4), NOW)),
        rejected(Rejection::AlreadyConsumed)
    );
    assert_eq!(effects(&store, 4), NONE);
    run(store.redeem_invitation(redemption(&second, 2, 2, 2), NOW)).expect("still unused");
}

#[test]
fn audb_52_interrupted_exchange_leaves_the_code_unused() {
    use ExchangeInjection as P;
    for at in [
        P::AfterConsume,
        P::AfterLineageStart,
        P::AfterIssue,
        P::AfterIssueRecord,
    ] {
        let store = MemoryStore::new();
        let code = plain();
        issue_code(&store, &code);
        let set = token_set();
        let kinds = Recorded::new(&set, ChangeKind::Issuance).with_kind(ChangeKind::Revocation);
        assert_eq!(
            run(store.exchange_auth_code_interrupted(
                &code_value(&code),
                &binding(1),
                NOW,
                kinds,
                at
            ))
            .map(|_| ()),
            Err(StoreError::Unknown),
            "{at:?}"
        );
        assert_eq!(issued(&store, &code), (NOT_ISSUED, records(0, 0)), "{at:?}");
        exchange(&store, &code, 1, NOW).expect("exchange");
        assert_eq!(issued(&store, &code), (ISSUED, records(1, 0)), "{at:?}");
    }
}

#[test]
fn audb_10_replay_revokes_the_first_issue_once() {
    use ExchangeInjection as P;
    let store = MemoryStore::new();
    let code = plain();
    issue_code(&store, &code);
    exchange(&store, &code, 1, NOW).unwrap();
    for at in [
        P::AfterRevoke,
        P::AfterLineageRevoke,
        P::AfterRevocationRecord,
    ] {
        let set = token_set();
        let kinds = Recorded::new(&set, ChangeKind::Issuance).with_kind(ChangeKind::Revocation);
        let replay = run(store.exchange_auth_code_interrupted(
            &code_value(&code),
            &binding(1),
            NOW,
            kinds,
            at,
        ));
        assert_eq!(replay.map(|_| ()), Err(StoreError::Unknown), "{at:?}");
        assert_eq!(issued(&store, &code), (ISSUED, records(1, 0)), "{at:?}");
    }
    // 期限の後の再提示でも失効させ、記録は重ねない。
    for now in [EXP + 1, NOW] {
        assert_eq!(
            exchange(&store, &code, 1, now).map(|_| ()),
            rejected(Rejection::AlreadyConsumed)
        );
        assert_eq!(issued(&store, &code), (REVOKED, records(1, 1)));
    }
}

// AUDB-48: 提示の不一致は消費だけを確定する。
#[test]
fn audb_48_binding_mismatch_only_consumes() {
    let store = MemoryStore::new();
    let code = plain();
    issue_code(&store, &code);
    for client in [2, 1] {
        assert_eq!(
            exchange(&store, &code, client, NOW).map(|_| ()),
            rejected(Rejection::AlreadyConsumed)
        );
        assert_eq!(issued(&store, &code), (NOT_ISSUED, records(0, 0)));
    }
}

#[test]
fn audb_49_failed_reissue_keeps_the_old_code() {
    use ReissueInjection as P;
    let store = MemoryStore::new();
    let (old, other, new) = (plain(), plain(), plain());
    run(store.reissue_recovery_codes(reissue(&store, 1, &[(1, &old)]))).unwrap();
    run(store.reissue_recovery_codes(reissue(&store, 2, &[(2, &other)]))).unwrap();
    for at in [
        P::AfterRevoke,
        P::AfterRevokeSessions,
        P::AfterStore,
        P::BeforeCommit,
    ] {
        assert_eq!(
            run(store.reissue_recovery_codes_interrupted(reissue(&store, 1, &[(3, &new)]), at)),
            Err(StoreError::Unknown),
            "{at:?}"
        );
    }
    // 識別部の衝突は全体を捨てる。
    assert_eq!(
        run(store.reissue_recovery_codes(reissue(&store, 1, &[(3, &new), (2, &new)]))),
        rejected(Rejection::AlreadyRegistered)
    );
    let owner = |id, p: &str| run(store.find_recovery_code_owner(&recovery_id(id), &secret(p)));
    assert!(owner(1, &old) == Ok(Some(principal(1))));
    assert!(owner(3, &new) == Ok(None));
    run(store.consume_recovery_code(&presented_recovery(1, 1, &old))).expect("old code");
}

// 本人・秘密部の不一致・失効済みは同じ拒否で、持ち主のコードは変わらない（THRT-25・LIFE-24）。
#[test]
fn audb_12_recovery_refusals_are_uniform() {
    let store = MemoryStore::new();
    let code = plain();
    run(store.reissue_recovery_codes(reissue(&store, 1, &[(1, &code)]))).unwrap();
    for presented in [
        presented_recovery(2, 1, &code),
        presented_recovery(1, 9, &code),
        presented_recovery(1, 1, &plain()),
    ] {
        assert_eq!(
            run(store.consume_recovery_code(&presented)),
            rejected(Rejection::AlreadyConsumed)
        );
    }
    let revocation = |kind| Recorded::new(RecoveryCodeRevocation::new(principal(1), NOW), kind);
    assert_eq!(
        run(store.revoke_unused_recovery_codes(revocation(ChangeKind::Issuance))),
        Err(StoreError::Unknown)
    );
    let owner = || run(store.find_recovery_code_owner(&recovery_id(1), &secret(&code)));
    assert!(owner() == Ok(Some(principal(1))));
    run(store.revoke_unused_recovery_codes(revocation(ChangeKind::Revocation))).unwrap();
    assert!(owner() == Ok(None));
    assert_eq!(
        run(store.consume_recovery_code(&presented_recovery(1, 1, &code))),
        rejected(Rejection::AlreadyConsumed)
    );
}

#[test]
fn audb_17_interrupted_rotation_leaves_the_old_value() {
    use RotateInjection as P;
    for at in [P::AfterConsume, P::AfterIssue, P::BeforeCommit] {
        let store = MemoryStore::new();
        let (first, next) = (plain(), plain());
        run(store.seed_refresh(&new_refresh(&first), &client())).unwrap();
        assert_eq!(
            run(store.rotate_refresh_interrupted(rotation(&first, &next, NOW), at)),
            Err(StoreError::Unknown),
            "{at:?}"
        );
        assert_eq!(
            refresh_effects(&store, &[&next]),
            tally(0, 0, 0, 0, 0),
            "{at:?}"
        );
        assert_eq!(
            run(store.rotate_refresh(rotation(&first, &next, NOW))),
            Ok(RefreshRotationOutcome::Rotated)
        );
        assert_eq!(
            refresh_effects(&store, &[&next]),
            tally(1, 1, 0, 1, 0),
            "{at:?}"
        );
    }
}

#[test]
fn audb_18_reuse_revokes_the_whole_lineage() {
    let store = MemoryStore::new();
    let (first, second, third) = (plain(), plain(), plain());
    run(store.seed_refresh(&new_refresh(&first), &client())).unwrap();
    run(store.rotate_refresh(rotation(&first, &second, NOW))).unwrap();
    let all = [first.as_str(), second.as_str()];
    assert_eq!(refresh_effects(&store, &all), tally(2, 1, 0, 1, 0));
    for _ in 0..2 {
        assert_eq!(
            run(store.rotate_refresh(rotation(&first, &third, NOW))),
            Ok(RefreshRotationOutcome::ReuseDetected)
        );
        assert_eq!(refresh_effects(&store, &all), tally(2, 0, 2, 1, 1));
    }
    assert_eq!(
        run(store.rotate_refresh(rotation(&second, &third, NOW))),
        rejected(Rejection::Expired)
    );
    assert_eq!(refresh_effects(&store, &[&third]), tally(0, 0, 0, 0, 0));
}

// AUDB-18・HOST-11: 再利用の経路の途中の失敗は、系列の失効も記録も通知も残さない。
#[test]
fn audb_18_interrupted_reuse_leaves_nothing() {
    use RotateInjection as P;
    for at in [
        P::AfterLineageRevoke,
        P::AfterRevocationRecords,
        P::BeforeReuseCommit,
    ] {
        let store = MemoryStore::new();
        let (first, second, third) = (plain(), plain(), plain());
        run(store.seed_refresh(&new_refresh(&first), &client())).unwrap();
        run(store.rotate_refresh(rotation(&first, &second, NOW))).unwrap();
        let all = [first.as_str(), second.as_str()];
        assert_eq!(
            run(store.rotate_refresh_interrupted(rotation(&first, &third, NOW), at)),
            Err(StoreError::Unknown),
            "{at:?}"
        );
        assert_eq!(
            refresh_effects(&store, &all),
            tally(2, 1, 0, 1, 0),
            "{at:?}"
        );
        assert_eq!(
            run(store.rotate_refresh(rotation(&first, &third, NOW))),
            Ok(RefreshRotationOutcome::ReuseDetected)
        );
        assert_eq!(
            refresh_effects(&store, &all),
            tally(2, 0, 2, 1, 1),
            "{at:?}"
        );
    }
}

// 未知の認可コードの提示は、発行済みのコードにも記録にも触れない。
#[test]
fn audb_10_unknown_code_changes_nothing() {
    let store = MemoryStore::new();
    let code = plain();
    issue_code(&store, &code);
    let unknown = plain();
    assert_eq!(
        exchange(&store, &unknown, 1, NOW).map(|_| ()),
        rejected(Rejection::AlreadyConsumed)
    );
    assert_eq!(issued(&store, &unknown), (NOT_ISSUED, records(0, 0)));
    assert_eq!(issued(&store, &code), (NOT_ISSUED, records(0, 0)));
    exchange(&store, &code, 1, NOW).expect("still unused");
}

// 未知の WebAuthn state ID の提示は `None` を返し、何も作らず、保存済みの state も消費しない。
#[test]
fn audb_9_unknown_webauthn_state_changes_nothing() {
    let store = MemoryStore::new();
    run(store.issue_webauthn_state(&webauthn_state(1))).unwrap();
    let unknown = run(store.consume_webauthn_state(&state_id(2), NOW));
    assert!(matches!(unknown, Ok(None)));
    run(store.issue_webauthn_state(&webauthn_state(2))).expect("not created by presentation");
    for n in [1, 2] {
        let taken = run(store.consume_webauthn_state(&state_id(n), NOW));
        assert!(matches!(taken, Ok(Some(_))));
    }
}

// HOST-11・HOST-12: 種別が欠ける入力は、状態に触れずに失敗する。
#[test]
fn host_11_missing_kinds_change_nothing() {
    let store = MemoryStore::new();
    let code = plain();
    issue_code(&store, &code);
    let set = token_set();
    for kind in [ChangeKind::Issuance, ChangeKind::Revocation] {
        let result = run(store.exchange_auth_code(
            &code_value(&code),
            &binding(1),
            NOW,
            Recorded::new(&set, kind),
        ));
        assert_eq!(result.map(|_| ()), Err(StoreError::Unknown));
    }
    assert_eq!(issued(&store, &code), (NOT_ISSUED, records(0, 0)));
    exchange(&store, &code, 1, NOW).expect("still unused");

    let (first, next) = (plain(), plain());
    run(store.seed_refresh(&new_refresh(&first), &client())).unwrap();
    let (change, _) = rotation(&first, &next, NOW).into_parts();
    assert_eq!(
        run(store.rotate_refresh(Recorded::new(change, ChangeKind::Issuance))),
        Err(StoreError::Unknown)
    );
    assert_eq!(
        refresh_effects(&store, &[&first, &next]),
        tally(1, 1, 0, 0, 0)
    );

    let old = plain();
    run(store.reissue_recovery_codes(reissue(&store, 1, &[(1, &old)]))).unwrap();
    let (change, _) = reissue(&store, 1, &[(2, &plain())]).into_parts();
    assert_eq!(
        run(store.reissue_recovery_codes(Recorded::new(change, ChangeKind::Issuance))),
        Err(StoreError::Unknown)
    );
    run(store.consume_recovery_code(&presented_recovery(1, 1, &old))).expect("old code");
}

#[test]
fn dgrt_23_user_code_collides_only_with_live_requests() {
    let store = MemoryStore::new();
    let code = UserCodeHmac::new([5; 32]);
    run(store.insert_unique_user_code(&device(1), &code, NOW)).unwrap();
    assert_eq!(
        run(store.insert_unique_user_code(&device(1), &code, NOW)),
        rejected(Rejection::AlreadyRegistered)
    );
    assert_eq!(
        run(store.insert_unique_user_code(&device(2), &code, NOW)),
        rejected(Rejection::Collision)
    );
    let id = device(2);
    assert_eq!(run(store.device_request_state(id.id(), NOW)), Ok(None));
    run(store.deny_device_request(device(1).id(), NOW)).unwrap();
    run(store.insert_unique_user_code(&device(2), &code, NOW)).expect("terminal");
    assert_eq!(
        run(store.device_request_state(id.id(), EXP)),
        Ok(Some(DeviceRequestState::Expired))
    );
}

// OPRV-24: 同じ鍵の判定が上限より先。掃除は期限に達した行だけを消す。
#[test]
fn oprv_24_pending_capacity_and_purge() {
    let store = MemoryStore::new();
    let capacity = PendingAuthzCapacity::new(1.try_into().unwrap());
    let key = plain();
    run(store.hold_pending_authz(&pending(&key), capacity)).unwrap();
    assert_eq!(
        run(store.hold_pending_authz(&pending(&key), capacity)),
        rejected(Rejection::AlreadyRegistered)
    );
    assert_eq!(
        run(store.hold_pending_authz(&pending(&plain()), capacity)),
        rejected(Rejection::CapacityReached)
    );
    assert_eq!(run(store.purge_expired_pending_authz(EXP - 1)), Ok(0));
    assert!(
        run(store.find_pending_authz(&pending_key(&key), NOW))
            .expect("find")
            .is_some()
    );
    assert_eq!(run(store.purge_expired_pending_authz(EXP)), Ok(1));
    run(store.hold_pending_authz(&pending(&plain()), capacity)).expect("room");
}

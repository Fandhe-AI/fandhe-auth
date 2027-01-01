//! 一度だけの消費の試験（`AUDB-9`〜`AUDB-18`・`OPRV-17`・`LIB-6`）。
//!
//! 同じプロセスのロックで守るメモリ実装の〔仮想〕の試験で、確定に数えない（`ACPT-7`）。

#[allow(dead_code)]
mod support;

use std::sync::Barrier;

use fandhe_auth_core::db_contract::*;
use fandhe_auth_minimal_host::MemoryStore;
use support::*;

/// 同時に出す本数（`AUDB-15` の試験の規模。要件の値ではない）。
const PARALLEL: usize = 64;

/// 1 本の呼び出しの結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Seen {
    Success,
    /// 対象ごとの拒否。
    Refused,
    Other,
}

/// 全員が呼び、成功がちょうど 1 件で、残りが全て対象の拒否。
fn exactly_one(seen: &[Seen]) -> bool {
    let count = |want| seen.iter().filter(|s| **s == want).count();
    seen.len() == PARALLEL && count(Seen::Success) == 1 && count(Seen::Refused) == PARALLEL - 1
}

fn race(call: impl Fn(usize) -> Seen + Sync) {
    let gate = Barrier::new(PARALLEL);
    let seen: Vec<Seen> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..PARALLEL)
            .map(|i| {
                let (gate, call) = (&gate, &call);
                s.spawn(move || {
                    gate.wait();
                    call(i)
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let successes = seen.iter().filter(|s| **s == Seen::Success).count();
    assert!(
        exactly_one(&seen),
        "calls {} successes {successes}",
        seen.len()
    );
}

fn judge<T>(result: Result<T, StoreError>, refusal: Rejection) -> Seen {
    match result {
        Ok(_) => Seen::Success,
        Err(StoreError::Rejected(r)) if r == refusal => Seen::Refused,
        Err(_) => Seen::Other,
    }
}

// 判定の陰性対照: 成功 0 件・2 件・成否不明の混じり・呼び出し不足は不合格。
#[test]
fn judgement_rejects_bad_tallies() {
    let mut good = vec![Seen::Refused; PARALLEL];
    good[0] = Seen::Success;
    assert!(exactly_one(&good));
    assert!(!exactly_one(&[Seen::Refused; PARALLEL]));
    let mut two = good.clone();
    two[1] = Seen::Success;
    assert!(!exactly_one(&two));
    let mut unknown = good.clone();
    unknown[1] = Seen::Other;
    assert!(!exactly_one(&unknown));
    assert!(!exactly_one(&good[..PARALLEL - 1]));
}

#[test]
fn audb_9_webauthn_state_is_consumed_once() {
    let store = MemoryStore::new();
    run(store.issue_webauthn_state(&webauthn_state(1))).unwrap();
    race(|_| {
        judge(
            run(store.consume_webauthn_state(&state_id(1), NOW)),
            Rejection::AlreadyConsumed,
        )
    });
    // 消費済みは時刻を戻しても同じ。同じ ID の再発行で未消費に戻らない。
    assert_eq!(
        run(store.consume_webauthn_state(&state_id(1), 0)).map(|v| v.is_some()),
        rejected(Rejection::AlreadyConsumed)
    );
    assert_eq!(
        run(store.issue_webauthn_state(&webauthn_state(1))),
        rejected(Rejection::AlreadyRegistered)
    );
}

#[test]
fn audb_13_device_code_is_exchanged_once() {
    let store = MemoryStore::new();
    let request = device(1);
    run(store.start_device_request(&request)).unwrap();
    run(store.approve_device_request(request.id(), NOW)).unwrap();
    race(|_| {
        judge(
            run(store.exchange_device_request(request.id(), NOW)),
            Rejection::AlreadyConsumed,
        )
    });
    assert_eq!(
        run(store.exchange_device_request(request.id(), 0)),
        rejected(Rejection::AlreadyConsumed)
    );
}

#[test]
fn oprv_17_pending_authz_is_resumed_once() {
    let store = MemoryStore::new();
    let key = plain();
    let capacity = PendingAuthzCapacity::new(1.try_into().unwrap());
    run(store.hold_pending_authz(&pending(&key), capacity)).unwrap();
    race(
        |_| match run(store.resume_pending_authz(&pending_key(&key), NOW)) {
            Ok(Some(_)) => Seen::Success,
            Ok(None) => Seen::Refused,
            Err(_) => Seen::Other,
        },
    );
}

#[test]
fn audb_12_recovery_code_is_consumed_once() {
    let store = MemoryStore::new();
    let code = plain();
    run(store.reissue_recovery_codes(reissue(&store, 1, &[(1, &code)]))).unwrap();
    race(|_| {
        judge(
            run(store.consume_recovery_code(&presented_recovery(1, 1, &code))),
            Rejection::AlreadyConsumed,
        )
    });
}

#[test]
fn audb_10_auth_code_is_exchanged_once() {
    let store = MemoryStore::new();
    let code = plain();
    issue_code(&store, &code);
    race(|_| judge(exchange(&store, &code, 1, NOW), Rejection::AlreadyConsumed));
}

#[test]
fn audb_14_invitation_is_redeemed_once() {
    let store = MemoryStore::new();
    let invite_value = plain();
    invite(&store, &invite_value, "a@example.invalid");
    race(|i| {
        let n = u8::try_from(i).unwrap() + 1;
        judge(
            run(store.redeem_invitation(redemption(&invite_value, n, n, n), NOW)),
            Rejection::AlreadyConsumed,
        )
    });
    let all: Vec<_> = (1..=u8::try_from(PARALLEL).unwrap())
        .map(principal)
        .collect();
    let effects = run(store.count_redemption_effects(&all)).unwrap();
    assert_eq!(effects.principals, 1);
    assert_eq!(effects.credentials, 1);
}

#[test]
fn audb_18_refresh_is_rotated_once() {
    let store = MemoryStore::new();
    let first = plain();
    run(store.seed_refresh(&new_refresh(&first), &client())).unwrap();
    race(
        |_| match run(store.rotate_refresh(rotation(&first, &plain(), NOW))) {
            Ok(RefreshRotationOutcome::Rotated) => Seen::Success,
            Ok(RefreshRotationOutcome::ReuseDetected) => Seen::Refused,
            _ => Seen::Other,
        },
    );
}

// AUDB-16: 期限の 3 点。期限切れの拒否は状態を変えない。
#[test]
fn audb_16_expiry_boundary_and_no_state_change() {
    let store = MemoryStore::new();
    let expired = rejected(Rejection::Expired);
    let code = plain();
    issue_code(&store, &code);
    let invite_value = plain();
    invite(&store, &invite_value, "a@example.invalid");
    let key = plain();
    let capacity = PendingAuthzCapacity::new(1.try_into().unwrap());
    run(store.hold_pending_authz(&pending(&key), capacity)).unwrap();
    run(store.issue_webauthn_state(&webauthn_state(1))).unwrap();
    let request = device(1);
    run(store.start_device_request(&request)).unwrap();

    for now in [EXP, EXP + 1] {
        assert_eq!(exchange(&store, &code, 1, now).map(|_| ()), expired);
        assert_eq!(
            run(store.redeem_invitation(redemption(&invite_value, 1, 1, 1), now)),
            expired
        );
        assert_eq!(
            run(store.resume_pending_authz(&pending_key(&key), now)).map(|_| ()),
            expired
        );
        assert_eq!(
            run(store.consume_webauthn_state(&state_id(1), now)).map(|_| ()),
            expired
        );
        assert_eq!(
            run(store.approve_device_request(request.id(), now)),
            expired
        );
    }

    let last = EXP - 1;
    exchange(&store, &code, 1, last).expect("code");
    run(store.redeem_invitation(redemption(&invite_value, 1, 1, 1), last)).expect("invitation");
    assert!(
        run(store.resume_pending_authz(&pending_key(&key), last))
            .expect("pending")
            .is_some()
    );
    assert!(
        run(store.consume_webauthn_state(&state_id(1), last))
            .expect("state")
            .is_some()
    );
    run(store.approve_device_request(request.id(), last)).expect("device");
}

// AUDB-16: refresh も期限ちょうどから拒否し、拒否は状態を変えない。
#[test]
fn audb_16_refresh_expiry_boundary() {
    let store = MemoryStore::new();
    let first = plain();
    run(store.seed_refresh(&new_refresh(&first), &client())).unwrap();
    let rotate = |now: i64| {
        let presented = PresentedRefresh::new(secret(&first)).unwrap();
        let next = plain();
        let next = NewRefresh::new(refresh_jti(&next), secret(&next), now + 1).unwrap();
        let change = RefreshRotation::new(presented, client(), next, now).unwrap();
        let change = Recorded::new(change, ChangeKind::Issuance).with_kind(ChangeKind::Revocation);
        run(store.rotate_refresh(change))
    };
    for now in [FAR, FAR + 1] {
        assert_eq!(rotate(now), rejected(Rejection::Expired));
    }
    assert_eq!(rotate(FAR - 1), Ok(RefreshRotationOutcome::Rotated));
}

#[test]
fn audb_49_reinvitation_is_redeemed_once() {
    let store = MemoryStore::new();
    let (first, again) = (plain(), invitation_value());
    invite(&store, &first, "a@example.invalid");
    run(store.redeem_invitation(redemption(&first, 1, 1, 1), NOW)).unwrap();
    run(store.seed_reinvitation(&reinvitation(&again), &principal(1), EXP)).unwrap();
    race(|i| {
        let credential = u8::try_from(i).unwrap() + 2;
        judge(
            run(store.redeem_reinvitation(re_redemption(&again, credential), NOW)),
            Rejection::AlreadyConsumed,
        )
    });
    let effects = run(store.count_redemption_effects(&[principal(1)])).unwrap();
    assert_eq!(effects.credentials, 2);
}

#[test]
fn audb_54_recovery_starts_once_per_code() {
    let store = MemoryStore::new();
    let code = plain();
    run(store.reissue_recovery_codes(reissue(&store, 1, &[(1, &code)]))).unwrap();
    race(|i| {
        judge(
            run(store.start_recovery(recovery_start(1, &code, &format!("r{i}")))),
            Rejection::AlreadyConsumed,
        )
    });
    assert_eq!(
        run(store.count_recovery_sessions(&principal(1), NOW)),
        Ok(1)
    );
}

#[test]
fn audb_28_same_request_id_is_issued_once() {
    let store = MemoryStore::new();
    let issuance = NewIssuance::new(
        IssuanceRequestId::new(vec![1]).unwrap(),
        PrincipalClientIssuance::new(principal(1), IssuedClientId::new(vec![2]).unwrap(), NOW),
    );
    race(|_| match run(store.issue_with_request_id(&issuance)) {
        Ok(IssuanceOutcome::Issued) => Seen::Success,
        Ok(IssuanceOutcome::AlreadyIssued) => Seen::Refused,
        _ => Seen::Other,
    });
}

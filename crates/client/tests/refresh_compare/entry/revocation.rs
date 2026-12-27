//! 保存を捨てた新しい refresh の失効の試験（TASK-325。OCL-56・AUDB-19・AUDB-20）。
//! 模擬の合格はこれらの根拠にならず、確定にしない（ACPT-7）。

use super::*;

/// 保存が確定して不成立になる割り込み。
const INTERFERENCES: [fn(&MemLock); 3] = [revoke_record, remove_record, write_elsewhere];

#[test]
fn a_discarded_refresh_is_passed_to_revocation_exactly_once() {
    for act in INTERFERENCES {
        for width in [1usize, 2] {
            let provider = FakeProvider::new();
            let fx = Fixture::new(provider.initial());
            let entry = fx.entry(Answer::Interfere(&provider, &fx.store.lock, act));
            let got = block_on(join_all((0..width).map(|_| req(&entry, KEY, 0)).collect()));
            let superseded = Got::Failed(SessionRefreshError::Superseded);
            assert_eq!(got.len(), width);
            assert!(got.iter().all(|g| *g == superseded), "{got:?}");
            // 渡すのは新しい refresh だけで、提示した値も別の書き手の値も渡さない。
            assert_eq!(fx.revoked(), vec![DISCARDED]);
            assert_eq!(provider.revocations(), 1);
            assert!(!provider.is_valid(RefreshId::from_secret(&secret(DISCARDED))));
            assert_eq!(fx.store.lock.held_now(), 0);
        }
    }
}

#[test]
fn a_rewritten_record_is_left_as_written_after_revocation() {
    let provider = FakeProvider::new();
    let fx = Fixture::new(provider.initial());
    let entry = fx.entry(Answer::Interfere(
        &provider,
        &fx.store.lock,
        write_elsewhere,
    ));
    block_on(req(&entry, KEY, 0));
    assert_eq!(fx.store.lock.read(KEY).number(), OTHER);
    assert_eq!(fx.store.lock.generation_of(KEY), 1);
    assert_eq!(fx.revoked(), vec![DISCARDED]);
}

#[test]
fn a_failed_revocation_is_reported_and_not_repeated() {
    let provider = FakeProvider::new();
    let fx = Fixture::new(provider.initial());
    fx.revocations.fail.store(true, Ordering::SeqCst);
    let entry = fx.entry(Answer::Interfere(&provider, &fx.store.lock, revoke_record));
    let got = block_on(join_all(vec![req(&entry, KEY, 0), req(&entry, KEY, 0)]));
    let unrevoked = Got::Failed(SessionRefreshError::SupersededUnrevoked);
    assert_eq!(got.len(), 2);
    assert!(got.iter().all(|g| *g == unrevoked), "{got:?}");
    assert_eq!(fx.revoked(), vec![DISCARDED]);
    assert!(provider.is_valid(RefreshId::from_secret(&secret(DISCARDED))));
    assert_revoked_and_intact(&fx);
}

/// 保存の結果が分からないときは失効しない（保存が確定していれば有効な refresh を壊す）。
#[test]
fn a_store_failure_does_not_revoke() {
    let faults: [fn(&Fixture) -> &AtomicBool; 3] = [
        |f| &f.store.faults.store,
        |f| &f.store.faults.error_after_store,
        |f| &f.store.faults.revoke_on_store,
    ];
    for fault in faults {
        let provider = FakeProvider::new();
        let fx = Fixture::new(provider.initial());
        fault(&fx).store(true, Ordering::SeqCst);
        let entry = fx.entry(Answer::Provider(&provider));
        assert_eq!(
            block_on(req(&entry, KEY, 0)),
            Got::Failed(SessionRefreshError::StoreFailed)
        );
        assert_eq!(fx.revoked(), Vec::<u64>::new());
        assert!(provider.is_valid(RefreshId::from_secret(&secret(DISCARDED))));
    }
}

#[test]
fn a_stored_or_never_renewed_refresh_is_not_revoked() {
    for store_once in [false, true] {
        let provider = FakeProvider::new();
        let fx = Fixture::new(provider.initial());
        fx.store
            .faults
            .store_once
            .store(store_once, Ordering::SeqCst);
        let entry = fx.entry(Answer::Provider(&provider));
        assert!(matches!(block_on(req(&entry, KEY, 0)), Got::Access(_)));
        // 開始の時点で世代が違う要求。
        assert_eq!(block_on(req(&entry, KEY, 0)), Got::Elsewhere);
        assert_eq!(fx.revoked(), Vec::<u64>::new());
    }
    for failure in [
        RefreshRequestFailed::Rejected,
        RefreshRequestFailed::Unavailable,
        RefreshRequestFailed::NotConsumed,
    ] {
        let fx = Fixture::new(FakeProvider::new().initial());
        let entry = fx.entry(Answer::Fail(failure));
        block_on(req(&entry, KEY, 0));
        assert_eq!(fx.revoked(), Vec::<u64>::new());
    }
}

#[test]
fn dropping_the_leader_during_revocation_releases_the_exclusion() {
    let provider = FakeProvider::new();
    let fx = Fixture::new(provider.initial());
    fx.revocations.hang.store(true, Ordering::SeqCst);
    let entry = fx.entry(Answer::Interfere(&provider, &fx.store.lock, revoke_record));
    let (mut lead, mut follower) = (req(&entry, KEY, 0), req(&entry, KEY, 0));
    assert!(poll_once(&mut lead).is_none());
    assert!(poll_once(&mut follower).is_none());
    assert!(poll_once(&mut lead).is_none());
    assert_eq!(fx.revoked(), vec![DISCARDED]);
    assert_eq!(fx.store.lock.held_now(), 1);
    drop(lead);
    assert_eq!(
        poll_once(&mut follower),
        Some(Got::Failed(SessionRefreshError::Coalesce(
            CoalesceError::LeaderAbandoned
        )))
    );
    assert_revoked_and_intact(&fx);
}

#[test]
fn the_unrevoked_error_and_the_revocation_failure_show_fixed_text() {
    let error = SessionRefreshError::SupersededUnrevoked;
    assert_eq!(format!("{error:?}"), "SupersededUnrevoked");
    assert_eq!(
        error.to_string(),
        "session record changed during refresh; revoking the discarded refresh token is unconfirmed"
    );
    let failed = RefreshRevocationFailed::NotConfirmed;
    assert_eq!(format!("{failed:?}"), "NotConfirmed");
    assert_eq!(
        failed.to_string(),
        "refresh token revocation was not confirmed"
    );
}

//! 失効の操作が返った直後の参照・更新が、失効後の状態を見る（`SESS-9`・`AUDB-21`・`AUDB-47`・`AUDB-48`）。
//!
//! 公開 API だけで書く（`LIB-5`）。同じプロセスのロックで守るメモリ実装の〔仮想〕の試験で、確定に数えない（`ACPT-7`）。

#[allow(dead_code)]
mod support;

use fandhe_auth_core::db_contract::*;
use fandhe_auth_minimal_host::MemoryStore;
use support::*;

/// ログインで作り、通常のスコープを保存したセッションを 1 件置き、提示する値と識別子を返す。
fn login(store: &MemoryStore, who: u8) -> (String, SessionId) {
    let (value, id) = login_unscoped(store, who);
    run(store.assign_session_scope(standard(&id))).unwrap();
    (value, id)
}

fn standard(id: &SessionId) -> Recorded<SessionScopeAssignment> {
    let change = SessionScopeAssignment::standard(id.clone(), NOW);
    Recorded::new(change, ChangeKind::Issuance)
}

/// ログイン直後のスコープ未保存のセッションを 1 件置く。
fn login_unscoped(store: &MemoryStore, who: u8) -> (String, SessionId) {
    let value = plain();
    let mut hash = [0; 32];
    hash.copy_from_slice(ring::digest::digest(&ring::digest::SHA256, value.as_bytes()).as_ref());
    let record = SessionRecord::at_login(
        SessionLineageId::new(plain().into_bytes()).unwrap(),
        principal(who),
        SessionValueHash::new(hash),
        NOW,
        FAR,
        fandhe_auth_core::auth_config::AuthConfig::new().session_idle_timeout(),
        NOW,
    )
    .expect("row");
    run(store.insert_session(Recorded::new(record, ChangeKind::Issuance))).unwrap();
    let id = authenticated(store, &value).expect("positive control");
    (value, id)
}

fn authenticated(store: &MemoryStore, value: &str) -> Option<SessionId> {
    let presented = PresentedSession::new(secret(value)).unwrap();
    run(store.authenticate_session(&presented, NOW))
        .unwrap()
        .map(|a| a.session().clone())
}

fn revocation(id: &SessionId) -> Recorded<SessionRevocation> {
    let change = SessionRevocation::new(id.clone(), NOW);
    Recorded::new(change, ChangeKind::Revocation)
}

fn assert_ended(store: &MemoryStore, value: &str, id: &SessionId) {
    assert!(authenticated(store, value).is_none());
    assert!(
        run(store.session_authentication(id, NOW))
            .unwrap()
            .is_none()
    );
    assert_eq!(
        run(store.touch_session(id, NOW, touch_interval())),
        rejected(Rejection::Expired)
    );
}

fn listed(store: &MemoryStore, who: u8) -> usize {
    run(store.list_principal_sessions(&principal(who), None, NOW))
        .unwrap()
        .len()
}

#[test]
fn sess_9_the_next_read_sees_the_revocation() {
    for notify in [false, true] {
        let store = MemoryStore::new();
        let (value, id) = login(&store, 1);
        let control = run(store.touch_session(&id, NOW, touch_interval()));
        assert_eq!(
            control,
            Ok(SessionTouchOutcome::Thinned),
            "positive control"
        );
        assert_eq!(listed(&store, 1), 1);
        if notify {
            run(store.revoke_session_with_notice(revocation(&id))).unwrap();
        } else {
            run(store.revoke_session(revocation(&id))).unwrap();
        }
        assert_ended(&store, &value, &id);
        assert_eq!(listed(&store, 1), 0);
        assert_eq!(
            run(store.revoke_session(revocation(&id))),
            rejected(Rejection::AlreadyConsumed)
        );
    }
}

#[test]
fn adb_3_code_exchange_is_refused_right_after_the_revocation() {
    let store = MemoryStore::new();
    let issue = |id: &SessionId| {
        let code = plain();
        let new = NewAuthCode::new(code_value(&code), auth_code_grant(), id.clone(), EXP);
        run(store.issue_auth_code(&new)).unwrap();
        code
    };
    let (_, revoked) = login(&store, 1);
    let (_, kept) = login(&store, 1);
    let (refused, accepted) = (issue(&revoked), issue(&kept));
    run(store.revoke_session(revocation(&revoked))).unwrap();
    assert_eq!(
        exchange(&store, &refused, 1, NOW).map(|_| ()),
        rejected(Rejection::Expired)
    );
    exchange(&store, &accepted, 1, NOW).expect("positive control");
}

#[test]
fn audb_47_revocation_reaches_what_the_code_exchange_issued() {
    type Revoke = fn(&MemoryStore, &SessionId, &SessionId);
    let ways: [(&str, Revoke); 3] = [
        ("session", |store, id, _| {
            run(store.revoke_session(revocation(id))).unwrap();
        }),
        ("session_with_notice", |store, id, _| {
            run(store.revoke_session_with_notice(revocation(id))).unwrap();
        }),
        ("principal_sessions", |store, _, kept| {
            let change = PrincipalSessionsRevocation::new(principal(1), Some(kept.clone()), NOW);
            let change = Recorded::new(change, ChangeKind::Revocation);
            run(store.revoke_principal_sessions_with_notice(change)).unwrap();
        }),
    ];
    for (name, revoke) in ways {
        let store = MemoryStore::new();
        let exchanged = |id: &SessionId| {
            let code = plain();
            let new = NewAuthCode::new(code_value(&code), auth_code_grant(), id.clone(), EXP);
            run(store.issue_auth_code(&new)).unwrap();
            exchange(&store, &code, 1, NOW).expect("positive control");
            code
        };
        let live = |code: &str| {
            let counts = run(store.count_issued(&code_value(code))).unwrap();
            (counts.live_refresh, counts.live_access_jti)
        };
        let revocations = |code: &str| {
            run(store.count_records(&code_value(code)))
                .unwrap()
                .revocation
        };
        let (_, id) = login(&store, 1);
        let (_, kept) = login(&store, 1);
        let (ended, other) = (exchanged(&id), exchanged(&kept));
        assert_eq!(live(&ended), (1, 1), "{name}");

        revoke(&store, &id, &kept);

        assert_eq!((live(&ended), revocations(&ended)), ((0, 0), 1), "{name}");
        assert_eq!((live(&other), revocations(&other)), ((1, 1), 0), "{name}");
        // 再提示は拒否で、失効の記録を二重にしない。
        assert_eq!(
            exchange(&store, &ended, 1, NOW).map(|_| ()),
            rejected(Rejection::AlreadyConsumed)
        );
        assert_eq!(revocations(&ended), 1, "{name}");
    }
}

#[test]
fn life_29_recovery_session_cannot_exchange_a_code() {
    let store = MemoryStore::new();
    let code = plain();
    run(store.reissue_recovery_codes(reissue(&store, 1, &[(1, &code)]))).unwrap();
    let session = plain();
    run(store.start_recovery(recovery_start(1, &code, &session))).unwrap();
    let recovery = SessionId::new(session).unwrap();
    // 復旧セッション自体は有効（拒否の理由を失効・期限切れにしない）。
    assert!(
        run(store.session_authentication(&recovery, NOW))
            .unwrap()
            .is_some()
    );
    let issue = |id: &SessionId| {
        let code = plain();
        let new = NewAuthCode::new(code_value(&code), auth_code_grant(), id.clone(), EXP);
        run(store.issue_auth_code(&new)).unwrap();
        code
    };
    let (_, normal) = login(&store, 1);
    let (refused, accepted) = (issue(&recovery), issue(&normal));
    assert_eq!(
        exchange(&store, &refused, 1, NOW).map(|_| ()),
        rejected(Rejection::AlreadyConsumed)
    );
    exchange(&store, &accepted, 1, NOW).expect("positive control");
}

// SESS-40・LIFE-29: スコープ未保存は制限なしと読まない。拒否は未知のコードと同じで、認可コードを消費しない。
#[test]
fn life_29_unscoped_session_cannot_exchange_a_code_until_assigned() {
    let store = MemoryStore::new();
    let (_, id) = login_unscoped(&store, 1);
    assert_eq!(
        run(store.session_authentication(&id, NOW))
            .unwrap()
            .map(|a| a.scope()),
        Some(None)
    );
    let code = plain();
    let new = NewAuthCode::new(code_value(&code), auth_code_grant(), id.clone(), EXP);
    run(store.issue_auth_code(&new)).unwrap();
    assert_eq!(
        exchange(&store, &code, 1, NOW).map(|_| ()),
        rejected(Rejection::AlreadyConsumed)
    );
    run(store.assign_session_scope(standard(&id))).unwrap();
    exchange(&store, &code, 1, NOW).expect("positive control");
}

#[test]
fn life_29_scope_is_assigned_once_and_only_to_a_live_session() {
    let store = MemoryStore::new();
    let assign = |id: &SessionId, at_ms| {
        let change = SessionScopeAssignment::standard(id.clone(), at_ms);
        run(store.assign_session_scope(Recorded::new(change, ChangeKind::Issuance)))
    };
    let scope_of = |id: &SessionId| {
        run(store.session_authentication(id, NOW))
            .unwrap()
            .and_then(|a| a.scope())
    };
    let (_, id) = login_unscoped(&store, 1);
    assign(&id, NOW).unwrap();
    assert_eq!(assign(&id, NOW), rejected(Rejection::AlreadyRegistered));
    assert_eq!(scope_of(&id), Some(SessionScope::Standard));

    // 復旧のセッションは復旧の開始だけが作り、通常のスコープへ広げられない。
    let code = plain();
    run(store.reissue_recovery_codes(reissue(&store, 1, &[(1, &code)]))).unwrap();
    run(store.start_recovery(recovery_start(1, &code, "recovery"))).expect("start");
    let recovery = SessionId::new("recovery".to_string()).unwrap();
    assert_eq!(
        assign(&recovery, NOW),
        rejected(Rejection::AlreadyRegistered)
    );
    assert_eq!(
        scope_of(&recovery),
        Some(SessionScope::RecoveryPasskeyRegistration)
    );

    let (_, revoked) = login_unscoped(&store, 1);
    run(store.revoke_session(revocation(&revoked))).unwrap();
    let (_, expired) = login_unscoped(&store, 1);
    let unknown = SessionId::new(plain()).unwrap();
    for (id, at_ms) in [(&unknown, NOW), (&revoked, NOW), (&expired, FAR)] {
        assert_eq!(assign(id, at_ms), rejected(Rejection::Expired));
    }
    assert_eq!(scope_of(&expired), None);
}

#[test]
fn audb_47_principal_revocation_ends_every_owner_of_that_principal_only() {
    let store = MemoryStore::new();
    let (value, id) = login(&store, 1);
    let (other_value, _) = login(&store, 2);
    let code = plain();
    run(store.reissue_recovery_codes(reissue(&store, 1, &[(1, &code)]))).unwrap();
    run(store.start_recovery(recovery_start(1, &code, &plain()))).unwrap();
    let agent = AgentRegistrationId::new(vec![9]).unwrap();
    let (first, next) = (plain(), plain());
    run(store.seed_agent(&agent, &principal(1))).unwrap();
    run(store.seed_agent_refresh(&agent, &new_refresh(&first), &client())).unwrap();
    let sessions = || run(store.count_recovery_sessions(&principal(1), NOW)).unwrap();
    assert_eq!(sessions(), 1);

    let change = PrincipalRevocation::new(principal(1), NOW);
    let change = Recorded::new(change, ChangeKind::Revocation);
    run(store.revoke_principal_with_notice(change)).unwrap();

    assert_ended(&store, &value, &id);
    assert_eq!(sessions(), 0);
    assert_eq!(
        run(store.rotate_refresh(rotation(&first, &next, NOW))),
        rejected(Rejection::Expired)
    );
    assert!(authenticated(&store, &other_value).is_some());
}

#[test]
fn audb_47_the_kept_session_survives() {
    let store = MemoryStore::new();
    let (value, id) = login(&store, 1);
    let (kept_value, kept) = login(&store, 1);
    let change = PrincipalSessionsRevocation::new(principal(1), Some(kept), NOW);
    let change = Recorded::new(change, ChangeKind::Revocation);
    run(store.revoke_principal_sessions_with_notice(change)).unwrap();
    assert_ended(&store, &value, &id);
    assert!(authenticated(&store, &kept_value).is_some());
    assert_eq!(listed(&store, 1), 1);
}

#[test]
fn audb_48_lineage_revocation_refuses_the_next_rotation() {
    let store = MemoryStore::new();
    let (first, other) = (plain(), plain());
    run(store.seed_refresh(&new_refresh(&first), &client())).unwrap();
    run(store.seed_refresh(&new_refresh(&other), &client())).unwrap();
    let presented = PresentedRefresh::new(secret(&first)).unwrap();
    let change = RefreshLineageRevocation::new(presented, client(), NOW);
    run(store.revoke_refresh_lineage(Recorded::new(change, ChangeKind::Revocation))).unwrap();
    assert_eq!(
        run(store.rotate_refresh(rotation(&first, &plain(), NOW))),
        rejected(Rejection::Expired)
    );
    assert_eq!(
        run(store.rotate_refresh(rotation(&other, &plain(), NOW))),
        Ok(RefreshRotationOutcome::Rotated)
    );
}

#[test]
fn host_11_revocation_without_the_record_kind_changes_nothing() {
    let store = MemoryStore::new();
    let (value, id) = login(&store, 1);
    let change = SessionRevocation::new(id, NOW);
    let change = Recorded::new(change, ChangeKind::Issuance);
    assert_eq!(run(store.revoke_session(change)), Err(StoreError::Unknown));
    assert!(authenticated(&store, &value).is_some());
}

#[test]
fn sess_9_no_thread_sees_a_revoked_session() {
    let store = MemoryStore::new();
    let (value, id) = login(&store, 1);
    run(store.revoke_session(revocation(&id))).unwrap();
    let successes: usize = std::thread::scope(|s| {
        let spawned: Vec<_> = (0..8)
            .map(|_| s.spawn(|| usize::from(authenticated(&store, &value).is_some())))
            .collect();
        spawned.into_iter().map(|t| t.join().unwrap()).sum()
    });
    assert_eq!(successes, 0);
}

#[test]
fn audb_21_concurrent_touch_does_not_revive_the_session() {
    for _ in 0..50 {
        let store = MemoryStore::new();
        let (value, id) = login(&store, 1);
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    // 失効の前後どちらでもよいので、結果は見ない。
                    let _ = run(store.touch_session(&id, NOW + 1, touch_interval()));
                    let _ = authenticated(&store, &value);
                });
            }
            s.spawn(|| run(store.revoke_session(revocation(&id))).unwrap());
        });
        assert_ended(&store, &value, &id);
    }
}

/// 貸せる通知が無くなるまで借りて、件数を返す。
fn leased(store: &MemoryStore) -> usize {
    let sender = OutboxSenderId::new(vec![1]).unwrap();
    let lease_ms = std::num::NonZeroU32::new(60_000).unwrap();
    std::iter::from_fn(|| run(store.lease_outbox_notice(&sender, NOW, lease_ms)).unwrap()).count()
}

#[test]
fn audb_62_notice_reaches_each_exchanged_client_once() {
    // 交換したクライアントの列と、通知の件数（重複を除くクライアントと、交換で始まった系列の数の和）。
    let cases: [(&[u8], usize); 3] = [(&[], 0), (&[1, 1], 1 + 2), (&[1, 2, 1], 2 + 3)];
    for (clients, notices) in cases {
        let store = MemoryStore::new();
        let (_, id) = login(&store, 1);
        for client in clients {
            let code = plain();
            let template = auth_code_grant();
            let grant = AuthCodeGrant::new(
                template.id().clone(),
                AuthCodeClientId::new(vec![*client]).unwrap(),
                template.redirect_uri().clone(),
                template.pkce().clone(),
                template.scope().clone(),
                template.auth_time_ms(),
            );
            let new = NewAuthCode::new(code_value(&code), grant, id.clone(), EXP);
            run(store.issue_auth_code(&new)).unwrap();
            exchange(&store, &code, *client, NOW).expect("positive control");
        }
        assert_eq!(leased(&store), 0, "{clients:?}");

        run(store.revoke_session_with_notice(revocation(&id))).unwrap();

        assert_eq!(leased(&store), notices, "{clients:?}");
    }
}

#[test]
fn audb_21_touch_only_advances_last_activity() {
    let store = MemoryStore::new();
    let (_, id) = login(&store, 1);
    let last_active = || {
        run(store.list_principal_sessions(&principal(1), None, NOW)).unwrap()[0].last_active_at_ms()
    };
    assert_eq!(last_active(), NOW);
    assert_eq!(
        run(store.touch_session(&id, NOW + 10, touch_interval())),
        Ok(SessionTouchOutcome::Recorded)
    );
    assert_eq!(last_active(), NOW + 10);
    assert_eq!(
        run(store.touch_session(&id, NOW + 5, touch_interval())),
        Ok(SessionTouchOutcome::Thinned)
    );
    assert_eq!(last_active(), NOW + 10);
}

#[test]
fn sess_28_only_the_current_session_is_marked() {
    let store = MemoryStore::new();
    let (_, id) = login(&store, 1);
    login(&store, 1);
    // 一覧の行は識別子を持たないので、操作の時刻で対象の行を見分ける。
    assert_eq!(
        run(store.touch_session(&id, NOW + 10, touch_interval())),
        Ok(SessionTouchOutcome::Recorded)
    );
    let rows = |current: Option<&SessionId>| {
        let mut rows: Vec<_> = run(store.list_principal_sessions(&principal(1), current, NOW))
            .unwrap()
            .iter()
            .map(|r| (r.last_active_at_ms(), r.is_current()))
            .collect();
        rows.sort_unstable();
        rows
    };
    assert_eq!(rows(None), [(NOW, false), (NOW + 10, false)]);
    assert_eq!(rows(Some(&id)), [(NOW, false), (NOW + 10, true)]);
}

/// 時刻の差が小さいので、最小の間引きを渡す。
fn touch_interval() -> fandhe_auth_core::db_contract::SessionTouchInterval {
    let config = fandhe_auth_core::auth_config::AuthConfig::new()
        .with_session_touch_interval(std::time::Duration::from_millis(1));
    fandhe_auth_core::db_contract::SessionTouchInterval::from_config(&config).expect("interval")
}
